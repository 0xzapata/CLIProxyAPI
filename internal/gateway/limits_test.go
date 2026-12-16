package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func limitedKey(t *testing.T, g *Gateway, lim Limits) *Key {
	t.Helper()
	k, _, err := g.Store().CreateKey(KeySpec{Name: strp("limited"), Limits: &lim}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func chatBody(n int, maxTokens string) []byte {
	b := `{"model":"m","max_tokens":` + maxTokens + `,"messages":[{"role":"user","content":"`
	pad := n - len(b) - 4
	if pad < 0 {
		pad = 0
	}
	return []byte(b + strings.Repeat("x", pad) + `"}]}`)
}

func TestMaxOutputTokensParsing(t *testing.T) {
	cases := map[string]int64{
		`{"max_tokens":50}`:                            50,
		`{"max_completion_tokens":70}`:                 70,
		`{"max_output_tokens":90}`:                     90,
		`{"generationConfig":{"maxOutputTokens":110}}`: 110,
		`{"max_tokens":1.5e3}`:                         1500,
		`{"max_tokens":-4}`:                            0,
		`{"max_tokens":"9"}`:                           9,
		`not json`:                                     0,
		`{"max_tokens":1e400}`:                         0,
		`{"max_tokens":0,"max_completion_tokens":12}`:  12,
	}
	for in, want := range cases {
		if got := maxOutputTokens([]byte(in)); got != want {
			t.Errorf("%s: got %d want %d", in, got, want)
		}
	}
}

func TestConcurrencyLimit(t *testing.T) {
	g := newTestGateway(t, nil)
	k := limitedKey(t, g, Limits{MaxConcurrent: 1})
	a, d := g.Limiter().Admit(k, "", nil)
	if d != nil || a == nil {
		t.Fatalf("first: %v", d)
	}
	if _, d2 := g.Limiter().Admit(k, "", nil); d2 == nil || d2.Code != "concurrency_limited" || d2.Status != http.StatusTooManyRequests {
		t.Fatalf("second should be refused, got %+v", d2)
	}
	a.Finish()
	a.Finish() // double finish must not free a second slot
	a3, d3 := g.Limiter().Admit(k, "", nil)
	if d3 != nil {
		t.Fatalf("after finish: %v", d3)
	}
	if _, d4 := g.Limiter().Admit(k, "", nil); d4 == nil {
		t.Fatal("double Finish freed an extra slot")
	}
	a3.Finish()
}

func TestRPMSlidingWindow(t *testing.T) {
	g := newTestGateway(t, nil)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	g.Limiter().now = clk.now
	k := limitedKey(t, g, Limits{RPM: 3})
	for i := 0; i < 3; i++ {
		a, d := g.Limiter().Admit(k, "", nil)
		if d != nil {
			t.Fatalf("request %d: %v", i, d)
		}
		if got := a.Headers.Get("X-Ratelimit-Remaining-Requests"); got != []string{"2", "1", "0"}[i] {
			t.Fatalf("remaining header %q", got)
		}
		a.Finish()
		clk.add(10 * time.Second)
	}
	// t=30s: three requests at 0,10,20 are in the window.
	_, d := g.Limiter().Admit(k, "", nil)
	if d == nil || d.Code != "rate_limited" {
		t.Fatalf("4th should be limited, got %v", d)
	}
	// The oldest (t=0) leaves the window at t=60, 30s from now.
	if d.RetryAfter != 30*time.Second {
		t.Fatalf("retry after %v", d.RetryAfter)
	}
	clk.add(30 * time.Second)
	if a, d := g.Limiter().Admit(k, "", nil); d != nil {
		t.Fatalf("after window slid: %v", d)
	} else {
		a.Finish()
	}
}

func TestTPMWithHoldsAndActuals(t *testing.T) {
	g := newTestGateway(t, nil)
	k := limitedKey(t, g, Limits{TPM: 1000})
	body := chatBody(2000, "100") // ~500 input + 100 output
	a1, d := g.Limiter().Admit(k, "m", body)
	if d != nil {
		t.Fatal(d)
	}
	if _, d := g.Limiter().Admit(k, "m", body); d == nil || d.Code != "rate_limited" {
		t.Fatalf("second should be held back by the first's reservation, got %v", d)
	}
	// The first request's real usage was small.
	g.Limiter().EntryRecorded(&LedgerEntry{KeyID: k.ID, Tokens: Tokens{Input: 40, Output: 10}, hold: a1.hold})
	a1.Finish()
	a2, d := g.Limiter().Admit(k, "m", body)
	if d != nil {
		t.Fatalf("after settling: %v", d)
	}
	a2.Finish()
	if live := g.Limiter().Live(k.ID); live.TokensLastMin != 50 {
		t.Fatalf("live %+v", live)
	}
	// One request larger than the whole limit is a client error, not a wait.
	_, d = g.Limiter().Admit(k, "m", chatBody(8000, "100"))
	if d == nil || d.Status != http.StatusBadRequest || d.Code != "request_exceeds_token_limit" {
		t.Fatalf("oversized: %+v", d)
	}
}

func TestBudgetRefusesUnpricedAndOverspend(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	daily, _ := ParseUSD("0.5")
	k := limitedKey(t, g, Limits{DailyUSD: daily})
	if _, d := g.Limiter().Admit(k, "unpriced-model", chatBody(100, "10")); d == nil || d.Code != "model_unpriced" {
		t.Fatalf("unpriced: %+v", d)
	}
	a, d := g.Limiter().Admit(k, "m", chatBody(400, "100"))
	if d != nil {
		t.Fatal(d)
	}
	// Real usage: 600k tokens at $1/M = $0.60, over the $0.50 day.
	ctx := withPrincipal(context.Background(), &Principal{Key: k, hold: a.hold})
	g.Ledger().HandleUsage(ctx, coreusage.Record{RequestID: "big", Model: "m", RequestedAt: time.Now(),
		Detail: coreusage.Detail{InputTokens: 500_000, OutputTokens: 100_000}})
	g.Ledger().Flush()
	a.Finish()
	_, d = g.Limiter().Admit(k, "m", chatBody(100, "10"))
	if d == nil || d.Code != "budget_exceeded" || d.Status != http.StatusTooManyRequests {
		t.Fatalf("over budget: %+v", d)
	}
	if d.RetryAfter <= 0 || d.RetryAfter > 24*time.Hour {
		t.Fatalf("retry after %v should point at the next day", d.RetryAfter)
	}
	if !strings.Contains(d.Message, "$0.5") || !strings.Contains(d.Message, "$0.6") {
		t.Fatalf("message %q", d.Message)
	}
	if live := g.Limiter().Live(k.ID); live.OutstandingHolds != 0 {
		t.Fatalf("hold not settled by the ledger: %+v", live)
	}
}

func TestBudgetHoldsStopConcurrentOverspend(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	// Each request reserves 100 input + 100 output tokens = $0.0002.
	budget, _ := ParseUSD("0.001")
	k := limitedKey(t, g, Limits{TotalUSD: budget})
	body := chatBody(400, "100")
	if est := g.Limiter().estimate("m", body); est.Cost != 200_000_000 {
		t.Fatalf("estimate %+v", est)
	}
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, d := g.Limiter().Admit(k, "m", body); d == nil {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 5 {
		t.Fatalf("admitted %d, want exactly 5", admitted.Load())
	}
}

func TestTokenBudget(t *testing.T) {
	g := newTestGateway(t, nil)
	k := limitedKey(t, g, Limits{DailyTokens: 1000})
	ctx := withPrincipal(context.Background(), &Principal{Key: k})
	g.Ledger().HandleUsage(ctx, coreusage.Record{RequestID: "t", Model: "m", RequestedAt: time.Now(),
		Detail: coreusage.Detail{InputTokens: 900, OutputTokens: 50}})
	g.Ledger().Flush()
	if _, d := g.Limiter().Admit(k, "m", chatBody(100, "100")); d == nil || d.Code != "budget_exceeded" {
		t.Fatalf("token budget: %+v", d)
	}
	// Model listing (no model) is not spend and still works.
	if a, d := g.Limiter().Admit(k, "", nil); d != nil {
		t.Fatalf("no-model request refused: %v", d)
	} else {
		a.Finish()
	}
}

func TestHoldReleasedAfterGraceWithoutUsage(t *testing.T) {
	g := newTestGateway(t, nil)
	g.Limiter().grace = 20 * time.Millisecond
	k := limitedKey(t, g, Limits{TPM: 1000})
	a, d := g.Limiter().Admit(k, "m", chatBody(2000, "100"))
	if d != nil {
		t.Fatal(d)
	}
	a.Finish()
	if live := g.Limiter().Live(k.ID); live.OutstandingHolds != 1 || live.InFlight != 0 {
		t.Fatalf("right after finish: %+v", live)
	}
	deadline := time.Now().Add(2 * time.Second)
	for g.Limiter().Live(k.ID).OutstandingHolds != 0 {
		if time.Now().After(deadline) {
			t.Fatal("hold never released")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWindowsSurviveRestart(t *testing.T) {
	t.Setenv(EnvSecret, "")
	cfg := testConfig(t)
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	k := limitedKey(t, g, Limits{RPM: 2})
	for i := 0; i < 2; i++ {
		a, d := g.Limiter().Admit(k, "", nil)
		if d != nil {
			t.Fatal(d)
		}
		a.Finish()
	}
	g.Close()

	g2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	k2, _ := g2.Store().GetKey(k.ID)
	if _, d := g2.Limiter().Admit(k2, "", nil); d == nil || d.Code != "rate_limited" {
		t.Fatalf("window lost on restart: %+v", d)
	}
}

func TestMiddlewareRateLimitHTTP(t *testing.T) {
	g := newTestGateway(t, nil)
	lim := Limits{RPM: 1}
	_, token, err := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	if err != nil {
		t.Fatal(err)
	}
	e := testEngine(g)
	r := do(e, http.MethodPost, "/v1/messages", token, `{"model":"m"}`)
	if r.Code != http.StatusOK || r.Header().Get("X-Ratelimit-Limit-Requests") != "1" {
		t.Fatalf("first: %d %v", r.Code, r.Header())
	}
	r = do(e, http.MethodPost, "/v1/messages", token, `{"model":"m"}`)
	if r.Code != http.StatusTooManyRequests || r.Header().Get("Retry-After") == "" {
		t.Fatalf("second: %d %v", r.Code, r.Header())
	}
	if !strings.Contains(r.Body.String(), `"rate_limit_error"`) && !strings.Contains(r.Body.String(), `"rate_limited"`) {
		t.Fatalf("body %s", r.Body.String())
	}
	if live := g.Limiter().Live(mustKeyID(t, token)); live.InFlight != 0 {
		t.Fatalf("slot leaked: %+v", live)
	}
}

func TestMiddlewareBudgetReadsBodyAndHandlerStillGetsIt(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	lim := Limits{DailyUSD: 1_000_000_000_000}
	_, token, _ := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	e := testEngine(g)
	body := `{"model":"m","max_tokens":10}`
	r := do(e, http.MethodPost, "/v1/chat/completions", token, body)
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"model\":\"m\"`) {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	r = do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"nope"}`)
	if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "model_unpriced") {
		t.Fatalf("unpriced via HTTP: %d %s", r.Code, r.Body.String())
	}
}

func mustKeyID(t *testing.T, token string) string {
	t.Helper()
	id, _, ok := splitKey(token)
	if !ok {
		t.Fatal("bad token")
	}
	return id
}

// The real server publishes usage on a fresh context that carries only the
// request id, not the request's own context values. The ledger must still
// settle the right hold, through the trace id.
func TestHoldSettledThroughTraceID(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	lim := Limits{DailyUSD: 1_000_000_000_000}
	k, token, _ := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	e := gin.New()
	e.Use(g.authMiddleware())
	e.POST("/v1/chat/completions", func(c *gin.Context) {
		trace := logging.GetRequestID(c.Request.Context())
		if trace == "" {
			t.Error("request has no trace id")
		}
		ctx := logging.WithRequestID(context.Background(), trace)
		g.Ledger().HandleUsage(ctx, coreusage.Record{RequestID: "via-trace", TraceID: trace, Model: "m",
			APIKey: principalPrefix + k.ID, AccessProvider: AccessProviderType, RequestedAt: time.Now(),
			Detail: coreusage.Detail{InputTokens: 10, OutputTokens: 1}})
		g.Ledger().Flush()
		c.Status(http.StatusOK)
	})
	if r := do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"m"}`); r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	if live := g.Limiter().Live(k.ID); live.OutstandingHolds != 0 || live.TokensLastMin != 11 {
		t.Fatalf("hold not settled through trace id: %+v", live)
	}
	g.Limiter().mu.Lock()
	n := len(g.Limiter().byTrace)
	g.Limiter().mu.Unlock()
	if n != 0 {
		t.Fatalf("trace index leaked %d entries", n)
	}
}
