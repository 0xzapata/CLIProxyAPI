package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func init() { gin.SetMode(gin.TestMode) }

func testConfig(t *testing.T) *Config {
	t.Helper()
	cfg := &Config{Enabled: true, DataDir: t.TempDir()}
	if err := cfg.normalise(""); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestGateway(t *testing.T, mutate func(*Config)) *Gateway {
	t.Helper()
	t.Setenv(EnvSecret, "")
	cfg := testConfig(t)
	if mutate != nil {
		mutate(cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g
}

func strp(s string) *string                                { return &s }
func listp(s ...string) *[]string                          { return &s }
func mustLimits(t *testing.T, in LimitsInput) *LimitsInput { t.Helper(); return &in }

// ---------------------------------------------------------------- money

func TestMoneyParseAndCost(t *testing.T) {
	usd, err := ParseUSD("12.345678")
	if err != nil || usd.USDString() != "12.345678" {
		t.Fatalf("ParseUSD: %v %s", err, usd.USDString())
	}
	for _, bad := range []string{"-1", "1.1234567", "abc", "", "1e3"} {
		if _, err := ParseUSD(bad); err == nil {
			t.Errorf("ParseUSD(%q) should fail", bad)
		}
	}
	p, err := PriceInput{Model: "m", Input: "3", Output: "15", CacheRead: "0.3"}.ToPrice()
	if err != nil {
		t.Fatal(err)
	}
	// 1M input at $3 + 100k output at $15 + 1M cache read at $0.30 = 3 + 1.5 + 0.3
	cost := p.Cost(Tokens{Input: 1_000_000, Output: 100_000, CacheRead: 1_000_000})
	if cost.USDString() != "4.8" {
		t.Fatalf("cost = %s", cost.USDString())
	}
	// Cache writes default to the input price.
	if got := p.Cost(Tokens{CacheWrite: 1_000_000}).USDString(); got != "3" {
		t.Fatalf("cache write cost = %s", got)
	}
}

func TestPriceTablePatterns(t *testing.T) {
	mk := func(model, in string) Price {
		p, err := PriceInput{Model: model, Input: in, Output: in}.ToPrice()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	tbl := NewPriceTable([]Price{mk("claude-*", "1"), mk("claude-opus-*", "5"), mk("gpt-5", "2")})
	cases := map[string]string{"claude-opus-4-5": "5", "Claude-Sonnet-4": "1", "gpt-5": "2"}
	for model, want := range cases {
		p, ok := tbl.Lookup(model)
		if !ok || p.Input.PricePerMillionString() != want {
			t.Errorf("%s: got %v %v want %s", model, ok, p.Input.PricePerMillionString(), want)
		}
	}
	if _, ok := tbl.Lookup("gpt-5-mini"); ok {
		t.Error("gpt-5-mini should not match exact gpt-5")
	}
}

// ---------------------------------------------------------------- keys

func TestKeyLifecycle(t *testing.T) {
	g := newTestGateway(t, nil)
	s := g.Store()
	k, token, err := s.CreateKey(KeySpec{Name: strp("ci")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, KeyPrefix+k.ID+"_") {
		t.Fatalf("token %q does not carry id %s", token, k.ID)
	}
	if bytes.Contains(k.Hash, []byte(token)) {
		t.Fatal("hash contains token")
	}
	got, err := s.Authenticate(token)
	if err != nil || got.ID != k.ID {
		t.Fatalf("authenticate: %v", err)
	}
	// Wrong secret, same id.
	bad := token[:len(token)-2] + "AA"
	if bad == token {
		bad = token[:len(token)-2] + "BB"
	}
	if _, err = s.Authenticate(bad); err != ErrInvalidKey {
		t.Fatalf("wrong secret accepted: %v", err)
	}
	for _, junk := range []string{"", "cpk_", "cpk_x_y", "sk-123", token + "x"} {
		if _, err = s.Authenticate(junk); err != ErrInvalidKey {
			t.Errorf("%q accepted", junk)
		}
	}
	// Rotation invalidates the old token at once.
	_, token2, err := s.RotateKey(k.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(token); err != ErrInvalidKey {
		t.Fatal("old token still works after rotate")
	}
	if _, err = s.Authenticate(token2); err != nil {
		t.Fatal("new token rejected")
	}
	// Revocation applies at once.
	if _, err = s.RevokeKey(k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(token2); err != ErrInvalidKey {
		t.Fatal("revoked key still works")
	}
	if _, _, err = s.RotateKey(k.ID); err == nil {
		t.Fatal("rotating a revoked key should fail")
	}
}

func TestKeyExpiry(t *testing.T) {
	g := newTestGateway(t, nil)
	past := time.Now().Add(-time.Minute)
	_, token, err := g.Store().CreateKey(KeySpec{ExpiresAt: &past}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.Store().Authenticate(token); err != ErrInvalidKey {
		t.Fatal("expired key accepted")
	}
}

func TestKeyValidation(t *testing.T) {
	g := newTestGateway(t, nil)
	cases := []KeySpec{
		{Scopes: listp("root")},
		{IPAllowlist: listp("not-an-ip")},
		{Limits: &Limits{RPM: -1}},
		{Name: strp(strings.Repeat("x", 500))},
	}
	for i, spec := range cases {
		if _, _, err := g.Store().CreateKey(spec, "test"); err == nil {
			t.Errorf("case %d: invalid key accepted", i)
		}
	}
}

func TestKeysSurviveRestartAndSecretIsChecked(t *testing.T) {
	t.Setenv(EnvSecret, "")
	cfg := testConfig(t)
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := g.Store().CreateKey(KeySpec{Name: strp("persist")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	g.Close()

	info, err := os.Stat(filepath.Join(cfg.DataDir, secretFileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode: %v %v", err, info.Mode())
	}

	g2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g2.Store().Authenticate(token); err != nil {
		t.Fatalf("key lost after restart: %v", err)
	}
	g2.Close()

	// A different secret must not open the database.
	t.Setenv(EnvSecret, strings.Repeat("z", 40))
	if g3, err := New(cfg); err == nil {
		g3.Close()
		t.Fatal("opened with the wrong secret")
	}
}

func TestBootstrapAdminKey(t *testing.T) {
	g := newTestGateway(t, nil)
	path := filepath.Join(g.cfg.DataDir, bootstrapFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("bootstrap file mode %v", info.Mode())
	}
	k, err := g.Store().Authenticate(strings.TrimSpace(string(raw)))
	if err != nil || !k.HasScope(ScopeAdmin) {
		t.Fatalf("bootstrap key unusable: %v", err)
	}
}

// ---------------------------------------------------------------- ledger

func TestLedgerRecordsOncePerRequestID(t *testing.T) {
	g := newTestGateway(t, func(c *Config) {
		c.Pricing = []PriceInput{{Model: "m-*", Input: "1", Output: "2"}}
	})
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m-*", Input: "1", Output: "2"})); err != nil {
		t.Fatal(err)
	}
	k, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	ctx := withPrincipal(context.Background(), &Principal{Key: k})
	rec := coreusage.Record{
		RequestID: "req-1", Model: "m-large", RequestedAt: time.Now(),
		Detail: coreusage.Detail{InputTokens: 1000, OutputTokens: 500},
	}
	g.Ledger().HandleUsage(ctx, rec)
	g.Ledger().HandleUsage(ctx, rec) // duplicate delivery
	g.Ledger().Flush()

	u, err := g.Store().Usage(k.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	day := u[PeriodDay]
	if day.Requests != 1 || day.InputTokens != 1000 || day.OutputTokens != 500 {
		t.Fatalf("day totals %+v", day)
	}
	// 1000 * $1/M + 500 * $2/M = $0.002
	if day.Cost.USDString() != "0.002" {
		t.Fatalf("cost %s", day.Cost.USDString())
	}
	global, _ := g.Store().Usage(GlobalCounterID, time.Now())
	if global[PeriodAll].Requests != 1 {
		t.Fatalf("global %+v", global[PeriodAll])
	}
}

func mustPrice(t *testing.T, in PriceInput) Price {
	t.Helper()
	p, err := in.ToPrice()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLedgerIgnoresNonGatewayAndFlagsUnpriced(t *testing.T) {
	g := newTestGateway(t, nil)
	k, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	g.Ledger().HandleUsage(context.Background(), coreusage.Record{RequestID: "other", Model: "x", APIKey: "config-key", AccessProvider: "config-inline", Detail: coreusage.Detail{InputTokens: 5}})
	// Fallback path: no principal in ctx but the record names the gateway.
	g.Ledger().HandleUsage(context.Background(), coreusage.Record{RequestID: "gw", Model: "unknown-model", APIKey: principalPrefix + k.ID, AccessProvider: AccessProviderType, Detail: coreusage.Detail{InputTokens: 5}})
	g.Ledger().Flush()
	rows, _ := g.Store().RecentEntries("", 10)
	if len(rows) != 1 || rows[0].KeyID != k.ID || !rows[0].Unpriced || rows[0].Cost != 0 {
		t.Fatalf("rows %+v", rows)
	}
}

func TestLedgerConcurrentWritesAreExact(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	k, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	ctx := withPrincipal(context.Background(), &Principal{Key: k})
	var wg sync.WaitGroup
	const workers, each = 16, 250
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				g.Ledger().HandleUsage(ctx, coreusage.Record{
					RequestID: fmt.Sprintf("r-%d-%d", w, i), Model: "m", RequestedAt: time.Now(),
					Detail: coreusage.Detail{InputTokens: 10, OutputTokens: 1},
				})
			}
		}(w)
	}
	wg.Wait()
	g.Ledger().Flush()
	u, _ := g.Store().Usage(k.ID, time.Now())
	all := u[PeriodAll]
	if all.Requests != workers*each || all.InputTokens != workers*each*10 {
		t.Fatalf("totals %+v", all)
	}
	if want := Pico(workers * each * 11 * 1_000_000); all.Cost != want {
		t.Fatalf("cost %d want %d", all.Cost, want)
	}
}

func TestLedgerCloseFlushes(t *testing.T) {
	t.Setenv(EnvSecret, "")
	cfg := testConfig(t)
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	k, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	ctx := withPrincipal(context.Background(), &Principal{Key: k})
	for i := 0; i < 50; i++ {
		g.Ledger().HandleUsage(ctx, coreusage.Record{RequestID: fmt.Sprint(i), Model: "m", Detail: coreusage.Detail{InputTokens: 1}})
	}
	g.Close()
	g2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	u, _ := g2.Store().Usage(k.ID, time.Now())
	if u[PeriodAll].Requests != 50 {
		t.Fatalf("lost spend on shutdown: %+v", u[PeriodAll])
	}
}

func TestPeriodsUseTimeZone(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Manila")
	s := &Store{loc: loc}
	// 2026-12-15 17:00 UTC is 2026-12-16 01:00 in Manila.
	at := time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)
	if got := s.periodKey(PeriodDay, at); got != "d:2026-12-16" {
		t.Fatalf("day key %s", got)
	}
	if got := s.PeriodStart(PeriodWeek, at); got.Weekday() != time.Monday {
		t.Fatalf("week start %v", got)
	}
	if got := s.PeriodEnd(PeriodMonth, at); !got.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, loc)) {
		t.Fatalf("month end %v", got)
	}
}

func TestPrune(t *testing.T) {
	g := newTestGateway(t, nil)
	k, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	old := time.Now().AddDate(0, 0, -100)
	_, err := g.Store().WriteEntries([]*LedgerEntry{
		{Time: old, RequestID: "old", KeyID: k.ID, Tokens: Tokens{Input: 1}},
		{Time: time.Now(), RequestID: "new", KeyID: k.ID, Tokens: Tokens{Input: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := g.Store().Prune(time.Now(), 90)
	if err != nil || n != 1 {
		t.Fatalf("pruned %d %v", n, err)
	}
	rows, _ := g.Store().RecentEntries("", 10)
	if len(rows) != 1 || rows[0].RequestID != "new" {
		t.Fatalf("rows %+v", rows)
	}
	u, _ := g.Store().Usage(k.ID, time.Now())
	if u[PeriodAll].Requests != 2 {
		t.Fatal("all-time totals must survive pruning")
	}
}

// ---------------------------------------------------------------- middleware

type echo struct {
	KeyID    string `json:"key_id"`
	Model    string `json:"model"`
	Body     string `json:"body"`
	Provider string `json:"provider"`
}

func testEngine(g *Gateway) *gin.Engine {
	e := gin.New()
	_ = e.SetTrustedProxies(nil) // as the real server does with no trusted-proxies set
	e.Use(g.authMiddleware())
	mgr := sdkaccess.NewManager()
	mgr.SetProviders([]sdkaccess.Provider{accessProvider{}})
	h := func(c *gin.Context) {
		out := echo{}
		if res, err := mgr.Authenticate(c.Request.Context(), c.Request); err == nil && res != nil {
			out.Provider = res.Provider
		}
		if p := PrincipalFromContext(c.Request.Context()); p != nil {
			out.KeyID, out.Model = p.Key.ID, p.Model
		}
		raw, _ := c.GetRawData()
		out.Body = string(raw)
		c.JSON(http.StatusOK, out)
	}
	e.POST("/v1/chat/completions", h)
	e.POST("/v1/messages", h)
	e.POST("/v1beta/models/*action", h)
	e.GET("/v1/models", h)
	e.GET("/v1/responses", h)
	e.GET("/healthz", h)
	g.registerAdminRoutes(e)
	return e
}

func do(e *gin.Engine, method, path, token, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	req.RemoteAddr = "203.0.113.7:5555"
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	return w
}

func TestMiddlewareAuthenticates(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	k, token, _ := g.Store().CreateKey(KeySpec{}, "test")

	w := do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"gpt-5"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	var out echo
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.KeyID != k.ID || out.Provider != AccessProviderType || out.Body != `{"model":"gpt-5"}` {
		t.Fatalf("echo %+v", out)
	}

	// x-api-key works too.
	if w = do(e, http.MethodPost, "/v1/messages", "", `{}`, "X-Api-Key", token); w.Code != http.StatusOK {
		t.Fatalf("x-api-key status %d", w.Code)
	}
	// Bad key: 401 in Anthropic shape on /v1/messages.
	w = do(e, http.MethodPost, "/v1/messages", "cpk_aaaaaaaaaaaaa_"+strings.Repeat("a", 43), `{}`)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"authentication_error"`) {
		t.Fatalf("bad key: %d %s", w.Code, w.Body)
	}
	// Key in the URL is refused even when valid.
	if w = do(e, http.MethodPost, "/v1beta/models/gemini-2.5-pro:generateContent?key="+token, "", `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("query key: %d", w.Code)
	}
	// Two different credentials are refused.
	if w = do(e, http.MethodPost, "/v1/chat/completions", token, `{}`, "X-Api-Key", "other"); w.Code != http.StatusUnauthorized {
		t.Fatalf("mixed creds: %d", w.Code)
	}
	// Non-gateway credentials pass through to the normal auth layer.
	w = do(e, http.MethodPost, "/v1/chat/completions", "config-key", `{}`)
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK || out.KeyID != "" {
		t.Fatalf("pass-through: %d %+v", w.Code, out)
	}
	// Unguarded paths are untouched.
	if w = do(e, http.MethodGet, "/healthz", "cpk_bogus", ""); w.Code != http.StatusOK {
		t.Fatalf("healthz: %d", w.Code)
	}
}

func TestMiddlewareRequireGatewayKeys(t *testing.T) {
	g := newTestGateway(t, func(c *Config) { c.RequireGatewayKeys = true })
	e := testEngine(g)
	if w := do(e, http.MethodPost, "/v1/chat/completions", "config-key", `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", w.Code)
	}
	if w := do(e, http.MethodPost, "/v1/chat/completions", "", `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("no key status %d", w.Code)
	}
}

func TestMiddlewareRevokeIsImmediate(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	k, token, _ := g.Store().CreateKey(KeySpec{}, "test")
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	_, _ = g.Store().RevokeKey(k.ID)
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key status %d", w.Code)
	}
}

func TestMiddlewareIPAllowlist(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{IPAllowlist: listp("198.51.100.0/24")}, "test")
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`); w.Code != http.StatusForbidden {
		t.Fatalf("outside allowlist: %d", w.Code)
	}
	// X-Forwarded-For from an untrusted client must not unlock the key.
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`, "X-Forwarded-For", "198.51.100.9"); w.Code != http.StatusForbidden {
		t.Fatalf("spoofed XFF: %d", w.Code)
	}
	_, token2, _ := g.Store().CreateKey(KeySpec{IPAllowlist: listp("203.0.113.7")}, "test")
	if w := do(e, http.MethodPost, "/v1/chat/completions", token2, `{}`); w.Code != http.StatusOK {
		t.Fatalf("inside allowlist: %d", w.Code)
	}
}

func TestMiddlewareModelAllowlist(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{
		AllowedModels: listp("claude-*", "gemini-2.5-pro"),
		DeniedModels:  listp("claude-opus-*"),
	}, "test")
	cases := []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/v1/chat/completions", `{"model":"claude-sonnet-4-5"}`, 200},
		{http.MethodPost, "/v1/chat/completions", `{"model":"CLAUDE-SONNET-4-5"}`, 200},
		{http.MethodPost, "/v1/chat/completions", `{"model":"claude-opus-4-5"}`, 403},
		{http.MethodPost, "/v1/chat/completions", `{"model":"gpt-5"}`, 403},
		{http.MethodPost, "/v1/chat/completions", `{"messages":[]}`, 403},
		{http.MethodPost, "/v1/chat/completions", `not json`, 403},
		{http.MethodPost, "/v1beta/models/gemini-2.5-pro:generateContent", `{}`, 200},
		{http.MethodPost, "/v1beta/models/gemini-2.5-flash:generateContent", `{}`, 403},
		{http.MethodGet, "/v1/models", ``, 200},
	}
	for _, c := range cases {
		w := do(e, c.method, c.path, token, c.body)
		if w.Code != c.want {
			t.Errorf("%s %s %s: got %d want %d (%s)", c.method, c.path, c.body, w.Code, c.want, w.Body)
		}
	}
	// Websockets cannot be checked per message, so they are refused.
	if w := do(e, http.MethodGet, "/v1/responses", token, "", "Upgrade", "websocket", "Connection", "Upgrade"); w.Code != http.StatusForbidden {
		t.Fatalf("websocket: %d", w.Code)
	}
}

func TestMiddlewareMultipartModel(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("whisper-1")}, "test")
	body := "--XX\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1\r\n--XX--\r\n"
	w := do(e, http.MethodPost, "/v1/chat/completions", token, body, "Content-Type", "multipart/form-data; boundary=XX")
	if w.Code != http.StatusOK {
		t.Fatalf("multipart: %d %s", w.Code, w.Body)
	}
}

func TestMiddlewareManagementKeyCannotInfer(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeUsageRead)}, "test")
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`); w.Code != http.StatusForbidden {
		t.Fatalf("status %d", w.Code)
	}
}

func TestMiddlewareFailedAuthThrottle(t *testing.T) {
	g := newTestGateway(t, func(c *Config) { c.FailedAuthPerMinute = 3 })
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{}, "test")
	bad := "cpk_aaaaaaaaaaaaa_" + strings.Repeat("a", 43)
	for i := 0; i < 3; i++ {
		if w := do(e, http.MethodPost, "/v1/chat/completions", bad, `{}`); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	w := do(e, http.MethodPost, "/v1/chat/completions", token, `{}`)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("throttle: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestProviderWithoutPrincipal(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer cpk_forged")
	_, err := accessProvider{}.Authenticate(req.Context(), req)
	if err == nil || !sdkaccess.IsAuthErrorCode(err, sdkaccess.AuthErrorCodeNotHandled) {
		t.Fatalf("provider accepted a request the middleware never saw: %v", err)
	}
}

// ---------------------------------------------------------------- admin

func TestAdminScopes(t *testing.T) {
	g := newTestGateway(t, nil)
	a := g.Admin()
	admin, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	writer, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysRead, ScopeKeysWrite)}, "test")
	reader, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysRead)}, "test")

	if _, err := a.CreateKey(reader, KeyRequest{}); err == nil {
		t.Fatal("reader created a key")
	}
	if _, err := a.CreateKey(writer, KeyRequest{Scopes: listp(ScopeAdmin)}); err == nil {
		t.Fatal("writer granted admin")
	}
	if _, err := a.UpdateKey(writer, writer.ID, KeyRequest{Scopes: listp(ScopeAdmin)}); err == nil {
		t.Fatal("writer raised its own scopes")
	}
	if _, err := a.RotateKey(writer, admin.ID); err == nil {
		t.Fatal("writer rotated the admin key")
	}
	if _, err := a.RevokeKey(writer, admin.ID, true); err == nil {
		t.Fatal("writer revoked the admin key")
	}
	res, err := a.CreateKey(writer, KeyRequest{Name: strp("app"), Limits: &LimitsInput{DailyUSD: "5"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.APIKey == "" || res.Key.Limits.DailyUSD != "5" {
		t.Fatalf("create result %+v", res)
	}
	if _, err = a.RevokeKey(writer, res.Key.ID, false); err != ErrConfirmRequired {
		t.Fatalf("revoke without confirm: %v", err)
	}
	if _, err = a.RevokeKey(writer, res.Key.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Usage(writer, "", 0); err == nil {
		t.Fatal("writer read usage without usage:read")
	}
	if _, err = a.CreateKey(writer, KeyRequest{Limits: &LimitsInput{DailyUSD: "-3"}}); err == nil {
		t.Fatal("negative budget accepted")
	}
}

func TestAdminHTTP(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, adminToken, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	_, inferToken, _ := g.Store().CreateKey(KeySpec{}, "test")

	if w := do(e, http.MethodGet, AdminBasePath+"/keys", inferToken, ""); w.Code != http.StatusForbidden {
		t.Fatalf("inference key on admin: %d", w.Code)
	}
	if w := do(e, http.MethodGet, AdminBasePath+"/keys", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no key on admin: %d", w.Code)
	}
	w := do(e, http.MethodPost, AdminBasePath+"/keys", adminToken, `{"name":"app","allowed_models":["gpt-*"],"limits":{"monthly_usd":"20"}}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created NewKeyResult
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if !strings.HasPrefix(created.APIKey, KeyPrefix) {
		t.Fatalf("no key returned: %s", w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("secret response must not be cacheable")
	}
	w = do(e, http.MethodGet, AdminBasePath+"/keys", adminToken, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), created.APIKey) || strings.Contains(w.Body.String(), `"hash"`) {
		t.Fatalf("list leaks secrets or failed: %d %s", w.Code, w.Body)
	}
	if w = do(e, http.MethodPost, AdminBasePath+"/keys", adminToken, `{"bogus":1}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", w.Code)
	}
	if w = do(e, http.MethodPost, AdminBasePath+"/keys/"+created.Key.ID+"/revoke", adminToken, `{}`); w.Code != http.StatusPreconditionRequired {
		t.Fatalf("revoke without confirm: %d", w.Code)
	}
	if w = do(e, http.MethodPut, AdminBasePath+"/prices", adminToken, `{"model":"gpt-*","input":"1.25","output":"10"}`); w.Code != http.StatusOK {
		t.Fatalf("set price: %d %s", w.Code, w.Body)
	}
	if w = do(e, http.MethodGet, AdminBasePath+"/usage?days=7", adminToken, ""); w.Code != http.StatusOK {
		t.Fatalf("usage: %d %s", w.Code, w.Body)
	}
	if w = do(e, http.MethodGet, AdminBasePath+"/audit", adminToken, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "keys.create") {
		t.Fatalf("audit: %d %s", w.Code, w.Body)
	}
}

func TestConfigLoading(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "config.yaml")
	gwPath := filepath.Join(dir, "gateway.yaml")
	_ = os.WriteFile(main, []byte("port: 8317\n"), 0o600)
	t.Setenv(EnvConfigPath, "")
	if p, _ := FindConfig(main, ""); p != "" {
		t.Fatal("found a config that does not exist")
	}
	_ = os.WriteFile(gwPath, []byte("enabled: true\ntime-zone: Asia/Manila\npricing:\n  - model: gpt-5\n    input: \"1.25\"\n    output: \"10\"\n"), 0o600)
	p, err := FindConfig(main, "")
	if err != nil || p != gwPath {
		t.Fatalf("find: %q %v", p, err)
	}
	cfg, err := LoadConfig(p, filepath.Join(dir, "auths"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != filepath.Join(dir, "auths", "gateway") || cfg.Location().String() != "Asia/Manila" || cfg.LedgerRetentionDays != 90 {
		t.Fatalf("cfg %+v", cfg)
	}
	_ = os.WriteFile(gwPath, []byte("enabled: true\nunknown-field: 1\n"), 0o600)
	if _, err = LoadConfig(gwPath, dir); err == nil {
		t.Fatal("unknown field accepted")
	}
	_ = os.WriteFile(gwPath, []byte("enabled: true\npricing:\n  - model: x\n    input: \"-1\"\n"), 0o600)
	if _, err = LoadConfig(gwPath, dir); err == nil {
		t.Fatal("bad price accepted")
	}
}
