package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// comboEngine is a stand-in for CLIProxyAPI: a logger that names every
// request (as the real one does, also for combo attempts), the gateway
// middleware, and a fake provider whose behaviour depends on the model.
func comboEngine(t *testing.T, g *Gateway, calls *[]string) *gin.Engine {
	t.Helper()
	e := gin.New()
	_ = e.SetTrustedProxies(nil)
	e.Use(func(c *gin.Context) {
		id, _ := logging.GenerateRequestID()
		c.Request = c.Request.WithContext(logging.WithRequestID(c.Request.Context(), id))
		c.Next()
	})
	e.Use(g.authMiddleware())
	h := func(c *gin.Context) {
		model, _, _ := readModel(c)
		if calls != nil {
			*calls = append(*calls, model)
		}
		if p := PrincipalFromContext(c.Request.Context()); p != nil {
			c.Header("X-Test-Key", p.Key.ID)
		}
		publish := func(failed bool, in, out int64) {
			p := PrincipalFromContext(c.Request.Context())
			if p == nil {
				return
			}
			trace := logging.GetRequestID(c.Request.Context())
			// Like the real server: a fresh context with only the request id.
			ctx := logging.WithRequestID(context.Background(), trace)
			g.Ledger().HandleUsage(ctx, coreusage.Record{RequestID: trace + model, TraceID: trace, Model: model,
				APIKey: principalPrefix + p.Key.ID, AccessProvider: AccessProviderType, RequestedAt: time.Now(), Failed: failed,
				Detail: coreusage.Detail{InputTokens: in, OutputTokens: out}})
		}
		switch model {
		case "bad-429":
			publish(true, 0, 0)
			c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{"message": "slow down", "type": "rate_limit_error"}})
		case "fail-500":
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "boom"}})
		case "bad-400":
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "messages: field required", "type": "invalid_request_error"}})
		case "missing":
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "The model `missing` does not exist", "code": "model_not_found"}})
		case "empty":
			c.Status(http.StatusOK)
		case "slow":
			select {
			case <-c.Request.Context().Done():
			case <-time.After(5 * time.Second):
				c.JSON(http.StatusOK, gin.H{"model": "slow"})
			}
		default:
			publish(false, 100, 10)
			c.Header("Content-Type", "text/event-stream")
			c.Status(http.StatusOK)
			c.Writer.Flush() // headers only: must not commit the attempt
			for i := 0; i < 3; i++ {
				_, _ = c.Writer.Write([]byte("data: {\"model\":\"" + model + "\",\"i\":" + string(rune('0'+i)) + "}\n\n"))
				c.Writer.Flush()
			}
		}
	}
	e.POST("/v1/chat/completions", h)
	e.POST("/v1beta/models/*action", h)
	g.registerAdminRoutes(e)
	g.engine = e
	return e
}

func saveCombo(t *testing.T, g *Gateway, c Combo) {
	t.Helper()
	if _, err := g.combos.save(c); err != nil {
		t.Fatal(err)
	}
}

func chat(e *gin.Engine, token, model string) *httptest.ResponseRecorder {
	return do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"max_tokens":10}`)
}

func TestComboValidationAndNesting(t *testing.T) {
	g := newTestGateway(t, nil)
	cs := g.combos
	for _, bad := range []Combo{
		{Name: "Bad Name", Targets: []ComboTarget{{Model: "a"}}},
		{Name: "x", Strategy: "random", Targets: []ComboTarget{{Model: "a"}}},
		{Name: "x"},
		{Name: "x", Targets: []ComboTarget{{Model: "gpt-*"}}},
		{Name: "x", Targets: []ComboTarget{{Model: "a"}}, FirstByteSeconds: 99999},
		{Name: "x", Targets: []ComboTarget{{Model: "combo/nope"}}},
		{Name: "self", Targets: []ComboTarget{{Model: "combo/self"}}},
	} {
		if _, err := cs.save(bad); err == nil {
			t.Errorf("save %+v should fail", bad)
		}
	}
	saveCombo(t, g, Combo{Name: "inner", Targets: []ComboTarget{{Model: "b"}, {Model: "c"}}})
	saveCombo(t, g, Combo{Name: "outer", Targets: []ComboTarget{{Model: "a"}, {Model: "combo/inner"}, {Model: "d"}}})
	_, flat, _ := cs.get("outer")
	var names []string
	for _, f := range flat {
		names = append(names, f.Model)
	}
	if strings.Join(names, ",") != "a,b,c,d" {
		t.Fatalf("flattened %v", names)
	}
	// A change that would make a cycle through another combo is refused.
	if _, err := cs.save(Combo{Name: "inner", Targets: []ComboTarget{{Model: "combo/outer"}}}); err == nil {
		t.Fatal("cycle through outer accepted")
	}
	// Deleting a combo another one uses is refused.
	if err := cs.remove("inner"); err == nil {
		t.Fatal("deleted a combo in use")
	}
	// Depth limit.
	saveCombo(t, g, Combo{Name: "l4", Targets: []ComboTarget{{Model: "z"}}})
	saveCombo(t, g, Combo{Name: "l3", Targets: []ComboTarget{{Model: "combo/l4"}}})
	saveCombo(t, g, Combo{Name: "l2", Targets: []ComboTarget{{Model: "combo/l3"}}})
	if _, err := cs.save(Combo{Name: "l1", Targets: []ComboTarget{{Model: "combo/l2"}}}); err == nil {
		t.Fatal("four levels accepted")
	}
	// Target cap after expansion.
	many := make([]ComboTarget, 15)
	for i := range many {
		many[i] = ComboTarget{Model: "m" + string(rune('a'+i))}
	}
	saveCombo(t, g, Combo{Name: "big", Targets: many})
	if _, err := cs.save(Combo{Name: "bigger", Targets: []ComboTarget{{Model: "combo/big"}, {Model: "combo/big"}}}); err == nil {
		t.Fatal("30 targets accepted")
	}
	// Survives a restart.
	g2combos, err := newComboSet(g.Store())
	if err != nil || g2combos.lookup("combo/outer") == nil {
		t.Fatalf("reload: %v", err)
	}
}

func TestComboFallbackStreamsFromFirstGoodTarget(t *testing.T) {
	g := newTestGateway(t, nil)
	var calls []string
	e := comboEngine(t, g, &calls)
	saveCombo(t, g, Combo{Name: "fast", Targets: []ComboTarget{{Model: "bad-429"}, {Model: "fail-500"}, {Model: "good"}}})
	_, token, _ := g.Store().CreateKey(KeySpec{}, "test")
	r := chat(e, token, "fast")
	if r.Code != http.StatusOK {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if r.Header().Get("X-Gateway-Target") != "good" || r.Header().Get("X-Gateway-Attempts") != "3" || r.Header().Get("X-Gateway-Combo") != "fast" {
		t.Fatalf("headers %v", r.Header())
	}
	if strings.Count(r.Body.String(), `"model":"good"`) != 3 || strings.Contains(r.Body.String(), "slow down") {
		t.Fatalf("body %q", r.Body.String())
	}
	if strings.Join(calls, ",") != "bad-429,fail-500,good" {
		t.Fatalf("calls %v", calls)
	}
	// combo/<name> works too.
	if r := chat(e, token, "combo/fast"); r.Code != http.StatusOK {
		t.Fatalf("combo/ prefix: %d", r.Code)
	}
}

func TestComboDecisionTable(t *testing.T) {
	g := newTestGateway(t, nil)
	var calls []string
	e := comboEngine(t, g, &calls)
	_, token, _ := g.Store().CreateKey(KeySpec{}, "test")

	saveCombo(t, g, Combo{Name: "stop", Targets: []ComboTarget{{Model: "bad-400"}, {Model: "good"}}})
	r := chat(e, token, "stop")
	if r.Code != http.StatusBadRequest || r.Header().Get("X-Gateway-Attempts") != "1" || !strings.Contains(r.Body.String(), "field required") {
		t.Fatalf("plain 400 should stop: %d %v %s", r.Code, r.Header(), r.Body.String())
	}

	saveCombo(t, g, Combo{Name: "unknown", Targets: []ComboTarget{{Model: "missing"}, {Model: "good"}}})
	if r := chat(e, token, "unknown"); r.Code != http.StatusOK || r.Header().Get("X-Gateway-Target") != "good" {
		t.Fatalf("model-not-found 400 should move on: %d %s", r.Code, r.Body.String())
	}

	saveCombo(t, g, Combo{Name: "hollow", Targets: []ComboTarget{{Model: "empty"}, {Model: "good"}}})
	if r := chat(e, token, "hollow"); r.Code != http.StatusOK || r.Header().Get("X-Gateway-Target") != "good" {
		t.Fatalf("empty answer should move on: %d", r.Code)
	}

	saveCombo(t, g, Combo{Name: "same", MaxAttempts: 2, Targets: []ComboTarget{{Model: "bad-429"}, {Model: "bad-429"}}})
	r = chat(e, token, "same")
	if r.Code != http.StatusTooManyRequests || !strings.Contains(r.Body.String(), "slow down") {
		t.Fatalf("all-429 should pass the 429 through: %d %s", r.Code, r.Body.String())
	}

	saveCombo(t, g, Combo{Name: "mixed", Targets: []ComboTarget{{Model: "bad-429"}, {Model: "fail-500"}}})
	r = chat(e, token, "mixed")
	if r.Code != http.StatusBadGateway || !strings.Contains(r.Body.String(), "bad-429: 429; fail-500: 500") {
		t.Fatalf("mixed failures: %d %s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "boom") {
		t.Fatal("upstream error text leaked into the summary")
	}
}

func TestComboFirstByteTimeout(t *testing.T) {
	g := newTestGateway(t, nil)
	e := comboEngine(t, g, nil)
	_, token, _ := g.Store().CreateKey(KeySpec{}, "test")
	saveCombo(t, g, Combo{Name: "t", FirstByteSeconds: 1, Targets: []ComboTarget{{Model: "slow"}, {Model: "good"}}})
	start := time.Now()
	r := chat(e, token, "t")
	if r.Code != http.StatusOK || r.Header().Get("X-Gateway-Target") != "good" {
		t.Fatalf("%d %v", r.Code, r.Header())
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("took %v", el)
	}
}

func TestComboAllowlists(t *testing.T) {
	g := newTestGateway(t, nil)
	var calls []string
	e := comboEngine(t, g, &calls)
	saveCombo(t, g, Combo{Name: "fast", Targets: []ComboTarget{{Model: "bad-429"}, {Model: "good"}, {Model: "good-2"}}})

	// Not granted the combo: only targets the key may use on their own.
	_, tok, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("good-*")}, "test")
	calls = nil
	r := chat(e, tok, "fast")
	if r.Code != http.StatusOK || strings.Join(calls, ",") != "good-2" {
		t.Fatalf("filtered plan: %d %v", r.Code, calls)
	}
	// Granted the combo: all targets except denied ones.
	_, tok2, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("other"), AllowedCombos: listp("fast"), DeniedModels: listp("good")}, "test")
	calls = nil
	if r := chat(e, tok2, "fast"); r.Code != http.StatusOK || strings.Join(calls, ",") != "bad-429,good-2" {
		t.Fatalf("granted plan: %d %v", r.Code, calls)
	}
	// Nothing allowed.
	_, tok3, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("other")}, "test")
	if r := chat(e, tok3, "fast"); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "combo_not_allowed") {
		t.Fatalf("no target: %d %s", r.Code, r.Body.String())
	}
	// A model a restricted key may not use is still refused outside a combo.
	if r := chat(e, tok3, "good"); r.Code != http.StatusForbidden {
		t.Fatalf("direct model: %d", r.Code)
	}
}

func TestComboStrategies(t *testing.T) {
	g := newTestGateway(t, nil)
	saveCombo(t, g, Combo{Name: "rr", Strategy: StrategyRoundRobin, MaxAttempts: 3, Targets: []ComboTarget{{Model: "a"}, {Model: "b"}, {Model: "c"}}})
	k := &Key{}
	r := g.combos.lookup("rr")
	var firsts []string
	for i := 0; i < 4; i++ {
		firsts = append(firsts, r.plan(k)[0])
	}
	if strings.Join(firsts, "") != "abca" {
		t.Fatalf("round robin %v", firsts)
	}
	saveCombo(t, g, Combo{Name: "w", Strategy: StrategyWeighted, MaxAttempts: 2, Targets: []ComboTarget{{Model: "heavy", Weight: 9}, {Model: "light", Weight: 1}}})
	w := g.combos.lookup("w")
	heavy := 0
	for i := 0; i < 2000; i++ {
		p := w.plan(k)
		if len(p) != 2 || p[0] == p[1] {
			t.Fatalf("weighted plan %v", p)
		}
		if p[0] == "heavy" {
			heavy++
		}
	}
	if heavy < 1650 || heavy > 1950 {
		t.Fatalf("heavy first %d/2000", heavy)
	}
}

func TestRewriteModelShapes(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/combo%2Ffast:streamGenerateContent?alt=sse", nil)
	req.URL.Path = "/v1beta/models/fast:streamGenerateContent"
	u, _, err := rewriteModel(req, nil, shapeGeminiPath, "gemini-2.5-pro")
	if err != nil || u.Path != "/v1beta/models/gemini-2.5-pro:streamGenerateContent" || u.RawQuery != "alt=sse" {
		t.Fatalf("gemini: %v %v", err, u)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/x?model=fast&a=1", nil)
	u, _, _ = rewriteModel(req, nil, shapeQuery, "real")
	if q, _ := url.ParseQuery(u.RawQuery); q.Get("model") != "real" || q.Get("a") != "1" {
		t.Fatalf("query: %v", u)
	}
	body := []byte(`{"model":"fast","max_tokens":12345678901234567890,"stream":true}`)
	_, out, err := rewriteModel(httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil), body, shapeJSON, "real")
	var m map[string]json.RawMessage
	if err != nil || json.Unmarshal(out, &m) != nil || string(m["model"]) != `"real"` || string(m["max_tokens"]) != "12345678901234567890" {
		t.Fatalf("json: %v %s", err, out)
	}
	mp := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", nil)
	mp.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	if detectShape(mp, []byte("--x")) != shapeNone {
		t.Fatal("multipart should not be rewritten")
	}
}

func TestComboBudgetHoldSettledAcrossAttempts(t *testing.T) {
	g := newTestGateway(t, nil)
	for _, m := range []string{"bad-429", "good"} {
		if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: m, Input: "1", Output: "1"})); err != nil {
			t.Fatal(err)
		}
	}
	e := comboEngine(t, g, nil)
	saveCombo(t, g, Combo{Name: "fast", Targets: []ComboTarget{{Model: "unpriced"}, {Model: "bad-429"}, {Model: "good"}}})
	lim := Limits{DailyUSD: 1_000_000_000_000, RPM: 10}
	k, token, _ := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	r := chat(e, token, "fast")
	if r.Code != http.StatusOK || r.Header().Get("X-Gateway-Target") != "good" {
		t.Fatalf("%d %v %s", r.Code, r.Header(), r.Body.String())
	}
	g.Ledger().Flush()
	live := g.Limiter().Live(k.ID)
	if live.OutstandingHolds != 0 || live.RequestsLastMin != 1 || live.TokensLastMin != 110 {
		t.Fatalf("one admission, settled by the good attempt: %+v", live)
	}
	g.Limiter().mu.Lock()
	n := len(g.Limiter().byTrace)
	g.Limiter().mu.Unlock()
	if n != 0 {
		t.Fatalf("trace index leaked %d entries", n)
	}
	u, _ := g.Store().Usage(k.ID, time.Now())
	if u[PeriodDay].Requests != 2 || u[PeriodDay].Failed != 1 {
		t.Fatalf("ledger %+v", u[PeriodDay])
	}
}

func TestComboAdminHTTP(t *testing.T) {
	g := newTestGateway(t, nil)
	e := comboEngine(t, g, nil)
	_, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	_, reader, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeCombosRead)}, "test")
	body := `{"strategy":"priority","targets":[{"model":"bad-429"},{"model":"good"}],"first_byte_seconds":30}`
	if r := do(e, http.MethodPut, "/gateway/admin/combos/fast", reader, body); r.Code != http.StatusForbidden {
		t.Fatalf("reader saved a combo: %d", r.Code)
	}
	if r := do(e, http.MethodPut, "/gateway/admin/combos/fast", admin, `{"name":"other","targets":[{"model":"a"}]}`); r.Code != http.StatusBadRequest {
		t.Fatalf("name mismatch: %d", r.Code)
	}
	if r := do(e, http.MethodPut, "/gateway/admin/combos/fast", admin, body); r.Code != http.StatusOK {
		t.Fatalf("save: %d %s", r.Code, r.Body.String())
	}
	if r := do(e, http.MethodGet, "/gateway/admin/combos", reader, ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"resolved_targets"`) {
		t.Fatalf("list: %d %s", r.Code, r.Body.String())
	}
	if r := do(e, http.MethodGet, "/gateway/admin/combos/fast/resolve", reader, ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"targets":["bad-429","good"]`) {
		t.Fatalf("resolve: %d %s", r.Code, r.Body.String())
	}
	if r := do(e, http.MethodDelete, "/gateway/admin/combos/fast", admin, ""); r.Code != http.StatusPreconditionRequired {
		t.Fatalf("delete without confirm: %d", r.Code)
	}
	if r := do(e, http.MethodDelete, "/gateway/admin/combos/fast?confirm=true", admin, ""); r.Code != http.StatusOK {
		t.Fatalf("delete: %d", r.Code)
	}
	if g.combos.lookup("fast") != nil {
		t.Fatal("still there")
	}
}

// A client cannot make the gateway treat its request as a combo attempt:
// the inner pass lives in the request context, which no header or body
// reaches, and combos need a gateway key.
func TestComboNeedsGatewayKeyAndInnerPassIsContextOnly(t *testing.T) {
	g := newTestGateway(t, nil)
	e := comboEngine(t, g, nil)
	saveCombo(t, g, Combo{Name: "fast", Targets: []ComboTarget{{Model: "good"}}})
	// Without a gateway key the request is left to the core's own auth and
	// is not expanded as a combo.
	if r := chat(e, "", "fast"); r.Header().Get("X-Gateway-Combo") != "" || r.Header().Get("X-Test-Key") != "" {
		t.Fatalf("keyless request ran as a combo: %v", r.Header())
	}
	r := do(e, http.MethodPost, "/v1/chat/completions", "", `{"model":"good"}`, "X-Gateway-Combo", "fast", "X-Gateway-Inner", "1")
	if r.Header().Get("X-Test-Key") != "" || r.Header().Get("X-Gateway-Target") != "" {
		t.Fatalf("forged headers gave a principal: %v", r.Header())
	}
}
