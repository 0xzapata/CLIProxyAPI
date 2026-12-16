package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// These tests cover the findings of the security review: ways a request
// could name one model to the gateway and another to the handler, or reach
// a model or budget without being checked.

func TestModelCannotBeSmuggledPastAllowlist(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	_, token, _ := g.Store().CreateKey(KeySpec{
		AllowedModels: listp("claude-*"),
		DeniedModels:  listp("claude-opus-*"),
	}, "test")
	cases := []struct {
		name, path, body string
		want             int
	}{
		{"plain", "/v1/chat/completions", `{"model":"claude-sonnet-4-5"}`, 200},
		{"query differs from body", "/v1/chat/completions?model=claude-sonnet-4-5", `{"model":"gpt-5"}`, 400},
		{"query only", "/v1/chat/completions?model=claude-sonnet-4-5", `{}`, 200},
		{"query only, not allowed", "/v1/chat/completions?model=gpt-5", `{}`, 403},
		{"duplicate key", "/v1/chat/completions", `{"model":"claude-sonnet-4-5","model":"gpt-5"}`, 400},
		{"case variant key", "/v1/chat/completions", `{"model":"claude-sonnet-4-5","Model":"gpt-5"}`, 400},
		{"null model", "/v1/chat/completions", `{"model":null}`, 400},
		{"number model", "/v1/chat/completions", `{"model":5}`, 400},
		{"trailing object", "/v1/chat/completions", `{"model":"claude-sonnet-4-5"}{"model":"gpt-5"}`, 400},
		{"suffix on denied model", "/v1/chat/completions", `{"model":"claude-opus-4-5(high)"}`, 403},
		{"suffix on allowed model", "/v1/chat/completions", `{"model":"claude-sonnet-4-5(high)"}`, 200},
		{"suffix on unlisted model", "/v1/chat/completions", `{"model":"gpt-5(high)"}`, 403},
		{"gemini path with body model", "/v1beta/models/claude-sonnet-4-5:generateContent", `{"model":"x","model":"y"}`, 400},
	}
	for _, c := range cases {
		if w := do(e, http.MethodPost, c.path, token, c.body); w.Code != c.want {
			t.Errorf("%s: got %d want %d (%s)", c.name, w.Code, c.want, w.Body)
		}
	}
}

func TestBudgetKeyNeedsAModel(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	lim := Limits{DailyUSD: 1_000_000_000_000}
	_, token, _ := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	e := testEngine(g)
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":null}`); w.Code != http.StatusBadRequest {
		t.Fatalf("null model: %d %s", w.Code, w.Body)
	}
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{"messages":[]}`); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), "model_required") {
		t.Fatalf("no model: %d %s", w.Code, w.Body)
	}
	body := "--XX\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nabc\r\n--XX--\r\n"
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, body, "Content-Type", "multipart/form-data; boundary=XX"); w.Code != http.StatusForbidden {
		t.Fatalf("multipart with no model: %d %s", w.Code, w.Body)
	}
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"m","max_tokens":1,"max_tokens":999999}`); w.Code != http.StatusBadRequest {
		t.Fatalf("duplicate max_tokens: %d %s", w.Code, w.Body)
	}
	if w := do(e, http.MethodPost, "/v1/chat/completions", token, `{"model":"m","max_tokens":10}`); w.Code != http.StatusOK {
		t.Fatalf("normal request: %d %s", w.Code, w.Body)
	}
}

func TestWebsocketOnlyRefusedForLimitedKeys(t *testing.T) {
	g := newTestGateway(t, nil)
	admin, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	if _, err := g.Admin().SaveCombo(admin, Combo{Name: "fast", Targets: []ComboTarget{{Model: "a"}, {Model: "b"}}}); err != nil {
		t.Fatal(err)
	}
	e := testEngine(g)
	_, open, _ := g.Store().CreateKey(KeySpec{}, "test")
	_, limited, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("a")}, "test")
	ws := []string{"Upgrade", "websocket", "Connection", "Upgrade"}
	if w := do(e, http.MethodGet, "/v1/responses", open, "", ws...); w.Code != http.StatusOK {
		t.Fatalf("open key websocket with a combo saved: %d %s", w.Code, w.Body)
	}
	if w := do(e, http.MethodGet, "/v1/responses", limited, "", ws...); w.Code != http.StatusForbidden {
		t.Fatalf("limited key websocket: %d", w.Code)
	}
}

func TestRealtimeMintRefusedForBoundedKeys(t *testing.T) {
	g := newTestGateway(t, nil)
	e := testEngine(g)
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	e.POST("/v1/realtime/client_secrets", ok)
	e.POST("/v1/realtime/sessions", ok)
	_, open, _ := g.Store().CreateKey(KeySpec{}, "test")
	lim := Limits{RPM: 100}
	_, limited, _ := g.Store().CreateKey(KeySpec{Limits: &lim}, "test")
	_, allow, _ := g.Store().CreateKey(KeySpec{AllowedModels: listp("gpt-realtime")}, "test")
	for _, p := range []string{"/v1/realtime/client_secrets", "/v1/realtime/sessions"} {
		if w := do(e, http.MethodPost, p, open, `{"model":"gpt-realtime"}`); w.Code != http.StatusOK {
			t.Errorf("%s open key: %d %s", p, w.Code, w.Body)
		}
		for _, tok := range []string{limited, allow} {
			if w := do(e, http.MethodPost, p, tok, `{"model":"gpt-realtime"}`); w.Code != http.StatusForbidden ||
				!strings.Contains(w.Body.String(), "realtime_not_allowed") {
				t.Errorf("%s bounded key: %d %s", p, w.Code, w.Body)
			}
		}
	}
}

func TestKeysCannotLoosenThemselves(t *testing.T) {
	g := newTestGateway(t, nil)
	a := g.Admin()
	admin, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	writer, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysRead, ScopeKeysWrite)}, "test")
	ips := []string{"10.0.0.0/8"}
	bounded, _, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysRead, ScopeKeysWrite), IPAllowlist: &ips}, "test")

	if _, err := a.UpdateKey(writer, writer.ID, KeyRequest{Name: strp("renamed")}); err == nil {
		t.Fatal("a non-admin key edited itself")
	}
	if _, err := a.UpdateKey(bounded, bounded.ID, KeyRequest{IPAllowlist: listp()}); err == nil {
		t.Fatal("a bounded key removed its own IP allowlist")
	}
	if _, err := a.CreateKey(bounded, KeyRequest{Name: strp("escape")}); err == nil {
		t.Fatal("a bounded key created an unbounded key")
	}
	other, _, _ := g.Store().CreateKey(KeySpec{}, "test")
	if _, err := a.UpdateKey(bounded, other.ID, KeyRequest{Name: strp("x")}); err == nil {
		t.Fatal("a bounded key edited another key")
	}
	// Rotating or revoking itself is still fine, and the limits stay.
	res, err := a.RotateKey(bounded, bounded.ID)
	if err != nil || len(res.Key.IPAllowlist) != 1 {
		t.Fatalf("self rotate: %v %+v", err, res.Key)
	}
	if _, err := a.UpdateKey(admin, admin.ID, KeyRequest{Name: strp("root")}); err != nil {
		t.Fatalf("admin edits itself: %v", err)
	}
	if _, err := a.UpdateKey(writer, other.ID, KeyRequest{Name: strp("app")}); err != nil {
		t.Fatalf("writer edits a key it may manage: %v", err)
	}
}

func TestComboHoldNotFreedByFailedAttempt(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	k := limitedKey(t, g, Limits{DailyUSD: 1_000_000_000_000})
	l := g.Limiter()
	adm, den := l.AdmitTraced(k, "m", []byte(`{"model":"m","max_tokens":100}`), "outer")
	if den != nil || adm == nil || adm.hold == nil {
		t.Fatalf("admit: %+v %+v", adm, den)
	}
	l.linkAttempt(adm.hold, "attempt-1")
	l.EntryRecorded(&LedgerEntry{KeyID: k.ID, TraceID: "attempt-1", Failed: true, Tokens: Tokens{Input: 50}})
	if l.Live(k.ID).HeldTokens == 0 {
		t.Fatal("a failed combo attempt that used tokens freed the hold")
	}
	l.linkAttempt(adm.hold, "attempt-2")
	l.EntryRecorded(&LedgerEntry{KeyID: k.ID, TraceID: "attempt-2", Tokens: Tokens{Input: 50, Output: 5}})
	if l.Live(k.ID).HeldTokens != 0 {
		t.Fatal("the successful attempt did not settle the hold")
	}
	adm.Finish()
}

func TestUnstoredEntryDoesNotSettleHold(t *testing.T) {
	g := newTestGateway(t, nil)
	if err := g.Store().SetPrice(mustPrice(t, PriceInput{Model: "m", Input: "1", Output: "1"})); err != nil {
		t.Fatal(err)
	}
	k := limitedKey(t, g, Limits{DailyUSD: 1_000_000_000_000})
	l := g.Limiter()
	adm, _ := l.AdmitTraced(k, "m", []byte(`{"model":"m","max_tokens":100}`), "t1")
	l.EntryRecorded(&LedgerEntry{KeyID: k.ID, TraceID: "t1", Tokens: Tokens{Input: 5}, notStored: true})
	if l.Live(k.ID).HeldTokens == 0 {
		t.Fatal("an entry that was not stored freed the hold")
	}
	adm.Finish()
}

func TestComboShapeFollowsReadModel(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?model=fast", nil)
	body := []byte(`{"model":"fast"}`)
	if got := detectShape(r, body); got != shapeJSON {
		t.Fatalf("shape with body and query model: %v", got)
	}
	u, out, err := rewriteModel(r, body, shapeJSON, "real")
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := url.ParseQuery(u.RawQuery); q.Get("model") != "real" || !strings.Contains(string(out), `"real"`) {
		t.Fatalf("both places should be rewritten: %v %s", u, out)
	}
	if got := detectShape(httptest.NewRequest(http.MethodPost, "/v1/x?model=fast", nil), []byte(`{}`)); got != shapeQuery {
		t.Fatalf("query-only shape: %v", got)
	}
}
