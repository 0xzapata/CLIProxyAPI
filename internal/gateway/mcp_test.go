package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func mcpTestServer(t *testing.T, g *Gateway) *httptest.Server {
	t.Helper()
	e := gin.New()
	_ = e.SetTrustedProxies(nil)
	g.registerAdminRoutes(e)
	g.registerMCPRoutes(e)
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	return srv
}

func mcpConnect(t *testing.T, srv *httptest.Server, token string) (*mcp.ClientSession, error) {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	tr := &mcp.StreamableClientTransport{Endpoint: srv.URL + MCPPath, MaxRetries: -1, DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: bearerTransport{token: token, base: http.DefaultTransport}, Timeout: 10 * time.Second}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, tr, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tl := range res.Tools {
		out = append(out, tl.Name)
	}
	sort.Strings(out)
	return out
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func TestMCPToolsFollowScopes(t *testing.T) {
	g := newTestGateway(t, nil)
	srv := mcpTestServer(t, g)
	_, reader, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysRead, ScopeCombosRead)}, "test")
	cs, err := mcpConnect(t, srv, reader)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(toolNames(t, cs), ",")
	if got != "combo_get,combo_resolve,combos_list,gateway_status,key_get,keys_list" {
		t.Fatalf("reader tools: %s", got)
	}
	if out, isErr := callTool(t, cs, "keys_list", nil); isErr || !strings.Contains(out, `"keys"`) || strings.Contains(out, "cpk_") {
		t.Fatalf("keys_list: %v %s", isErr, out)
	}
	// A tool the key does not hold is not there at all.
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "key_create", Arguments: map[string]any{}}); err == nil && !res.IsError {
		t.Fatal("reader created a key")
	}

	_, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	acs, err := mcpConnect(t, srv, admin)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(toolNames(t, acs)); n != 18 {
		t.Fatalf("admin sees %d tools", n)
	}
}

func TestMCPKeyLifecycleAndConfirm(t *testing.T) {
	g := newTestGateway(t, nil)
	srv := mcpTestServer(t, g)
	_, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	cs, err := mcpConnect(t, srv, admin)
	if err != nil {
		t.Fatal(err)
	}
	out, isErr := callTool(t, cs, "key_create", map[string]any{
		"name": "app", "allowed_models": []string{"claude-*"}, "expires_at": "2099-01-01T00:00:00+08:00",
		"limits": map[string]any{"rpm": 30, "daily_usd": "2.50"}})
	if isErr {
		t.Fatalf("create: %s", out)
	}
	var created NewKeyResult
	if err := json.Unmarshal([]byte(out), &created); err != nil || !strings.HasPrefix(created.APIKey, "cpk_") {
		t.Fatalf("create result: %v %s", err, out)
	}
	k, _ := g.Store().GetKey(created.Key.ID)
	if k.Limits.RPM != 30 || k.Limits.DailyUSD == 0 || k.ExpiresAt == nil {
		t.Fatalf("stored %+v", k)
	}
	// Can't grant scopes it doesn't have: a keys:write key can't make an admin.
	_, writer, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeKeysWrite)}, "test")
	wcs, _ := mcpConnect(t, srv, writer)
	if out, isErr := callTool(t, wcs, "key_create", map[string]any{"scopes": []string{"admin"}}); !isErr {
		t.Fatalf("escalated: %s", out)
	}
	if out, isErr := callTool(t, cs, "key_create", map[string]any{"expires_at": "tomorrow"}); !isErr || !strings.Contains(out, "RFC 3339") {
		t.Fatalf("bad time: %s", out)
	}
	if out, isErr := callTool(t, cs, "key_revoke", map[string]any{"id": created.Key.ID}); !isErr || !strings.Contains(out, "confirm") {
		t.Fatalf("revoke without confirm: %s", out)
	}
	if out, isErr := callTool(t, cs, "key_rotate", map[string]any{"id": created.Key.ID}); !isErr || !strings.Contains(out, "confirm") {
		t.Fatalf("rotate without confirm: %s", out)
	}
	if out, isErr := callTool(t, cs, "key_revoke", map[string]any{"id": created.Key.ID, "confirm": true}); isErr {
		t.Fatalf("revoke: %s", out)
	}
	if out, isErr := callTool(t, cs, "key_get", map[string]any{"id": "nope"}); !isErr || out != "not found" {
		t.Fatalf("missing key: %s", out)
	}
	// Unknown arguments are refused rather than ignored.
	if _, isErr := callTool(t, cs, "key_get", map[string]any{"id": created.Key.ID, "secret": "x"}); !isErr {
		t.Fatal("unknown argument accepted")
	}
	entries, _ := g.RecentAudit(50)
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	all := strings.Join(actions, ",")
	if !strings.Contains(all, "keys.create") || !strings.Contains(all, "keys.revoke") {
		t.Fatalf("audit: %s", all)
	}
}

func TestMCPCombosAndPrices(t *testing.T) {
	g := newTestGateway(t, nil)
	srv := mcpTestServer(t, g)
	_, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	cs, _ := mcpConnect(t, srv, admin)
	if out, isErr := callTool(t, cs, "price_set", map[string]any{"model": "gpt-5*", "input": "1.25", "output": "10"}); isErr {
		t.Fatal(out)
	}
	if out, isErr := callTool(t, cs, "combo_save", map[string]any{"name": "fast", "targets": []map[string]any{{"model": "gpt-5-mini"}, {"model": "claude-haiku"}}}); isErr {
		t.Fatal(out)
	}
	if out, _ := callTool(t, cs, "combo_resolve", map[string]any{"name": "fast"}); !strings.Contains(out, `"gpt-5-mini"`) {
		t.Fatalf("resolve: %s", out)
	}
	if out, isErr := callTool(t, cs, "combo_save", map[string]any{"name": "loop", "targets": []map[string]any{{"model": "combo/loop"}}}); !isErr {
		t.Fatalf("loop saved: %s", out)
	}
	if out, isErr := callTool(t, cs, "combo_delete", map[string]any{"name": "fast", "confirm": true}); isErr {
		t.Fatal(out)
	}
	if g.combos.lookup("fast") != nil {
		t.Fatal("combo still there")
	}
	if out, isErr := callTool(t, cs, "price_delete", map[string]any{"model": "gpt-5*"}); !isErr {
		t.Fatalf("price delete without confirm: %s", out)
	}
}

func TestMCPAuthRevocationAndRateLimit(t *testing.T) {
	g := newTestGateway(t, nil)
	srv := mcpTestServer(t, g)

	if _, err := mcpConnect(t, srv, "cpk_bogus_secret"); err == nil {
		t.Fatal("bad key connected")
	}
	_, inference, _ := g.Store().CreateKey(KeySpec{}, "test")
	if _, err := mcpConnect(t, srv, inference); err == nil {
		t.Fatal("model-only key connected")
	}

	k, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	cs, err := mcpConnect(t, srv, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, isErr := callTool(t, cs, "gateway_status", nil); isErr {
		t.Fatal("status failed")
	}
	if _, err := g.Store().RevokeKey(k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "gateway_status"}); err == nil {
		t.Fatal("revoked key still works")
	}

	lim := Limits{RPM: 3}
	lk, limited, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeUsageRead), Limits: &lim}, "test")
	lcs, err := mcpConnect(t, srv, limited)
	if err != nil {
		t.Fatal(err)
	}
	used := g.Limiter().Live(lk.ID).RequestsLastMin
	if used < 1 || used > 2 {
		t.Fatalf("handshake used %d requests", used)
	}
	for i := used; i < 3; i++ {
		if _, isErr := callTool(t, lcs, "gateway_status", nil); isErr {
			t.Fatalf("request %d refused", i+1)
		}
	}
	if _, err := lcs.CallTool(context.Background(), &mcp.CallToolParams{Name: "gateway_status"}); err == nil {
		t.Fatal("fourth request inside a minute allowed")
	}
}

func TestMCPRefusesCrossSiteAndDisabled(t *testing.T) {
	g := newTestGateway(t, nil)
	srv := mcpTestServer(t, g)
	_, admin, _ := g.Store().CreateKey(KeySpec{Scopes: listp(ScopeAdmin)}, "test")
	req, _ := http.NewRequest(http.MethodPost, srv.URL+MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site request: %d", resp.StatusCode)
	}

	off := false
	g2 := newTestGateway(t, func(c *Config) { c.Admin.MCP = &off })
	if g2.cfg.MCPEnabled() {
		t.Fatal("mcp should be off")
	}
}
