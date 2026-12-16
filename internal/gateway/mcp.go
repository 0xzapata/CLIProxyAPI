package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MCPPath is where the MCP management endpoint is mounted.
const MCPPath = "/gateway/mcp"

// maxMCPBody caps one MCP request body. Tool arguments are small.
const maxMCPBody = 256 << 10

// mcpVersion is reported to clients in the initialize response.
const mcpVersion = "1.0.0"

type mcpCallerKey struct{}

// registerMCPRoutes mounts the MCP endpoint.
//
// The endpoint is stateless: every HTTP request carries the bearer key and
// is authenticated again, so there is no session to steal and a revoked key
// stops working on its next request. Each request gets a server whose tool
// list holds only the tools the caller's scopes allow, and every tool checks
// the caller's current key again before it runs.
func (g *Gateway) registerMCPRoutes(e *gin.Engine) {
	schemas := mcp.NewSchemaCache()
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		caller, _ := r.Context().Value(mcpCallerKey{}).(*Key)
		if caller == nil {
			return nil
		}
		return g.mcpServer(caller, schemas)
	}, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		JSONResponse:               true,
		MaxRequestBodyBytes:        maxMCPBody,
		DisableLocalhostProtection: g.cfg.Admin.MCPBehindProxy,
	})
	// Refuse cross-site browser requests. The bearer key already stops them
	// from doing anything, but there is no reason to run them at all.
	protected := http.NewCrossOriginProtection().Handler(handler)

	serve := func(c *gin.Context) {
		caller := adminCaller(c)
		if g.limiter != nil {
			adm, d := g.limiter.Admit(caller, "", nil)
			if d != nil {
				if d.RetryAfter > 0 {
					c.Header("Retry-After", retryAfterSeconds(d.RetryAfter))
				}
				adminError(c, d.Status, d.Code, d.Message)
				return
			}
			defer adm.Finish()
		}
		ctx := context.WithValue(c.Request.Context(), mcpCallerKey{}, caller)
		protected.ServeHTTP(c.Writer, c.Request.WithContext(ctx))
	}
	e.Any(MCPPath, g.adminAuth(), serve)
}

// mcpServer builds the tool set for one caller.
func (g *Gateway) mcpServer(caller *Key, schemas *mcp.SchemaCache) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "cliproxyapi-gateway", Version: mcpVersion}, &mcp.ServerOptions{
		SchemaCache: schemas,
		Instructions: "Manage the CLIProxyAPI gateway: API keys, their limits and budgets, usage and cost, " +
			"model prices and combos. Money is in US dollars as decimal strings. Deleting or revoking " +
			"anything needs confirm set to true; ask the person before you set it.",
	})
	a := g.admin
	ro, write, destructive := readOnly(), additive(), destroys()

	addMCPTool(g, s, caller, "", &mcp.Tool{Name: "gateway_status", Annotations: ro,
		Description: "Show the gateway's state: key counts, price count, data directory and time zone."},
		func(k *Key, _ struct{}) (any, error) { return a.Status(k) })

	// Keys.
	addMCPTool(g, s, caller, ScopeKeysRead, &mcp.Tool{Name: "keys_list", Annotations: ro,
		Description: "List API keys with their status, allowlists and limits. Secrets are never shown."},
		func(k *Key, _ struct{}) (any, error) {
			v, err := a.ListKeys(k)
			return map[string]any{"keys": v}, err
		})
	addMCPTool(g, s, caller, ScopeKeysRead, &mcp.Tool{Name: "key_get", Annotations: ro,
		Description: "Show one API key by id."},
		func(k *Key, in mcpKeyID) (any, error) { return a.GetKey(k, in.ID) })
	addMCPTool(g, s, caller, ScopeKeysWrite, &mcp.Tool{Name: "key_create", Annotations: write,
		Description: "Create an API key. The result holds the new secret once; it cannot be shown again. " +
			"A key with scopes is a management key; you can only grant scopes you hold."},
		func(k *Key, in mcpKeyFields) (any, error) {
			req, err := in.request()
			if err != nil {
				return nil, err
			}
			return a.CreateKey(k, req)
		})
	addMCPTool(g, s, caller, ScopeKeysWrite, &mcp.Tool{Name: "key_update", Annotations: write,
		Description: "Change an API key. Fields left out stay as they are; a list replaces the old list. " +
			"limits replaces all limits at once."},
		func(k *Key, in mcpKeyUpdate) (any, error) {
			req, err := in.mcpKeyFields.request()
			if err != nil {
				return nil, err
			}
			req.ClearExpiry = in.ClearExpiry
			return a.UpdateKey(k, in.ID, req)
		})
	addMCPTool(g, s, caller, ScopeKeysWrite, &mcp.Tool{Name: "key_rotate", Annotations: destructive,
		Description: "Give a key a new secret. The old secret stops working at once. The result holds the new secret once."},
		func(k *Key, in mcpKeyConfirm) (any, error) {
			if !in.Confirm {
				return nil, fmt.Errorf("%w: rotating stops the old secret at once; set confirm to true", ErrConfirmRequired)
			}
			return a.RotateKey(k, in.ID)
		})
	addMCPTool(g, s, caller, ScopeKeysWrite, &mcp.Tool{Name: "key_revoke", Annotations: destructive,
		Description: "Revoke a key for good. It stops working at once and cannot be restored."},
		func(k *Key, in mcpKeyConfirm) (any, error) { return a.RevokeKey(k, in.ID, in.Confirm) })

	// Usage.
	addMCPTool(g, s, caller, ScopeUsageRead, &mcp.Tool{Name: "usage_get", Annotations: ro,
		Description: "Show requests, tokens and cost for a key (or for everything when key_id is empty), " +
			"per period and per day, with the key's live rate-limit state."},
		func(k *Key, in mcpUsage) (any, error) { return a.Usage(k, in.KeyID, in.Days) })
	addMCPTool(g, s, caller, ScopeUsageRead, &mcp.Tool{Name: "ledger_list", Annotations: ro,
		Description: "List the most recent requests in the cost ledger, newest first."},
		func(k *Key, in mcpLedger) (any, error) {
			v, err := a.Ledger(k, in.KeyID, in.Limit)
			return map[string]any{"entries": v}, err
		})

	// Prices.
	addMCPTool(g, s, caller, ScopePricingRead, &mcp.Tool{Name: "prices_list", Annotations: ro,
		Description: "List model prices in US dollars per million tokens."},
		func(k *Key, _ struct{}) (any, error) {
			v, err := a.ListPrices(k)
			return map[string]any{"prices": v}, err
		})
	addMCPTool(g, s, caller, ScopePricingWrite, &mcp.Tool{Name: "price_set", Annotations: write,
		Description: "Set the price of a model, or of a pattern such as gpt-5*, in US dollars per million tokens."},
		func(k *Key, in PriceInput) (any, error) { return a.SetPrice(k, in) })
	addMCPTool(g, s, caller, ScopePricingWrite, &mcp.Tool{Name: "price_delete", Annotations: destructive,
		Description: "Remove a model price. Keys with a dollar budget can no longer use that model until it has a price again."},
		func(k *Key, in mcpPriceDelete) (any, error) {
			if err := a.DeletePrice(k, in.Model, in.Confirm); err != nil {
				return nil, err
			}
			return map[string]any{"deleted": in.Model}, nil
		})

	// Combos.
	addMCPTool(g, s, caller, ScopeCombosRead, &mcp.Tool{Name: "combos_list", Annotations: ro,
		Description: "List combos with their targets, expanded through nested combos."},
		func(k *Key, _ struct{}) (any, error) {
			v, err := a.ListCombos(k)
			return map[string]any{"combos": v}, err
		})
	addMCPTool(g, s, caller, ScopeCombosRead, &mcp.Tool{Name: "combo_get", Annotations: ro,
		Description: "Show one combo."},
		func(k *Key, in mcpName) (any, error) { return a.GetCombo(k, in.Name) })
	addMCPTool(g, s, caller, ScopeCombosRead, &mcp.Tool{Name: "combo_resolve", Annotations: ro,
		Description: "Show which models a combo would try, in order, optionally for one key's allowlists " +
			"(that needs keys:read too). Round-robin and weighted combos give one possible order."},
		func(k *Key, in mcpResolve) (any, error) { return a.ResolveCombo(k, in.Name, in.KeyID) })
	addMCPTool(g, s, caller, ScopeCombosWrite, &mcp.Tool{Name: "combo_save", Annotations: write,
		Description: "Create or replace a combo. Clients call it as model combo/<name>. Targets are model " +
			"names or combo/<other> for a nested combo (three levels, twenty targets at most)."},
		func(k *Key, in mcpCombo) (any, error) { return a.SaveCombo(k, in.combo()) })
	addMCPTool(g, s, caller, ScopeCombosWrite, &mcp.Tool{Name: "combo_delete", Annotations: destructive,
		Description: "Delete a combo. Requests for it fail afterwards. A combo that another combo uses cannot be deleted."},
		func(k *Key, in mcpNameConfirm) (any, error) {
			if err := a.DeleteCombo(k, in.Name, in.Confirm); err != nil {
				return nil, err
			}
			return map[string]any{"deleted": in.Name}, nil
		})

	// Audit.
	addMCPTool(g, s, caller, ScopeAdmin, &mcp.Tool{Name: "audit_recent", Annotations: ro,
		Description: "Show the most recent admin actions, newest first."},
		func(k *Key, in mcpLimit) (any, error) {
			v, err := g.RecentAudit(in.Limit)
			return map[string]any{"entries": v}, err
		})
	return s
}

// addMCPTool registers a tool when the caller holds its scope. An empty
// scope means any management key.
func addMCPTool[In any](g *Gateway, s *mcp.Server, caller *Key, scope string, t *mcp.Tool, fn func(*Key, In) (any, error)) {
	if scope != "" && !caller.HasScope(scope) {
		return
	}
	id := caller.ID
	mcp.AddTool(s, t, func(_ context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		// Check the key as it is now, not as it was when the request began.
		k, ok := g.store.GetKey(id)
		if !ok || !k.Active(time.Now()) || !k.IsManager() {
			return mcpError("this key is no longer active"), nil, nil
		}
		if scope != "" {
			if err := require(k, scope); err != nil {
				g.audit(k, "mcp."+t.Name, "", err)
				return mcpError(err.Error()), nil, nil
			}
		}
		v, err := fn(k, in)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				g.audit(k, "mcp."+t.Name, "", err)
			}
			return mcpError(mcpMessage(err)), nil, nil
		}
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return mcpError("internal error"), nil, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil, nil
	})
}

func mcpError(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

// mcpMessage turns an admin error into text for the client, without
// internal details.
func mcpMessage(err error) string {
	var ie *InputError
	switch {
	case errors.As(err, &ie):
		return ie.Msg
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrConfirmRequired):
		return err.Error()
	case errors.Is(err, ErrNotFound):
		return "not found"
	default:
		return "internal error"
	}
}

func readOnly() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(false)}
}

func additive() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)}
}

func destroys() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(false)}
}

func boolPtr(b bool) *bool { return &b }

// ---------------------------------------------------------------- inputs

type mcpKeyID struct {
	ID string `json:"id" jsonschema:"the key id, the part of the key after cpk_ and before the next underscore"`
}

type mcpKeyConfirm struct {
	ID      string `json:"id" jsonschema:"the key id"`
	Confirm bool   `json:"confirm,omitempty" jsonschema:"must be true; ask the person first"`
}

type mcpKeyFields struct {
	Name          *string      `json:"name,omitempty" jsonschema:"a label for the key"`
	Scopes        *[]string    `json:"scopes,omitempty" jsonschema:"management scopes: admin, keys:read, keys:write, usage:read, combos:read, combos:write, pricing:read, pricing:write; leave out for a key that only calls models"`
	AllowedModels *[]string    `json:"allowed_models,omitempty" jsonschema:"model names or patterns such as claude-*; empty means every model"`
	DeniedModels  *[]string    `json:"denied_models,omitempty" jsonschema:"model names or patterns this key may never use"`
	AllowedCombos *[]string    `json:"allowed_combos,omitempty" jsonschema:"combo names or patterns this key may call"`
	IPAllowlist   *[]string    `json:"ip_allowlist,omitempty" jsonschema:"addresses or CIDR ranges the key may be used from"`
	ExpiresAt     string       `json:"expires_at,omitempty" jsonschema:"expiry time in RFC 3339, such as 2027-01-31T00:00:00+08:00"`
	Limits        *LimitsInput `json:"limits,omitempty" jsonschema:"rate limits and budgets; dollar amounts are decimal strings"`
}

func (f mcpKeyFields) request() (KeyRequest, error) {
	req := KeyRequest{Name: f.Name, Scopes: f.Scopes, AllowedModels: f.AllowedModels, DeniedModels: f.DeniedModels,
		AllowedCombos: f.AllowedCombos, IPAllowlist: f.IPAllowlist, Limits: f.Limits}
	if s := strings.TrimSpace(f.ExpiresAt); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return KeyRequest{}, &InputError{Msg: "expires_at must be an RFC 3339 time"}
		}
		req.ExpiresAt = &t
	}
	return req, nil
}

type mcpKeyUpdate struct {
	ID string `json:"id" jsonschema:"the key id"`
	mcpKeyFields
	ClearExpiry bool `json:"clear_expiry,omitempty" jsonschema:"remove the expiry"`
}

type mcpUsage struct {
	KeyID string `json:"key_id,omitempty" jsonschema:"a key id; empty for everything"`
	Days  int    `json:"days,omitempty" jsonschema:"how many days of daily totals to include (default 7, at most 90)"`
}

type mcpLedger struct {
	KeyID string `json:"key_id,omitempty" jsonschema:"a key id; empty for every key"`
	Limit int    `json:"limit,omitempty" jsonschema:"how many entries (default 50, at most 500)"`
}

type mcpLimit struct {
	Limit int `json:"limit,omitempty" jsonschema:"how many entries"`
}

type mcpPriceDelete struct {
	Model   string `json:"model" jsonschema:"the model name or pattern"`
	Confirm bool   `json:"confirm,omitempty" jsonschema:"must be true; ask the person first"`
}

type mcpName struct {
	Name string `json:"name" jsonschema:"the combo name"`
}

type mcpNameConfirm struct {
	Name    string `json:"name" jsonschema:"the combo name"`
	Confirm bool   `json:"confirm,omitempty" jsonschema:"must be true; ask the person first"`
}

type mcpResolve struct {
	Name  string `json:"name" jsonschema:"the combo name"`
	KeyID string `json:"key_id,omitempty" jsonschema:"optional key id to apply that key's allowlists"`
}

type mcpCombo struct {
	Name             string        `json:"name" jsonschema:"lower-case letters, digits, dot, dash or underscore"`
	Strategy         string        `json:"strategy,omitempty" jsonschema:"priority (default), round-robin or weighted"`
	Targets          []ComboTarget `json:"targets" jsonschema:"models in the order to try; weight is used by the weighted strategy"`
	MaxAttempts      int           `json:"max_attempts,omitempty" jsonschema:"how many targets one request may try (default 3)"`
	FirstByteSeconds int           `json:"first_byte_seconds,omitempty" jsonschema:"time each attempt has to start answering (default 90)"`
	OverallSeconds   int           `json:"overall_seconds,omitempty" jsonschema:"time to find a working target at all (default 300)"`
}

func (c mcpCombo) combo() Combo {
	return Combo{Name: c.Name, Strategy: c.Strategy, Targets: c.Targets, MaxAttempts: c.MaxAttempts,
		FirstByteSeconds: c.FirstByteSeconds, OverallSeconds: c.OverallSeconds}
}
