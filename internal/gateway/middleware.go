package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
)

// guardedPrefixes are the API routes the gateway checks. Everything else
// (health, management, OAuth callbacks, the tunnel, the gateway's own admin
// routes) is left alone.
var guardedPrefixes = []string{"/v1", "/v1beta", "/openai", "/backend-api", "/muse-code"}

var unguardedPaths = map[string]bool{"/v1/tunnel": true}

func isGuardedPath(path string) bool {
	if unguardedPaths[path] {
		return false
	}
	for _, p := range guardedPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// credentials pulls every credential a client sent. Gateway keys are only
// accepted from headers; one found in the query string is refused so it is
// never logged by a proxy or kept in browser history as a working key.
type credentials struct {
	gateway      string
	others       []string
	gatewayQuery bool
}

func readCredentials(r *http.Request) credentials {
	var out credentials
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if IsGatewayToken(v) {
			if out.gateway == "" {
				out.gateway = v
			} else if out.gateway != v {
				out.others = append(out.others, v)
			}
			return
		}
		out.others = append(out.others, v)
	}
	add(bearer(r.Header.Get("Authorization")))
	add(r.Header.Get("X-Api-Key"))
	add(r.Header.Get("X-Goog-Api-Key"))
	if r.URL != nil {
		q := r.URL.Query()
		for _, name := range []string{"key", "auth_token"} {
			v := strings.TrimSpace(q.Get(name))
			if v == "" {
				continue
			}
			if IsGatewayToken(v) {
				out.gatewayQuery = true
				continue
			}
			out.others = append(out.others, v)
		}
	}
	return out
}

func bearer(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return h
}

// failedAuthThrottle counts failed gateway-key attempts per client IP in
// fixed one-minute windows.
type failedAuthThrottle struct {
	limit int
	mu    sync.Mutex
	win   time.Time
	count map[netip.Addr]int
}

func newFailedAuthThrottle(limit int) *failedAuthThrottle {
	return &failedAuthThrottle{limit: limit, count: map[netip.Addr]int{}}
}

func (t *failedAuthThrottle) roll(now time.Time) {
	w := now.Truncate(time.Minute)
	if !w.Equal(t.win) {
		t.win = w
		t.count = map[netip.Addr]int{}
	}
}

// blocked reports whether ip has used up its failures, and when it may retry.
func (t *failedAuthThrottle) blocked(ip netip.Addr, now time.Time) (bool, time.Duration) {
	if t == nil || t.limit < 0 {
		return false, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roll(now)
	if t.count[ip] >= t.limit {
		return true, t.win.Add(time.Minute).Sub(now)
	}
	return false, 0
}

func (t *failedAuthThrottle) fail(ip netip.Addr, now time.Time) {
	if t == nil || t.limit < 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roll(now)
	// Bound memory under a spray of addresses: past 50k tracked IPs, start
	// a fresh window rather than grow without limit.
	if len(t.count) > 50000 {
		t.count = map[netip.Addr]int{}
	}
	t.count[ip]++
}

func clientAddr(c *gin.Context) netip.Addr {
	a, err := netip.ParseAddr(c.ClientIP())
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// authMiddleware checks gateway keys on API routes.
func (g *Gateway) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if in := innerFromContext(c.Request.Context()); in != nil {
			g.innerMiddleware(c, in)
			return
		}
		if !isGuardedPath(c.Request.URL.Path) || c.Request.Method == http.MethodOptions {
			c.Next()
			return
		}
		creds := readCredentials(c.Request)
		if creds.gatewayQuery {
			g.reject(c, http.StatusUnauthorized, "invalid_api_key", "gateway keys must be sent in the Authorization, x-api-key or x-goog-api-key header, not in the URL")
			return
		}
		if creds.gateway == "" {
			if g.cfg.RequireGatewayKeys {
				g.reject(c, http.StatusUnauthorized, "invalid_api_key", "a gateway API key is required")
				return
			}
			c.Next()
			return
		}
		if len(creds.others) > 0 {
			g.reject(c, http.StatusUnauthorized, "invalid_api_key", "send only one API key per request")
			return
		}

		now := time.Now()
		ip := clientAddr(c)
		if blocked, wait := g.throttle.blocked(ip, now); blocked {
			c.Header("Retry-After", retryAfterSeconds(wait))
			g.reject(c, http.StatusTooManyRequests, "too_many_failed_auth", "too many failed authentication attempts; try again later")
			return
		}
		key, err := g.store.Authenticate(creds.gateway)
		if err != nil {
			g.throttle.fail(ip, now)
			g.reject(c, http.StatusUnauthorized, "invalid_api_key", "invalid API key")
			return
		}
		if !key.AllowsIP(ip) {
			g.reject(c, http.StatusForbidden, "ip_not_allowed", "this API key cannot be used from this address")
			return
		}
		if key.IsManager() {
			g.reject(c, http.StatusForbidden, "management_key", "management keys cannot call models; use an inference key")
			return
		}

		p := &Principal{Key: key}
		restricted := len(key.AllowedModels) > 0 || len(key.DeniedModels) > 0
		limited := restricted || g.needsBody(key)
		if isRealtimeMint(c.Request) && keyIsBounded(key) {
			// A minted realtime secret is used without the gateway key, so
			// none of the key's limits, allowlists or revocation would apply
			// to the session.
			g.reject(c, http.StatusForbidden, "realtime_not_allowed", "keys with limits, allowlists or an expiry cannot create realtime sessions")
			return
		}
		if isWebsocketUpgrade(c.Request) {
			if limited {
				g.reject(c, http.StatusForbidden, "websocket_not_allowed", "websocket endpoints are not available to keys with model or spend limits")
				return
			}
		} else if limited || g.combos.any() {
			model, body, errModel := readModel(c)
			if errModel != nil {
				var tooLarge *http.MaxBytesError
				var ambiguous *errAmbiguousModel
				switch {
				case errors.As(errModel, &tooLarge):
					g.reject(c, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
				case errors.As(errModel, &ambiguous):
					if !limited {
						// Nothing to protect: leave the request to the handler.
						p.Body = body
						break
					}
					g.reject(c, http.StatusBadRequest, "invalid_request", ambiguous.msg)
				default:
					g.reject(c, http.StatusBadRequest, "invalid_request", "could not read request body")
				}
				if c.IsAborted() {
					return
				}
			}
			p.Model, p.Body = model, body
			if g.combos != nil && model != "" {
				if combo := g.combos.lookup(model); combo != nil {
					g.startCombo(c, p, combo)
					return
				}
			}
			if model == "" && limited {
				// A body the gateway cannot read a model from might still name
				// one to the handler, so a limited key may not send it.
				if (restricted && hasBody(c.Request, body)) || len(body) > 0 {
					g.reject(c, http.StatusForbidden, "model_required", "this API key has model or spend limits, and the request does not name a model the gateway can read")
					return
				}
			} else if restricted && !g.modelAllowed(key, model) {
				g.reject(c, http.StatusForbidden, "model_not_allowed", "this API key cannot use model "+model)
				return
			}
		}

		if g.limiter != nil && !g.admit(c, p) {
			return
		}
		defer p.admission.Finish()

		c.Request = c.Request.WithContext(withPrincipal(c.Request.Context(), p))
		c.Set("gatewayKeyID", key.ID)
		c.Next()
	}
}

// needsBody reports whether later stages (limits, combos) will need the
// request body. Extended by those stages.
func (g *Gateway) needsBody(k *Key) bool {
	if g.bodyNeeded == nil {
		return false
	}
	return g.bodyNeeded(k)
}

// modelAllowed applies a key's deny and allow lists to a model name.
func (g *Gateway) modelAllowed(k *Key, model string) bool {
	return ModelAllowed(k, model)
}

// ModelAllowed reports whether a key may call model. Deny wins over allow;
// an empty allow list means any model.
func ModelAllowed(k *Key, model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return len(k.AllowedModels) == 0
	}
	// The core routes "model(high)" to "model", so match the base name too.
	names := []string{m}
	if base := strings.TrimSpace(thinking.ParseSuffix(m).ModelName); base != "" && base != m {
		names = append(names, base)
	}
	for _, d := range k.DeniedModels {
		for _, n := range names {
			if globMatch(strings.ToLower(d), n) {
				return false
			}
		}
	}
	if len(k.AllowedModels) == 0 {
		return true
	}
	base := names[len(names)-1]
	for _, a := range k.AllowedModels {
		if globMatch(strings.ToLower(a), base) {
			return true
		}
	}
	return false
}

// isRealtimeMint reports a request that creates a realtime client secret or
// session.
func isRealtimeMint(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch strings.TrimRight(r.URL.Path, "/") {
	case "/v1/realtime/client_secrets", "/v1/realtime/sessions", "/v1/realtime/transcription_sessions",
		"/v1/realtime/translations/client_secrets":
		return true
	}
	return false
}

// keyIsBounded reports a key with anything that must keep applying to
// every request it makes.
func keyIsBounded(k *Key) bool {
	return len(k.AllowedModels) > 0 || len(k.DeniedModels) > 0 || len(k.IPAllowlist) > 0 ||
		k.ExpiresAt != nil || k.Limits.Any()
}

func isWebsocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func hasBody(r *http.Request, body []byte) bool {
	return len(body) > 0 || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete)
}

// errAmbiguousModel reports a body that names its model (or its output
// token limit) in a way two JSON readers could disagree on: a duplicate
// key, a key that differs only in case, a non-string model, or a query
// parameter that differs from the body.
type errAmbiguousModel struct{ msg string }

func (e *errAmbiguousModel) Error() string { return e.msg }

// fieldsRead are the top-level fields the gateway acts on. Each may appear
// at most once, with exactly this spelling, so the gateway reads what the
// handler reads.
var fieldsRead = []string{"model", "max_tokens", "max_completion_tokens", "max_output_tokens", "generationConfig"}

// readModel finds the model a request names: the Gemini path
// (/models/<model>:action), a JSON body field, a multipart form field, or
// a "model" query parameter when the body names none. The body is buffered
// and put back for the handler.
func readModel(c *gin.Context) (string, []byte, error) {
	r := c.Request
	body, err := bufferBody(r)
	if err != nil {
		return "", nil, err
	}
	if m := geminiPathModel(r.URL.Path); m != "" {
		if len(body) > 0 && looksJSON(body) {
			if _, _, err := scanTopLevel(body); err != nil {
				return "", body, err
			}
		}
		return m, body, nil
	}
	query := strings.TrimSpace(r.URL.Query().Get("model"))
	var m string
	if len(body) > 0 {
		ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "multipart/") {
			if m, err = multipartModel(body, params["boundary"]); err != nil {
				return "", body, err
			}
		} else if looksJSON(body) {
			var found bool
			if m, found, err = scanTopLevel(body); err != nil {
				return "", body, err
			}
			if found && m == "" {
				return "", body, &errAmbiguousModel{"model must be a non-empty string"}
			}
		}
	}
	switch {
	case m != "" && query != "" && query != m:
		return "", body, &errAmbiguousModel{"the model in the query differs from the model in the body"}
	case m != "":
		return m, body, nil
	default:
		return query, body, nil
	}
}

func looksJSON(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// scanTopLevel walks the top-level object once. It returns the model and
// whether a model key was present, and refuses duplicates or case variants
// of the fields the gateway reads.
func scanTopLevel(body []byte) (string, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", false, &errAmbiguousModel{"the request body is not a JSON object"}
	}
	seen := map[string]bool{}
	model, found := "", false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", false, &errAmbiguousModel{"the request body is not valid JSON"}
		}
		key, _ := tok.(string)
		for _, f := range fieldsRead {
			if strings.EqualFold(key, f) {
				if key != f || seen[f] {
					return "", false, &errAmbiguousModel{"the request body repeats or misspells the field " + f}
				}
				seen[f] = true
			}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", false, &errAmbiguousModel{"the request body is not valid JSON"}
		}
		if key == "model" {
			found = true
			var v string
			if json.Unmarshal(raw, &v) != nil {
				return "", true, &errAmbiguousModel{"model must be a non-empty string"}
			}
			model = strings.TrimSpace(v)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return "", false, &errAmbiguousModel{"the request body is not valid JSON"}
	}
	if dec.More() {
		return "", false, &errAmbiguousModel{"the request body has data after the JSON object"}
	}
	return model, found, nil
}

// geminiPathModel reads "gemini-2.5-pro" from
// /v1beta/models/gemini-2.5-pro:generateContent.
func geminiPathModel(path string) string {
	const marker = "/models/"
	i := strings.Index(path, marker)
	if i < 0 || !strings.HasPrefix(path, "/v1beta/") {
		return ""
	}
	rest := path[i+len(marker):]
	if j := strings.IndexByte(rest, ':'); j >= 0 {
		rest = rest[:j]
	} else {
		return "" // GET /v1beta/models/<model> is model info, not a call
	}
	return strings.TrimSpace(rest)
}

func multipartModel(body []byte, boundary string) (string, error) {
	if boundary == "" {
		return "", nil
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	model, found := "", false
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return model, nil
		}
		if err != nil {
			return "", &errAmbiguousModel{"the multipart body could not be read"}
		}
		if strings.EqualFold(part.FormName(), "model") {
			if found || part.FormName() != "model" {
				return "", &errAmbiguousModel{"the multipart body repeats or misspells the field model"}
			}
			v, _ := io.ReadAll(io.LimitReader(part, 256))
			model, found = strings.TrimSpace(string(v)), true
		}
	}
}

// bufferBody reads the whole body and replaces it with a reader over the
// bytes, keeping the original Close.
func bufferBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if rb, ok := r.Body.(*replayBody); ok {
		return rb.data, nil
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = &replayBody{Reader: bytes.NewReader(data), data: data, orig: r.Body}
	return data, nil
}

type replayBody struct {
	*bytes.Reader
	data []byte
	orig io.Closer
}

func (b *replayBody) Close() error { return b.orig.Close() }

func retryAfterSeconds(d time.Duration) string {
	s := int((d + time.Second - 1) / time.Second)
	if s < 1 {
		s = 1
	}
	return strconv.Itoa(s)
}

// reject ends the request with an error in the shape the client's API uses.
func (g *Gateway) reject(c *gin.Context, status int, code, message string) {
	c.Header("Cache-Control", "no-store")
	if c.Request.ContentLength != 0 || len(c.Request.TransferEncoding) > 0 {
		c.Header("Connection", "close")
	}
	c.AbortWithStatusJSON(status, errorBody(c.Request.URL.Path, status, code, message))
}

func errorBody(path string, status int, code, message string) any {
	switch {
	case strings.HasPrefix(path, "/v1/messages"):
		t := "invalid_request_error"
		switch status {
		case http.StatusUnauthorized:
			t = "authentication_error"
		case http.StatusForbidden:
			t = "permission_error"
		case http.StatusTooManyRequests:
			t = "rate_limit_error"
		case http.StatusRequestEntityTooLarge:
			t = "request_too_large"
		default:
			if status >= 500 {
				t = "api_error"
			}
		}
		return gin.H{"type": "error", "error": gin.H{"type": t, "message": message, "code": code}}
	case strings.HasPrefix(path, "/v1beta"):
		return gin.H{"error": gin.H{"code": status, "message": message, "status": geminiStatus(status), "reason": code}}
	default:
		t := "invalid_request_error"
		switch status {
		case http.StatusUnauthorized:
			t = "authentication_error"
		case http.StatusForbidden:
			t = "permission_error"
		case http.StatusTooManyRequests:
			t = "rate_limit_error"
		case http.StatusServiceUnavailable:
			t = "server_error"
		default:
			if status >= 500 {
				t = "server_error"
			}
		}
		return gin.H{"error": gin.H{"message": message, "type": t, "code": code}}
	}
}

func geminiStatus(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusRequestEntityTooLarge, http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	default:
		return "UNAVAILABLE"
	}
}
