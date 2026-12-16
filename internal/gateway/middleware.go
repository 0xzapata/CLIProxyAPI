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
		if restricted || g.needsBody(key) {
			if isWebsocketUpgrade(c.Request) {
				g.reject(c, http.StatusForbidden, "websocket_not_allowed", "websocket endpoints are not available to keys with model or spend limits")
				return
			}
			model, body, errModel := readModel(c)
			if errModel != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(errModel, &tooLarge) {
					g.reject(c, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
					return
				}
				g.reject(c, http.StatusBadRequest, "invalid_request", "could not read request body")
				return
			}
			p.Model, p.Body = model, body
			if g.combos != nil && model != "" {
				if combo := g.combos.lookup(model); combo != nil {
					g.startCombo(c, p, combo)
					return
				}
			}
			if restricted {
				if model == "" {
					if hasBody(c.Request, body) {
						g.reject(c, http.StatusForbidden, "model_required", "this API key is limited to certain models, and the request does not name one")
						return
					}
				} else if !g.modelAllowed(key, model) {
					g.reject(c, http.StatusForbidden, "model_not_allowed", "this API key cannot use model "+model)
					return
				}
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
	for _, d := range k.DeniedModels {
		if globMatch(strings.ToLower(d), m) {
			return false
		}
	}
	if len(k.AllowedModels) == 0 {
		return true
	}
	for _, a := range k.AllowedModels {
		if globMatch(strings.ToLower(a), m) {
			return true
		}
	}
	return false
}

func isWebsocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func hasBody(r *http.Request, body []byte) bool {
	return len(body) > 0 || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete)
}

// readModel finds the model a request names: the Gemini path
// (/models/<model>:action), a "model" query parameter, a JSON body field, or
// a multipart form field. The body is buffered and put back for the handler.
func readModel(c *gin.Context) (string, []byte, error) {
	r := c.Request
	if m := geminiPathModel(r.URL.Path); m != "" {
		body, err := bufferBody(r)
		return m, body, err
	}
	body, err := bufferBody(r)
	if err != nil {
		return "", nil, err
	}
	if m := strings.TrimSpace(r.URL.Query().Get("model")); m != "" {
		return m, body, nil
	}
	if len(body) == 0 {
		return "", body, nil
	}
	ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/") {
		return multipartModel(body, params["boundary"]), body, nil
	}
	var probe struct {
		Model json.RawMessage `json:"model"`
	}
	if json.Unmarshal(body, &probe) != nil || len(probe.Model) == 0 {
		return "", body, nil
	}
	var m string
	if json.Unmarshal(probe.Model, &m) != nil {
		return "", body, nil
	}
	return strings.TrimSpace(m), body, nil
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

func multipartModel(body []byte, boundary string) string {
	if boundary == "" {
		return ""
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := mr.NextPart()
		if err != nil {
			return ""
		}
		if part.FormName() == "model" {
			v, _ := io.ReadAll(io.LimitReader(part, 256))
			return strings.TrimSpace(string(v))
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
