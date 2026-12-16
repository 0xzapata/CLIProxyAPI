package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

const comboErrorBodyLimit = 64 << 10

// innerPass marks a request the gateway itself sent back through the engine
// for one combo attempt. It lives only in the request context, so a client
// cannot forge it.
type innerPass struct {
	principal *Principal
	// target is the model this attempt was sent for. The inner request is
	// checked against it, so a rewrite that failed to change the model
	// cannot reach the handler.
	target string
}

type innerPassKey struct{}

func innerFromContext(ctx context.Context) *innerPass {
	v, _ := ctx.Value(innerPassKey{}).(*innerPass)
	return v
}

// attemptWriter holds an attempt's status and headers until the first byte
// of a successful body, then streams straight to the client. A failed
// attempt's body is kept (up to a limit) for the decision and never reaches
// the client unless it is the final answer.
type attemptWriter struct {
	real  http.ResponseWriter
	extra func(h http.Header)

	mu        sync.Mutex
	header    http.Header
	status    int
	committed bool
	timedOut  bool
	buf       bytes.Buffer
	truncated bool
}

func newAttemptWriter(real http.ResponseWriter, extra func(http.Header)) *attemptWriter {
	return &attemptWriter{real: real, extra: extra, header: http.Header{}}
}

func (w *attemptWriter) Header() http.Header {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.committed {
		return w.real.Header()
	}
	return w.header
}

func (w *attemptWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 && !w.committed {
		w.status = code
	}
}

func (w *attemptWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if w.committed {
		w.mu.Unlock()
		return w.real.Write(p)
	}
	if w.timedOut {
		w.mu.Unlock()
		return 0, context.Canceled
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(p) == 0 {
		w.mu.Unlock()
		return 0, nil
	}
	if w.status >= 200 && w.status < 300 {
		w.commitLocked()
		w.mu.Unlock()
		return w.real.Write(p)
	}
	room := comboErrorBodyLimit - w.buf.Len()
	if room > 0 {
		if len(p) <= room {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:room])
			w.truncated = true
		}
	} else {
		w.truncated = true
	}
	w.mu.Unlock()
	return len(p), nil
}

func (w *attemptWriter) commitLocked() {
	dst := w.real.Header()
	for k, v := range w.header {
		dst[k] = v
	}
	if w.extra != nil {
		w.extra(dst)
	}
	w.real.WriteHeader(w.status)
	w.committed = true
}

// Flush passes through once committed. Before that there is nothing the
// client may see yet.
func (w *attemptWriter) Flush() {
	w.mu.Lock()
	c := w.committed
	w.mu.Unlock()
	if c {
		if f, ok := w.real.(http.Flusher); ok {
			f.Flush()
		}
	}
}

// expire marks the attempt as timed out unless it already committed.
func (w *attemptWriter) expire() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.committed {
		return false
	}
	w.timedOut = true
	return true
}

func (w *attemptWriter) isCommitted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.committed
}

// attemptResult describes a failed attempt.
type attemptResult struct {
	target   string
	status   int
	header   http.Header
	body     []byte
	timedOut bool
	empty    bool
}

func (r attemptResult) summary() string {
	switch {
	case r.timedOut:
		return r.target + ": no answer in time"
	case r.empty:
		return r.target + ": empty response"
	default:
		return r.target + ": " + strconv.Itoa(r.status)
	}
}

// shouldAdvance is the decision table: true moves on to the next target.
func shouldAdvance(r attemptResult) bool {
	if r.timedOut || r.empty {
		return true
	}
	switch s := r.status; {
	case s >= 500:
		return true
	case s == 401, s == 402, s == 403, s == 404, s == 408, s == 409, s == 429:
		return true
	case s == 400, s == 413, s == 422:
		return modelOrContextError(r.body)
	default:
		return false
	}
}

// modelOrContextError reports whether a 400-class error says the model is
// unknown here or the input is too long for it, which another target may
// handle. Structured codes are checked before a short list of phrases.
func modelOrContextError(body []byte) bool {
	var e struct {
		Error struct {
			Code   any    `json:"code"`
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil {
		code := strings.ToLower(fmt.Sprint(e.Error.Code))
		for _, c := range []string{"model_not_found", "context_length_exceeded", "model_not_supported", "unsupported_model"} {
			if code == c || strings.ToLower(e.Error.Type) == c {
				return true
			}
		}
	}
	low := strings.ToLower(string(body))
	for _, p := range []string{
		"model not found", "model_not_found", "does not exist", "unknown model", "unsupported model",
		"model is not supported", "no provider", "unknown provider",
		"context length", "context_length", "context window", "maximum context", "prompt is too long",
		"input is too long", "too many input tokens",
	} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// requestShape says where the model name sits in a request, so a combo
// attempt can replace it.
type requestShape int

const (
	shapeNone requestShape = iota
	shapeGeminiPath
	shapeQuery
	shapeJSON
)

func detectShape(r *http.Request, body []byte) requestShape {
	if geminiPathModel(r.URL.Path) != "" {
		return shapeGeminiPath
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/") {
		return shapeNone
	}
	// Same order as readModel: a model in the body wins over the query.
	if len(body) > 0 && looksJSON(body) {
		if _, found, err := scanTopLevel(body); err == nil && found {
			return shapeJSON
		}
	}
	if r.URL.Query().Get("model") != "" {
		return shapeQuery
	}
	return shapeNone
}

// rewriteModel builds the URL and body for one attempt.
func rewriteModel(r *http.Request, body []byte, shape requestShape, target string) (*url.URL, []byte, error) {
	u := *r.URL
	switch shape {
	case shapeGeminiPath:
		old := geminiPathModel(u.Path)
		i := strings.Index(u.Path, "/models/"+old+":")
		if i < 0 {
			return nil, nil, fmt.Errorf("cannot find model in path")
		}
		u.Path = u.Path[:i] + "/models/" + target + u.Path[i+len("/models/"+old):]
		u.RawPath = ""
		return &u, body, nil
	case shapeQuery:
		q := u.Query()
		q.Set("model", target)
		u.RawQuery = q.Encode()
		return &u, body, nil
	case shapeJSON:
		var m map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, nil, err
		}
		raw, _ := json.Marshal(target)
		m["model"] = raw
		out, err := json.Marshal(m)
		if q := u.Query(); q.Get("model") != "" {
			q.Set("model", target)
			u.RawQuery = q.Encode()
		}
		return &u, out, err
	default:
		return nil, nil, fmt.Errorf("this request type cannot use a combo")
	}
}

// startCombo handles a request whose model names a combo. It returns after
// writing the response.
func (g *Gateway) startCombo(c *gin.Context, p *Principal, combo *resolvedCombo) {
	if g.engine == nil {
		g.reject(c, http.StatusServiceUnavailable, "combo_unavailable", "combos are not ready yet")
		return
	}
	targets := combo.plan(p.Key)
	if len(targets) == 0 {
		g.reject(c, http.StatusForbidden, "combo_not_allowed", "this API key cannot use any model in combo "+combo.Name)
		return
	}
	shape := detectShape(c.Request, p.Body)
	if shape == shapeNone {
		g.reject(c, http.StatusBadRequest, "combo_unsupported", "combos work with JSON requests that name a model; this request cannot use one")
		return
	}
	// Spend limits are checked once, against the most expensive target.
	if p.Key.Limits.HasUSDBudget() {
		priced := targets[:0:0]
		for _, t := range targets {
			if _, ok := g.store.Prices().Lookup(t); ok {
				priced = append(priced, t)
			}
		}
		if len(priced) == 0 {
			g.reject(c, http.StatusForbidden, "model_unpriced", "this API key has a spending limit, and no model in combo "+combo.Name+" has a price set")
			return
		}
		targets = priced
	}
	p.Model = g.costliestTarget(targets, p.Body)
	p.Combo = combo.Name
	if g.limiter != nil && !g.admit(c, p) {
		return
	}
	defer p.admission.Finish()
	g.runCombo(c, p, combo, targets, shape)
	c.Abort()
}

func (g *Gateway) costliestTarget(targets []string, body []byte) string {
	best, bestCost := targets[0], Pico(-1)
	for _, t := range targets {
		if est := g.limiter.estimate(t, body); est.Priced && est.Cost > bestCost {
			best, bestCost = t, est.Cost
		}
	}
	return best
}

func (g *Gateway) runCombo(c *gin.Context, p *Principal, combo *resolvedCombo, targets []string, shape requestShape) {
	outer := c.Request
	ctx := outer.Context()
	deadline := time.Now().Add(combo.overall())
	var failures []attemptResult
	for i, target := range targets {
		if ctx.Err() != nil {
			return // client went away
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		u, body, err := rewriteModel(outer, p.Body, shape, target)
		if err != nil {
			g.reject(c, http.StatusBadRequest, "invalid_request", "could not prepare the request for combo "+combo.Name)
			return
		}
		attempt := i + 1
		aw := newAttemptWriter(c.Writer, func(h http.Header) {
			h.Set("X-Gateway-Combo", combo.Name)
			h.Set("X-Gateway-Target", target)
			h.Set("X-Gateway-Attempts", strconv.Itoa(attempt))
		})
		res := g.attempt(ctx, outer, u, body, p, target, aw, minDuration(combo.firstByte(), remaining))
		if aw.isCommitted() {
			return
		}
		res.target = target
		failures = append(failures, res)
		if ctx.Err() != nil {
			return
		}
		if !shouldAdvance(res) {
			g.writeAttempt(c, combo.Name, res, attempt)
			return
		}
	}
	g.writeComboFailure(c, combo.Name, failures)
}

// attempt sends one request through the engine.
func (g *Gateway) attempt(parent context.Context, outer *http.Request, u *url.URL, body []byte, p *Principal, target string, aw *attemptWriter, firstByte time.Duration) attemptResult {
	actx, cancel := context.WithCancel(context.WithValue(withPrincipal(parent, p), innerPassKey{}, &innerPass{principal: p, target: target}))
	defer cancel()
	timer := time.AfterFunc(firstByte, func() {
		if aw.expire() {
			cancel()
		}
	})
	defer timer.Stop()

	req := outer.Clone(actx)
	req.URL = u
	req.RequestURI = u.RequestURI()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	// Decisions read error bodies, so attempts are not compressed.
	req.Header.Del("Accept-Encoding")
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }

	g.engine.ServeHTTP(aw, req)

	aw.mu.Lock()
	defer aw.mu.Unlock()
	res := attemptResult{status: aw.status, header: aw.header.Clone(), body: append([]byte(nil), aw.buf.Bytes()...), timedOut: aw.timedOut}
	if !aw.committed && !aw.timedOut && (res.status == 0 || (res.status >= 200 && res.status < 300)) {
		res.empty = true
	}
	if aw.committed {
		return attemptResult{}
	}
	// Stop any late writes from the attempt reaching anything.
	aw.timedOut = true
	return res
}

func (g *Gateway) writeAttempt(c *gin.Context, combo string, r attemptResult, attempts int) {
	h := c.Writer.Header()
	for k, v := range r.header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		h[k] = v
	}
	h.Set("X-Gateway-Combo", combo)
	h.Set("X-Gateway-Target", r.target)
	h.Set("X-Gateway-Attempts", strconv.Itoa(attempts))
	h.Set("Content-Length", strconv.Itoa(len(r.body)))
	c.Writer.WriteHeader(r.status)
	_, _ = c.Writer.Write(r.body)
	c.Abort()
}

// writeComboFailure answers when every attempt failed: the last attempt's
// own response when all failed the same way, otherwise a 502 summary.
func (g *Gateway) writeComboFailure(c *gin.Context, combo string, failures []attemptResult) {
	if len(failures) == 0 {
		c.Header("X-Gateway-Combo", combo)
		g.reject(c, http.StatusGatewayTimeout, "combo_timeout", "combo "+combo+" found no answer in time")
		return
	}
	last := failures[len(failures)-1]
	same := !last.timedOut && !last.empty && last.status != 0
	for _, f := range failures {
		if f.timedOut || f.empty || f.status != last.status {
			same = false
		}
	}
	if same {
		g.writeAttempt(c, combo, last, len(failures))
		return
	}
	parts := make([]string, 0, 5)
	for i, f := range failures {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(failures)-5))
			break
		}
		parts = append(parts, f.summary())
	}
	c.Header("X-Gateway-Combo", combo)
	c.Header("X-Gateway-Attempts", strconv.Itoa(len(failures)))
	status := http.StatusBadGateway
	if last.timedOut {
		status = http.StatusGatewayTimeout
	}
	g.reject(c, status, "combo_exhausted", "every model in combo "+combo+" failed: "+strings.Join(parts, "; "))
}

// innerMiddleware handles a combo attempt on its way back through the
// engine: the outer request was already authenticated and admitted.
func (g *Gateway) innerMiddleware(c *gin.Context, in *innerPass) {
	p := in.principal
	if model, _, err := readModel(c); err != nil || model != in.target {
		g.reject(c, http.StatusInternalServerError, "combo_rewrite_failed", "the gateway could not send this request to "+in.target)
		return
	}
	if p.hold != nil {
		if trace := logging.GetRequestID(c.Request.Context()); trace != "" {
			g.limiter.linkAttempt(p.hold, trace)
		}
	}
	c.Set("gatewayKeyID", p.Key.ID)
	c.Next()
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
