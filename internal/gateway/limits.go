package gateway

// Admission control: per-key concurrency caps, RPM/TPM sliding windows, and
// USD and token budgets.
//
// Design (see the plan doc):
//   - Every check and the hold it creates happen under one per-key mutex, so
//     two concurrent requests cannot both see the same headroom.
//   - Spend is "recorded" (the ledger's counters in bbolt, the source of truth
//     across restarts) plus "held" (estimates for requests whose usage has not
//     been recorded yet). Usage records arrive asynchronously, so a hold lives
//     until the ledger reports the request's first entry, or until a grace
//     period after the handler returns when no usage arrives at all (failed
//     requests). This errs toward counting twice for a moment, never toward
//     counting nothing.
//   - Estimates: input tokens are the body size divided by four; output tokens
//     are the request's own max-token field, or default-output-tokens.
//   - A key with a USD budget cannot use a model that has no price, because
//     its spend could not be counted.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	log "github.com/sirupsen/logrus"
)

const (
	windowSeconds = 60
	// holdGrace is how long a hold survives after its handler returns while
	// waiting for a usage record.
	holdGrace = 30 * time.Second
	// maxEstimateBodyBytes caps the input estimate so one huge upload does not
	// reserve an absurd amount.
	maxEstimateBodyBytes = 8 << 20
	metaWindowsKey       = "limit_windows"
)

// needsBody reports whether admission needs the request body (for token and
// spend estimates).
func (l Limits) needsBody() bool {
	return l.TPM > 0 || l.HasUSDBudget() || l.hasTokenBudget()
}

func (l Limits) hasTokenBudget() bool {
	return l.DailyTokens > 0 || l.WeeklyTokens > 0 || l.MonthlyTokens > 0
}

// Any reports whether the key has any limit at all.
func (l Limits) Any() bool {
	return l.RPM > 0 || l.MaxConcurrent > 0 || l.needsBody()
}

// window is a 60-second ring of one-second buckets.
type window struct {
	stamp [windowSeconds]int64
	reqs  [windowSeconds]int64
	toks  [windowSeconds]int64
}

func (w *window) slot(sec int64) int {
	i := int(sec % windowSeconds)
	if w.stamp[i] != sec {
		w.stamp[i], w.reqs[i], w.toks[i] = sec, 0, 0
	}
	return i
}

// sums returns requests and tokens seen in the last 60 seconds.
func (w *window) sums(sec int64) (reqs, toks int64) {
	for i := 0; i < windowSeconds; i++ {
		if w.stamp[i] > sec-windowSeconds && w.stamp[i] <= sec {
			reqs += w.reqs[i]
			toks += w.toks[i]
		}
	}
	return
}

// waitFor returns how long until enough old buckets expire that
// used - freed + need <= limit. used counts only what is in the window.
func (w *window) waitFor(sec int64, tokens bool, used, need, limit int64) time.Duration {
	excess := used + need - limit
	if excess <= 0 {
		return 0
	}
	for age := windowSeconds - 1; age >= 0; age-- {
		s := sec - int64(age)
		i := int(((s % windowSeconds) + windowSeconds) % windowSeconds)
		if w.stamp[i] != s {
			continue
		}
		if tokens {
			excess -= w.toks[i]
		} else {
			excess -= w.reqs[i]
		}
		if excess <= 0 {
			return time.Duration(windowSeconds-age) * time.Second
		}
	}
	return windowSeconds * time.Second
}

// hold reserves estimated spend for one request.
type hold struct {
	keyID    string
	traces   []string
	cost     Pico
	tokens   int64
	inflight bool
	settled  bool
	finished bool
	// combo marks a hold shared by the attempts of one combo request. Only a
	// successful attempt settles it, so a failed attempt that used tokens
	// does not free the reservation the next attempt relies on.
	combo bool
}

type keyState struct {
	mu       sync.Mutex
	inflight int64
	win      window
	holds    map[*hold]struct{}
}

func (s *keyState) held() (cost Pico, tokens int64) {
	for h := range s.holds {
		cost = addSat(cost, h.cost)
		tokens = addSatInt(tokens, h.tokens)
	}
	return
}

// Limiter is the admission controller. It is a SpendListener on the ledger.
type Limiter struct {
	gw    *Gateway
	now   func() time.Time
	grace time.Duration

	mu      sync.Mutex
	keys    map[string]*keyState
	byTrace map[string]*hold

	saveMu    sync.Mutex
	savedNone bool
}

func newLimiter(g *Gateway) *Limiter {
	return &Limiter{gw: g, now: time.Now, grace: holdGrace, keys: map[string]*keyState{}, byTrace: map[string]*hold{}}
}

func (l *Limiter) state(keyID string) *keyState {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.keys[keyID]
	if s == nil {
		s = &keyState{holds: map[*hold]struct{}{}}
		l.keys[keyID] = s
	}
	return s
}

// Denial explains why a request was refused.
type Denial struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (d *Denial) Error() string { return d.Code + ": " + d.Message }

// Estimate is the reservation made for one request.
type Estimate struct {
	InputTokens  int64
	OutputTokens int64
	Cost         Pico
	Priced       bool
}

// Tokens is the total estimated tokens.
func (e Estimate) Tokens() int64 { return addSatInt(e.InputTokens, e.OutputTokens) }

// estimate works out the reservation for a request body and model.
func (l *Limiter) estimate(model string, body []byte) Estimate {
	n := len(body)
	if n > maxEstimateBodyBytes {
		n = maxEstimateBodyBytes
	}
	est := Estimate{InputTokens: int64((n + 3) / 4)}
	if model != "" || len(body) > 0 {
		est.OutputTokens = maxOutputTokens(body)
		if est.OutputTokens <= 0 {
			est.OutputTokens = int64(l.gw.cfg.DefaultOutputTokens)
		}
	}
	if model == "" {
		return est
	}
	if p, ok := l.gw.store.Prices().Lookup(model); ok {
		est.Priced = true
		est.Cost = p.Cost(Tokens{Input: est.InputTokens, Output: est.OutputTokens})
	}
	return est
}

// maxOutputTokens reads the request's own output cap, if any.
func maxOutputTokens(body []byte) int64 {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return 0
	}
	var req struct {
		MaxTokens           *json.Number `json:"max_tokens"`
		MaxCompletionTokens *json.Number `json:"max_completion_tokens"`
		MaxOutputTokens     *json.Number `json:"max_output_tokens"`
		GenerationConfig    *struct {
			MaxOutputTokens *json.Number `json:"maxOutputTokens"`
		} `json:"generationConfig"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		return 0
	}
	for _, n := range []*json.Number{req.MaxTokens, req.MaxCompletionTokens, req.MaxOutputTokens} {
		if v := numberValue(n); v > 0 {
			return v
		}
	}
	if req.GenerationConfig != nil {
		return numberValue(req.GenerationConfig.MaxOutputTokens)
	}
	return 0
}

func numberValue(n *json.Number) int64 {
	if n == nil {
		return 0
	}
	v, err := n.Int64()
	if err != nil {
		f, errF := n.Float64()
		if errF != nil || f <= 0 || math.IsInf(f, 0) || math.IsNaN(f) {
			return 0
		}
		if f > math.MaxInt64/2 {
			return math.MaxInt64 / 2
		}
		return int64(f)
	}
	if v < 0 {
		return 0
	}
	return v
}

// Admission is what an admitted request holds until it finishes.
type Admission struct {
	l     *Limiter
	state *keyState
	hold  *hold
	// Headers are rate-limit headers for the response.
	Headers http.Header
}

// Admit checks a request against its key's limits and, if it fits, reserves
// a concurrency slot and its estimated spend. model is the effective model
// name for pricing (for a combo, its most expensive target).
func (l *Limiter) Admit(k *Key, model string, body []byte) (*Admission, *Denial) {
	return l.AdmitTraced(k, model, body, "")
}

// AdmitTraced is Admit with the request's trace id. Usage records carry the
// same id, which is how the ledger's entries find the hold to settle: the
// server publishes usage on a fresh context, not the request's own.
func (l *Limiter) AdmitTraced(k *Key, model string, body []byte, trace string) (*Admission, *Denial) {
	lim := k.Limits
	if !lim.Any() {
		return nil, nil
	}
	now := l.now()
	sec := now.Unix()
	consumes := model != ""
	var est Estimate
	if consumes {
		est = l.estimate(model, body)
		if lim.HasUSDBudget() && !est.Priced {
			return nil, &Denial{Status: http.StatusForbidden, Code: "model_unpriced",
				Message: "this API key has a spending limit, and model " + model + " has no price set, so its cost cannot be counted"}
		}
	}

	s := l.state(k.ID)
	s.mu.Lock()
	defer s.mu.Unlock()

	if lim.MaxConcurrent > 0 && s.inflight >= lim.MaxConcurrent {
		return nil, &Denial{Status: http.StatusTooManyRequests, Code: "concurrency_limited",
			Message: fmt.Sprintf("this API key allows %d requests at a time", lim.MaxConcurrent), RetryAfter: time.Second}
	}

	reqs, toks := s.win.sums(sec)
	heldCost, heldToks := s.held()
	if lim.RPM > 0 && reqs+1 > lim.RPM {
		return nil, &Denial{Status: http.StatusTooManyRequests, Code: "rate_limited",
			Message:    fmt.Sprintf("this API key allows %d requests per minute", lim.RPM),
			RetryAfter: s.win.waitFor(sec, false, reqs, 1, lim.RPM)}
	}
	if consumes && lim.TPM > 0 {
		need := est.Tokens()
		if need > lim.TPM {
			return nil, &Denial{Status: http.StatusBadRequest, Code: "request_exceeds_token_limit",
				Message: fmt.Sprintf("this request may use about %d tokens, more than this API key's %d tokens per minute; lower max_tokens or send less", need, lim.TPM)}
		}
		used := addSatInt(toks, heldToks)
		if used+need > lim.TPM {
			wait := s.win.waitFor(sec, true, toks, addSatInt(heldToks, need), lim.TPM)
			if wait <= 0 {
				wait = time.Second
			}
			return nil, &Denial{Status: http.StatusTooManyRequests, Code: "rate_limited",
				Message: fmt.Sprintf("this API key allows %d tokens per minute", lim.TPM), RetryAfter: wait}
		}
	}
	if consumes && (lim.HasUSDBudget() || lim.hasTokenBudget()) {
		if d := l.checkBudgets(k, now, est, heldCost, heldToks); d != nil {
			return nil, d
		}
	}

	h := &hold{keyID: k.ID, inflight: true}
	if consumes {
		h.cost, h.tokens = est.Cost, est.Tokens()
		if trace != "" {
			l.link(h, trace)
		}
	}
	s.inflight++
	s.holds[h] = struct{}{}
	i := s.win.slot(sec)
	s.win.reqs[i]++
	a := &Admission{l: l, state: s, hold: h, Headers: http.Header{}}
	if lim.RPM > 0 {
		a.Headers.Set("X-Ratelimit-Limit-Requests", strconv.FormatInt(lim.RPM, 10))
		a.Headers.Set("X-Ratelimit-Remaining-Requests", strconv.FormatInt(max64(lim.RPM-reqs-1, 0), 10))
	}
	if lim.TPM > 0 {
		a.Headers.Set("X-Ratelimit-Limit-Tokens", strconv.FormatInt(lim.TPM, 10))
		a.Headers.Set("X-Ratelimit-Remaining-Tokens", strconv.FormatInt(max64(lim.TPM-toks-heldToks-h.tokens, 0), 10))
	}
	return a, nil
}

func (l *Limiter) checkBudgets(k *Key, now time.Time, est Estimate, heldCost Pico, heldToks int64) *Denial {
	usage, err := l.gw.store.Usage(k.ID, now)
	if err != nil {
		log.Errorf("gateway: reading usage for key %s: %v", k.ID, err)
		return &Denial{Status: http.StatusServiceUnavailable, Code: "usage_unavailable",
			Message: "spending limits could not be checked; try again", RetryAfter: time.Second}
	}
	lim := k.Limits
	type usd struct {
		p     Period
		limit Pico
	}
	for _, b := range []usd{{PeriodDay, lim.DailyUSD}, {PeriodWeek, lim.WeeklyUSD}, {PeriodMonth, lim.MonthlyUSD}, {PeriodAll, lim.TotalUSD}} {
		if b.limit <= 0 {
			continue
		}
		spent := addSat(usage[b.p].Cost, heldCost)
		if addSat(spent, est.Cost) > b.limit {
			return l.budgetDenial(b.p, now, fmt.Sprintf("this API key's %s spending limit of $%s is reached ($%s used or reserved)",
				periodWord(b.p), b.limit.USDString(), spent.USDString()))
		}
	}
	type tok struct {
		p     Period
		limit int64
	}
	for _, b := range []tok{{PeriodDay, lim.DailyTokens}, {PeriodWeek, lim.WeeklyTokens}, {PeriodMonth, lim.MonthlyTokens}} {
		if b.limit <= 0 {
			continue
		}
		used := addSatInt(usage[b.p].TotalTokens, heldToks)
		if addSatInt(used, est.Tokens()) > b.limit {
			return l.budgetDenial(b.p, now, fmt.Sprintf("this API key's %s token limit of %d is reached (%d used or reserved)",
				periodWord(b.p), b.limit, used))
		}
	}
	return nil
}

func (l *Limiter) budgetDenial(p Period, now time.Time, msg string) *Denial {
	d := &Denial{Status: http.StatusTooManyRequests, Code: "budget_exceeded", Message: msg}
	if p != PeriodAll {
		d.RetryAfter = l.gw.store.PeriodEnd(p, now).Sub(now)
		if d.RetryAfter < time.Second {
			d.RetryAfter = time.Second
		}
	}
	return d
}

func periodWord(p Period) string {
	switch p {
	case PeriodDay:
		return "daily"
	case PeriodWeek:
		return "weekly"
	case PeriodMonth:
		return "monthly"
	default:
		return "total"
	}
}

// Finish releases the concurrency slot. The spend hold stays until the
// request's usage is recorded, or the grace period passes.
func (a *Admission) Finish() {
	if a == nil {
		return
	}
	s, h := a.state, a.hold
	s.mu.Lock()
	if h.inflight {
		h.inflight = false
		s.inflight--
	}
	h.finished = true
	settled := h.settled
	if settled {
		delete(s.holds, h)
	}
	s.mu.Unlock()
	if settled {
		a.l.forget(h)
		return
	}
	time.AfterFunc(a.l.grace, func() {
		s.mu.Lock()
		delete(s.holds, h)
		s.mu.Unlock()
		a.l.forget(h)
	})
}

func traceKey(keyID, trace string) string { return keyID + "\x00" + trace }

// link indexes a hold under a request trace id. A combo links each attempt's
// own trace id to the one hold made for the client's request.
func (l *Limiter) link(h *hold, trace string) {
	if h == nil || trace == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(h.traces) >= comboMaxTargets+1 {
		return
	}
	h.traces = append(h.traces, trace)
	l.byTrace[traceKey(h.keyID, trace)] = h
}

// linkAttempt links a combo attempt's trace id to the request's hold.
func (l *Limiter) linkAttempt(h *hold, trace string) {
	if h == nil {
		return
	}
	l.mu.Lock()
	h.combo = true
	l.mu.Unlock()
	l.link(h, trace)
}

// forget drops a hold from the trace index.
func (l *Limiter) forget(h *hold) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range h.traces {
		if l.byTrace[traceKey(h.keyID, t)] == h {
			delete(l.byTrace, traceKey(h.keyID, t))
		}
	}
}

// EntryRecorded implements SpendListener: once a request's usage is in the
// store, its estimate is no longer needed, and its real tokens go into the
// TPM window.
func (l *Limiter) EntryRecorded(e *LedgerEntry) {
	l.mu.Lock()
	s := l.keys[e.KeyID]
	h := e.hold
	if h == nil && e.TraceID != "" {
		h = l.byTrace[traceKey(e.KeyID, e.TraceID)]
	}
	combo := h != nil && h.combo
	l.mu.Unlock()
	if s == nil {
		return
	}
	sec := l.now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.win.slot(sec)
	s.win.toks[i] = addSatInt(s.win.toks[i], e.Tokens.Total())
	// A failed attempt that used nothing (for example one combo target that
	// returned 429) does not settle the hold: another attempt may follow. In a
	// combo no failed attempt settles it. An entry that could not be stored
	// never settles it either, since its spend is not in the store.
	settles := !e.Failed || (e.Tokens.Total() > 0 && !combo)
	if h != nil && h.keyID == e.KeyID && !h.settled && settles && !e.notStored {
		h.settled = true
		h.cost, h.tokens = 0, 0
		if h.finished {
			delete(s.holds, h)
			defer l.forget(h)
		}
	}
}

// LiveView shows a key's in-memory admission state.
type LiveView struct {
	InFlight         int64  `json:"in_flight"`
	RequestsLastMin  int64  `json:"requests_last_minute"`
	TokensLastMin    int64  `json:"tokens_last_minute"`
	HeldTokens       int64  `json:"held_tokens"`
	HeldCostUSD      string `json:"held_cost_usd"`
	OutstandingHolds int    `json:"outstanding_holds"`
}

// Live returns the admission state for one key.
func (l *Limiter) Live(keyID string) LiveView {
	l.mu.Lock()
	s := l.keys[keyID]
	l.mu.Unlock()
	if s == nil {
		return LiveView{HeldCostUSD: "0"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reqs, toks := s.win.sums(l.now().Unix())
	c, t := s.held()
	return LiveView{InFlight: s.inflight, RequestsLastMin: reqs, TokensLastMin: toks,
		HeldTokens: t, HeldCostUSD: c.USDString(), OutstandingHolds: len(s.holds)}
}

// savedWindow is the persisted form of one key's window.
type savedWindow struct {
	Stamp [windowSeconds]int64 `json:"s"`
	Reqs  [windowSeconds]int64 `json:"r"`
	Toks  [windowSeconds]int64 `json:"t"`
}

// save stores the RPM/TPM windows so a restart does not reset them.
func (l *Limiter) save() {
	now := l.now().Unix()
	out := map[string]savedWindow{}
	l.mu.Lock()
	for id, s := range l.keys {
		s.mu.Lock()
		if r, t := s.win.sums(now); r > 0 || t > 0 {
			out[id] = savedWindow{Stamp: s.win.stamp, Reqs: s.win.reqs, Toks: s.win.toks}
		}
		s.mu.Unlock()
	}
	l.mu.Unlock()
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	if len(out) == 0 && l.savedNone {
		return
	}
	l.savedNone = len(out) == 0
	raw, err := json.Marshal(out)
	if err == nil {
		err = l.gw.store.SetMeta(metaWindowsKey, raw)
	}
	if err != nil {
		log.Warnf("gateway: saving rate-limit windows: %v", err)
	}
}

// load restores windows saved by a previous run. Stale buckets age out on
// their own because they carry their timestamps.
func (l *Limiter) load() {
	raw := l.gw.store.Meta(metaWindowsKey)
	if len(raw) == 0 {
		return
	}
	var in map[string]savedWindow
	if err := json.Unmarshal(raw, &in); err != nil {
		log.Warnf("gateway: ignoring saved rate-limit windows: %v", err)
		return
	}
	now := l.now().Unix()
	for id, w := range in {
		if _, ok := l.gw.store.GetKey(id); !ok {
			continue
		}
		s := l.state(id)
		s.mu.Lock()
		for i := 0; i < windowSeconds; i++ {
			if w.Stamp[i] > now-windowSeconds && w.Stamp[i] <= now && w.Reqs[i] >= 0 && w.Toks[i] >= 0 {
				s.win.stamp[i], s.win.reqs[i], s.win.toks[i] = w.Stamp[i], w.Reqs[i], w.Toks[i]
			}
		}
		s.mu.Unlock()
	}
}

// admit runs admission in the middleware. It returns false when the request
// was refused and a response has been written.
func (g *Gateway) admit(c *gin.Context, p *Principal) bool {
	trace := logging.GetRequestID(c.Request.Context())
	if trace == "" && p.Key.Limits.needsBody() {
		// The request logger only names AI API paths. Name this request so
		// its usage record can be matched to its hold.
		if id, err := logging.GenerateRequestID(); err == nil {
			trace = id
			logging.SetGinRequestID(c, id)
			c.Request = c.Request.WithContext(logging.WithRequestID(c.Request.Context(), id))
		}
	}
	a, d := g.limiter.AdmitTraced(p.Key, p.Model, p.Body, trace)
	if d != nil {
		if d.RetryAfter > 0 {
			c.Header("Retry-After", retryAfterSeconds(d.RetryAfter))
		}
		g.reject(c, d.Status, d.Code, d.Message)
		return false
	}
	if a != nil {
		for k, v := range a.Headers {
			c.Writer.Header()[k] = v
		}
		p.admission = a
		p.hold = a.hold
	}
	return true
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
