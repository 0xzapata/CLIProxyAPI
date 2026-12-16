package gateway

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go.etcd.io/bbolt"
)

// ErrForbidden is returned when the caller lacks a scope.
var ErrForbidden = errors.New("forbidden")

// ErrConfirmRequired is returned when a destructive call lacks confirm:true.
var ErrConfirmRequired = errors.New("this action cannot be undone; repeat it with confirm set to true")

// InputError is a problem with the caller's request.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func inputErr(format string, args ...any) error {
	return &InputError{Msg: fmt.Sprintf(format, args...)}
}

// Admin is the management API shared by the HTTP admin routes and the MCP
// server. Every method takes the calling key and checks its scopes itself, so
// no transport can skip a check.
type Admin struct {
	gw *Gateway
}

// LimitsInput is the human-facing form of Limits. Dollar amounts are decimal
// strings ("5", "0.25"); empty means no limit.
type LimitsInput struct {
	RPM           int64  `json:"rpm,omitempty"`
	TPM           int64  `json:"tpm,omitempty"`
	MaxConcurrent int64  `json:"max_concurrent,omitempty"`
	DailyUSD      string `json:"daily_usd,omitempty"`
	WeeklyUSD     string `json:"weekly_usd,omitempty"`
	MonthlyUSD    string `json:"monthly_usd,omitempty"`
	TotalUSD      string `json:"total_usd,omitempty"`
	DailyTokens   int64  `json:"daily_tokens,omitempty"`
	WeeklyTokens  int64  `json:"weekly_tokens,omitempty"`
	MonthlyTokens int64  `json:"monthly_tokens,omitempty"`
}

func optionalUSD(raw string) (Pico, error) {
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	return ParseUSD(raw)
}

// ToLimits validates and converts the input.
func (in LimitsInput) ToLimits() (Limits, error) {
	l := Limits{
		RPM: in.RPM, TPM: in.TPM, MaxConcurrent: in.MaxConcurrent,
		DailyTokens: in.DailyTokens, WeeklyTokens: in.WeeklyTokens, MonthlyTokens: in.MonthlyTokens,
	}
	var err error
	for _, f := range []struct {
		name string
		raw  string
		dst  *Pico
	}{
		{"daily_usd", in.DailyUSD, &l.DailyUSD},
		{"weekly_usd", in.WeeklyUSD, &l.WeeklyUSD},
		{"monthly_usd", in.MonthlyUSD, &l.MonthlyUSD},
		{"total_usd", in.TotalUSD, &l.TotalUSD},
	} {
		if *f.dst, err = optionalUSD(f.raw); err != nil {
			return Limits{}, inputErr("%s: %v", f.name, err)
		}
	}
	if err = l.validate(); err != nil {
		return Limits{}, &InputError{Msg: err.Error()}
	}
	return l, nil
}

func usdOrEmpty(p Pico) string {
	if p == 0 {
		return ""
	}
	return p.USDString()
}

// LimitsView renders Limits for output.
func LimitsView(l Limits) LimitsInput {
	return LimitsInput{
		RPM: l.RPM, TPM: l.TPM, MaxConcurrent: l.MaxConcurrent,
		DailyUSD: usdOrEmpty(l.DailyUSD), WeeklyUSD: usdOrEmpty(l.WeeklyUSD),
		MonthlyUSD: usdOrEmpty(l.MonthlyUSD), TotalUSD: usdOrEmpty(l.TotalUSD),
		DailyTokens: l.DailyTokens, WeeklyTokens: l.WeeklyTokens, MonthlyTokens: l.MonthlyTokens,
	}
}

// KeyRequest creates or edits a key. On edit, omitted fields stay as they are.
type KeyRequest struct {
	Name          *string      `json:"name,omitempty"`
	Scopes        *[]string    `json:"scopes,omitempty"`
	AllowedModels *[]string    `json:"allowed_models,omitempty"`
	DeniedModels  *[]string    `json:"denied_models,omitempty"`
	AllowedCombos *[]string    `json:"allowed_combos,omitempty"`
	IPAllowlist   *[]string    `json:"ip_allowlist,omitempty"`
	ExpiresAt     *time.Time   `json:"expires_at,omitempty"`
	ClearExpiry   bool         `json:"clear_expiry,omitempty"`
	Limits        *LimitsInput `json:"limits,omitempty"`
}

func (r KeyRequest) spec() (KeySpec, error) {
	s := KeySpec{
		Name: r.Name, Scopes: r.Scopes, AllowedModels: r.AllowedModels, DeniedModels: r.DeniedModels,
		AllowedCombos: r.AllowedCombos, IPAllowlist: r.IPAllowlist, ExpiresAt: r.ExpiresAt, ClearExpiry: r.ClearExpiry,
	}
	if r.Limits != nil {
		l, err := r.Limits.ToLimits()
		if err != nil {
			return KeySpec{}, err
		}
		s.Limits = &l
	}
	return s, nil
}

// KeyView is a key as shown to admins. It never includes the secret or hash.
type KeyView struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Status        string      `json:"status"`
	Kind          string      `json:"kind"`
	Scopes        []string    `json:"scopes,omitempty"`
	AllowedModels []string    `json:"allowed_models,omitempty"`
	DeniedModels  []string    `json:"denied_models,omitempty"`
	AllowedCombos []string    `json:"allowed_combos,omitempty"`
	IPAllowlist   []string    `json:"ip_allowlist,omitempty"`
	Limits        LimitsInput `json:"limits"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	ExpiresAt     *time.Time  `json:"expires_at,omitempty"`
	RevokedAt     *time.Time  `json:"revoked_at,omitempty"`
	CreatedBy     string      `json:"created_by,omitempty"`
}

// ViewKey renders a key for output.
func ViewKey(k *Key, now time.Time) KeyView {
	status := "active"
	switch {
	case k.RevokedAt != nil:
		status = "revoked"
	case k.ExpiresAt != nil && !now.Before(*k.ExpiresAt):
		status = "expired"
	}
	kind := "inference"
	if k.IsManager() {
		kind = "management"
	}
	return KeyView{
		ID: k.ID, Name: k.Name, Status: status, Kind: kind, Scopes: k.Scopes,
		AllowedModels: k.AllowedModels, DeniedModels: k.DeniedModels, AllowedCombos: k.AllowedCombos,
		IPAllowlist: k.IPAllowlist, Limits: LimitsView(k.Limits),
		CreatedAt: k.CreatedAt, UpdatedAt: k.UpdatedAt, ExpiresAt: k.ExpiresAt, RevokedAt: k.RevokedAt, CreatedBy: k.CreatedBy,
	}
}

// NewKeyResult is returned by create and rotate. APIKey is shown once.
type NewKeyResult struct {
	Key    KeyView `json:"key"`
	APIKey string  `json:"api_key"`
	Note   string  `json:"note"`
}

const shownOnceNote = "Store this API key now. It is not saved and cannot be shown again."

func require(caller *Key, scope string) error {
	if caller == nil || !caller.HasScope(scope) {
		return fmt.Errorf("%w: needs scope %s", ErrForbidden, scope)
	}
	return nil
}

// canGrant reports whether caller holds every scope in scopes.
func canGrant(caller *Key, scopes []string) error {
	for _, s := range scopes {
		if !caller.HasScope(s) {
			return fmt.Errorf("%w: cannot grant scope %s that the calling key does not hold", ErrForbidden, s)
		}
	}
	return nil
}

// manageAction says what a caller wants to do to a key.
type manageAction int

const (
	actEdit manageAction = iota
	actRotate
	actRevoke
)

// canShape stops a key that is itself limited from creating or editing keys.
// Without this, a key with keys:write but an expiry, an IP allowlist, model
// lists or limits could hand itself an unlimited key and step out of them.
func canShape(caller *Key) error {
	if caller.HasScope(ScopeAdmin) || !keyIsBounded(caller) {
		return nil
	}
	return fmt.Errorf("%w: a key with its own expiry, IP allowlist, model lists or limits cannot create or edit keys", ErrForbidden)
}

// canManage stops a key from changing a key more powerful than itself, for
// example rotating the admin key to learn its new secret. A key may rotate or
// revoke itself, but only an admin key may edit itself, so a key cannot drop
// its own expiry, IP allowlist or limits.
func canManage(caller, target *Key, act manageAction) error {
	if act == actEdit {
		if err := canShape(caller); err != nil {
			return err
		}
	}
	if caller.ID == target.ID {
		if act == actEdit && !caller.HasScope(ScopeAdmin) {
			return fmt.Errorf("%w: only an admin key can edit itself", ErrForbidden)
		}
		return nil
	}
	return canGrant(caller, target.Scopes)
}

// ListKeys returns every key.
func (a *Admin) ListKeys(caller *Key) ([]KeyView, error) {
	if err := require(caller, ScopeKeysRead); err != nil {
		return nil, err
	}
	now := time.Now()
	keys := a.gw.store.ListKeys()
	out := make([]KeyView, 0, len(keys))
	for _, k := range keys {
		out = append(out, ViewKey(k, now))
	}
	return out, nil
}

// GetKey returns one key.
func (a *Admin) GetKey(caller *Key, id string) (KeyView, error) {
	if err := require(caller, ScopeKeysRead); err != nil {
		return KeyView{}, err
	}
	k, ok := a.gw.store.GetKey(id)
	if !ok {
		return KeyView{}, ErrNotFound
	}
	return ViewKey(k, time.Now()), nil
}

// CreateKey makes a key.
func (a *Admin) CreateKey(caller *Key, req KeyRequest) (NewKeyResult, error) {
	if err := require(caller, ScopeKeysWrite); err != nil {
		return NewKeyResult{}, err
	}
	if err := canShape(caller); err != nil {
		return NewKeyResult{}, err
	}
	spec, err := req.spec()
	if err != nil {
		return NewKeyResult{}, err
	}
	if spec.Scopes != nil {
		scopes, errS := normaliseScopes(*spec.Scopes)
		if errS != nil {
			return NewKeyResult{}, &InputError{Msg: errS.Error()}
		}
		if err = canGrant(caller, scopes); err != nil {
			return NewKeyResult{}, err
		}
	}
	k, token, err := a.gw.store.CreateKey(spec, caller.ID)
	if err != nil {
		return NewKeyResult{}, asInputErr(err)
	}
	a.gw.audit(caller, "keys.create", k.ID, nil)
	return NewKeyResult{Key: ViewKey(k, time.Now()), APIKey: token, Note: shownOnceNote}, nil
}

// UpdateKey edits a key.
func (a *Admin) UpdateKey(caller *Key, id string, req KeyRequest) (KeyView, error) {
	if err := require(caller, ScopeKeysWrite); err != nil {
		return KeyView{}, err
	}
	target, ok := a.gw.store.GetKey(id)
	if !ok {
		return KeyView{}, ErrNotFound
	}
	if err := canManage(caller, target, actEdit); err != nil {
		return KeyView{}, err
	}
	spec, err := req.spec()
	if err != nil {
		return KeyView{}, err
	}
	if spec.Scopes != nil {
		scopes, errS := normaliseScopes(*spec.Scopes)
		if errS != nil {
			return KeyView{}, &InputError{Msg: errS.Error()}
		}
		if err = canGrant(caller, scopes); err != nil {
			return KeyView{}, err
		}
	}
	k, err := a.gw.store.UpdateKey(id, spec)
	if err != nil {
		return KeyView{}, asInputErr(err)
	}
	a.gw.audit(caller, "keys.update", id, nil)
	return ViewKey(k, time.Now()), nil
}

// RotateKey gives a key a new secret.
func (a *Admin) RotateKey(caller *Key, id string) (NewKeyResult, error) {
	if err := require(caller, ScopeKeysWrite); err != nil {
		return NewKeyResult{}, err
	}
	target, ok := a.gw.store.GetKey(id)
	if !ok {
		return NewKeyResult{}, ErrNotFound
	}
	if err := canManage(caller, target, actRotate); err != nil {
		return NewKeyResult{}, err
	}
	k, token, err := a.gw.store.RotateKey(id)
	if err != nil {
		return NewKeyResult{}, asInputErr(err)
	}
	a.gw.audit(caller, "keys.rotate", id, nil)
	return NewKeyResult{Key: ViewKey(k, time.Now()), APIKey: token, Note: shownOnceNote}, nil
}

// RevokeKey disables a key for good.
func (a *Admin) RevokeKey(caller *Key, id string, confirm bool) (KeyView, error) {
	if err := require(caller, ScopeKeysWrite); err != nil {
		return KeyView{}, err
	}
	target, ok := a.gw.store.GetKey(id)
	if !ok {
		return KeyView{}, ErrNotFound
	}
	if err := canManage(caller, target, actRevoke); err != nil {
		return KeyView{}, err
	}
	if !confirm {
		return KeyView{}, ErrConfirmRequired
	}
	k, err := a.gw.store.RevokeKey(id)
	if err != nil {
		return KeyView{}, err
	}
	a.gw.audit(caller, "keys.revoke", id, nil)
	return ViewKey(k, time.Now()), nil
}

// UsageView is usage for one key or for all keys.
type UsageView struct {
	KeyID    string                `json:"key_id,omitempty"`
	TimeZone string                `json:"time_zone"`
	Periods  map[Period]TotalsView `json:"periods"`
	Daily    []DayTotalsView       `json:"daily,omitempty"`
	Limits   *LimitsInput          `json:"limits,omitempty"`
	Resets   map[Period]time.Time  `json:"resets,omitempty"`
	// Live is the key's in-memory rate-limit state.
	Live *LiveView `json:"live,omitempty"`
}

// TotalsView renders Totals with a dollar string.
type TotalsView struct {
	Totals
	CostUSD string `json:"cost_usd"`
}

// DayTotalsView is one day of TotalsView.
type DayTotalsView struct {
	Day string `json:"day"`
	TotalsView
}

func viewTotals(t Totals) TotalsView { return TotalsView{Totals: t, CostUSD: t.Cost.USDString()} }

// Usage returns usage for keyID, or for all keys when keyID is empty.
func (a *Admin) Usage(caller *Key, keyID string, days int) (UsageView, error) {
	if err := require(caller, ScopeUsageRead); err != nil {
		return UsageView{}, err
	}
	owner := keyID
	var limits *LimitsInput
	if owner == "" {
		owner = GlobalCounterID
	} else {
		k, ok := a.gw.store.GetKey(keyID)
		if !ok {
			return UsageView{}, ErrNotFound
		}
		lv := LimitsView(k.Limits)
		limits = &lv
	}
	a.gw.ledger.Flush()
	now := time.Now()
	totals, err := a.gw.store.Usage(owner, now)
	if err != nil {
		return UsageView{}, err
	}
	out := UsageView{KeyID: keyID, TimeZone: a.gw.cfg.TimeZone, Periods: map[Period]TotalsView{}, Limits: limits, Resets: map[Period]time.Time{}}
	if keyID != "" && a.gw.limiter != nil {
		live := a.gw.limiter.Live(keyID)
		out.Live = &live
	}
	for p, t := range totals {
		out.Periods[p] = viewTotals(t)
		if end := a.gw.store.PeriodEnd(p, now); !end.IsZero() {
			out.Resets[p] = end
		}
	}
	if days > 0 {
		daily, errD := a.gw.store.DailyUsage(owner, now, days)
		if errD != nil {
			return UsageView{}, errD
		}
		for _, d := range daily {
			out.Daily = append(out.Daily, DayTotalsView{Day: d.Day, TotalsView: viewTotals(d.Totals)})
		}
	}
	return out, nil
}

// LedgerView is one ledger row for output.
type LedgerView struct {
	LedgerEntry
	CostUSD string `json:"cost_usd"`
}

// Ledger returns recent ledger rows.
func (a *Admin) Ledger(caller *Key, keyID string, limit int) ([]LedgerView, error) {
	if err := require(caller, ScopeUsageRead); err != nil {
		return nil, err
	}
	a.gw.ledger.Flush()
	rows, err := a.gw.store.RecentEntries(keyID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]LedgerView, 0, len(rows))
	for _, r := range rows {
		out = append(out, LedgerView{LedgerEntry: r, CostUSD: r.Cost.USDString()})
	}
	return out, nil
}

// ListPrices returns the price table.
func (a *Admin) ListPrices(caller *Key) ([]PriceInput, error) {
	if err := require(caller, ScopePricingRead); err != nil {
		return nil, err
	}
	prices := a.gw.store.Prices().All()
	out := make([]PriceInput, 0, len(prices))
	for _, p := range prices {
		out = append(out, p.ToInput())
	}
	return out, nil
}

// SetPrice adds or replaces a price. Prices apply to requests recorded from
// now on; past ledger rows keep the price they were charged at.
func (a *Admin) SetPrice(caller *Key, in PriceInput) (PriceInput, error) {
	if err := require(caller, ScopePricingWrite); err != nil {
		return PriceInput{}, err
	}
	p, err := in.ToPrice()
	if err != nil {
		return PriceInput{}, &InputError{Msg: err.Error()}
	}
	if err = a.gw.store.SetPrice(p); err != nil {
		return PriceInput{}, err
	}
	a.gw.audit(caller, "pricing.set", p.Model, nil)
	return p.ToInput(), nil
}

// DeletePrice removes a price.
func (a *Admin) DeletePrice(caller *Key, model string, confirm bool) error {
	if err := require(caller, ScopePricingWrite); err != nil {
		return err
	}
	if !confirm {
		return ErrConfirmRequired
	}
	if err := a.gw.store.DeletePrice(model); err != nil {
		return err
	}
	a.gw.audit(caller, "pricing.delete", model, nil)
	return nil
}

// StatusView summarises the gateway.
type StatusView struct {
	Keys              int      `json:"keys"`
	ActiveKeys        int      `json:"active_keys"`
	Prices            int      `json:"prices"`
	TimeZone          string   `json:"time_zone"`
	RequireGatewayKey bool     `json:"require_gateway_keys"`
	CallerKeyID       string   `json:"caller_key_id"`
	CallerScopes      []string `json:"caller_scopes"`
}

// Status reports gateway state. Any management key may call it.
func (a *Admin) Status(caller *Key) (StatusView, error) {
	if caller == nil || !caller.IsManager() {
		return StatusView{}, ErrForbidden
	}
	now := time.Now()
	keys := a.gw.store.ListKeys()
	active := 0
	for _, k := range keys {
		if k.Active(now) {
			active++
		}
	}
	return StatusView{
		Keys: len(keys), ActiveKeys: active, Prices: len(a.gw.store.Prices().All()),
		TimeZone: a.gw.cfg.TimeZone, RequireGatewayKey: a.gw.cfg.RequireGatewayKeys,
		CallerKeyID: caller.ID, CallerScopes: caller.Scopes,
	}, nil
}

func asInputErr(err error) error {
	if err == nil || errors.Is(err, ErrNotFound) {
		return err
	}
	var ie *InputError
	if errors.As(err, &ie) {
		return err
	}
	// Validation errors from Key.prepare are plain errors; bbolt errors are
	// wrapped by bbolt. Treat anything that is not a bbolt error as input.
	if errors.Is(err, bbolt.ErrDatabaseNotOpen) || errors.Is(err, bbolt.ErrTxClosed) {
		return err
	}
	return &InputError{Msg: err.Error()}
}

// ---------------------------------------------------------------- combos

// ComboView is a combo with its nested combos expanded.
type ComboView struct {
	Combo
	Resolved []ComboTarget `json:"resolved_targets"`
}

// ListCombos returns every combo.
func (a *Admin) ListCombos(caller *Key) ([]ComboView, error) {
	if err := require(caller, ScopeCombosRead); err != nil {
		return nil, err
	}
	out := []ComboView{}
	for _, c := range a.gw.combos.list() {
		_, flat, ok := a.gw.combos.get(c.Name)
		if ok {
			out = append(out, ComboView{Combo: c, Resolved: flat})
		}
	}
	return out, nil
}

// GetCombo returns one combo.
func (a *Admin) GetCombo(caller *Key, name string) (ComboView, error) {
	if err := require(caller, ScopeCombosRead); err != nil {
		return ComboView{}, err
	}
	c, flat, ok := a.gw.combos.get(name)
	if !ok {
		return ComboView{}, ErrNotFound
	}
	return ComboView{Combo: c, Resolved: flat}, nil
}

// SaveCombo creates or replaces a combo.
func (a *Admin) SaveCombo(caller *Key, in Combo) (ComboView, error) {
	if err := require(caller, ScopeCombosWrite); err != nil {
		return ComboView{}, err
	}
	in.UpdatedBy = caller.ID
	saved, err := a.gw.combos.save(in)
	if err != nil {
		a.gw.audit(caller, "combos.save", in.Name, err)
		return ComboView{}, err
	}
	a.gw.audit(caller, "combos.save", saved.Name, nil)
	_, flat, _ := a.gw.combos.get(saved.Name)
	return ComboView{Combo: saved, Resolved: flat}, nil
}

// DeleteCombo removes a combo. It needs confirm.
func (a *Admin) DeleteCombo(caller *Key, name string, confirm bool) error {
	if err := require(caller, ScopeCombosWrite); err != nil {
		return err
	}
	if !confirm {
		return ErrConfirmRequired
	}
	err := a.gw.combos.remove(name)
	a.gw.audit(caller, "combos.delete", name, err)
	return err
}

// ComboPlan shows which targets a key would try, in order, for one request.
type ComboPlan struct {
	Combo   string   `json:"combo"`
	KeyID   string   `json:"key_id,omitempty"`
	Targets []string `json:"targets"`
	Note    string   `json:"note,omitempty"`
}

// ResolveCombo returns the attempt order for a key (or for an unrestricted
// key when keyID is empty). Round-robin and weighted orders change per call.
func (a *Admin) ResolveCombo(caller *Key, name, keyID string) (ComboPlan, error) {
	if err := require(caller, ScopeCombosRead); err != nil {
		return ComboPlan{}, err
	}
	r := a.gw.combos.lookup(name)
	if r == nil {
		return ComboPlan{}, ErrNotFound
	}
	k := &Key{}
	if keyID != "" {
		if err := require(caller, ScopeKeysRead); err != nil {
			return ComboPlan{}, err
		}
		found, ok := a.gw.store.GetKey(keyID)
		if !ok {
			return ComboPlan{}, ErrNotFound
		}
		k = found
	}
	out := ComboPlan{Combo: r.Name, KeyID: keyID, Targets: r.plan(k)}
	if out.Targets == nil {
		out.Targets = []string{}
		out.Note = "this key may not use any target of this combo"
	} else if r.Strategy != StrategyPriority {
		out.Note = "the order changes from request to request with this strategy"
	}
	return out, nil
}
