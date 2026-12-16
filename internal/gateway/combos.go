package gateway

// Combos: a named, ordered set of target models that a client calls as if it
// were one model. The gateway admits the request once, then sends attempts
// back through CLIProxyAPI's own router with the model replaced, moving to the
// next target only before any byte of the answer has reached the client.
//
// The idea comes from OmniRoute and 9router; this is a fresh implementation.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"
)

var bucketCombos = []byte("combos")

// Combo strategies.
const (
	StrategyPriority   = "priority"
	StrategyRoundRobin = "round-robin"
	StrategyWeighted   = "weighted"
)

const (
	comboPrefix          = "combo/"
	comboMaxDepth        = 3
	comboMaxTargets      = 20
	defaultFirstByte     = 90 * time.Second
	defaultComboOverall  = 5 * time.Minute
	maxComboTimeout      = 30 * time.Minute
	defaultComboAttempts = 3
)

var comboNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ComboTarget is one entry of a combo: a model name, or "combo/<name>" to
// include another combo's targets in its place.
type ComboTarget struct {
	Model  string `json:"model"`
	Weight int    `json:"weight,omitempty"`
}

// Combo is a stored combo definition.
type Combo struct {
	Name     string        `json:"name"`
	Strategy string        `json:"strategy"`
	Targets  []ComboTarget `json:"targets"`
	// MaxAttempts caps how many targets one request tries (1-20).
	MaxAttempts int `json:"max_attempts,omitempty"`
	// FirstByteSeconds is the time limit for each attempt's first byte.
	FirstByteSeconds int `json:"first_byte_seconds,omitempty"`
	// OverallSeconds is the time limit for finding an answer at all. It no
	// longer applies once an answer has started streaming.
	OverallSeconds int       `json:"overall_seconds,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
}

// resolvedCombo is a combo with nested combos expanded.
type resolvedCombo struct {
	Combo
	flat []ComboTarget
	rr   *atomic.Uint64
}

func (c *Combo) firstByte() time.Duration {
	if c.FirstByteSeconds <= 0 {
		return defaultFirstByte
	}
	return time.Duration(c.FirstByteSeconds) * time.Second
}

func (c *Combo) overall() time.Duration {
	if c.OverallSeconds <= 0 {
		return defaultComboOverall
	}
	return time.Duration(c.OverallSeconds) * time.Second
}

func (c *Combo) attempts(n int) int {
	a := c.MaxAttempts
	if a <= 0 {
		a = defaultComboAttempts
	}
	if a > n {
		a = n
	}
	return a
}

// normalise validates the definition on its own (not its references).
func (c *Combo) normalise() error {
	c.Name = strings.ToLower(strings.TrimSpace(c.Name))
	if !comboNameRE.MatchString(c.Name) {
		return errors.New("combo name must be 1-64 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	c.Strategy = strings.ToLower(strings.TrimSpace(c.Strategy))
	if c.Strategy == "" {
		c.Strategy = StrategyPriority
	}
	switch c.Strategy {
	case StrategyPriority, StrategyRoundRobin, StrategyWeighted:
	default:
		return fmt.Errorf("unknown strategy %q (use priority, round-robin or weighted)", c.Strategy)
	}
	if len(c.Targets) == 0 {
		return errors.New("a combo needs at least one target")
	}
	if len(c.Targets) > comboMaxTargets {
		return fmt.Errorf("a combo can have at most %d targets", comboMaxTargets)
	}
	for i := range c.Targets {
		t := &c.Targets[i]
		t.Model = strings.TrimSpace(t.Model)
		if t.Model == "" || len(t.Model) > 200 || strings.ContainsAny(t.Model, "*\x00\r\n") {
			return fmt.Errorf("target %d: model must be a plain model name of at most 200 characters", i+1)
		}
		if t.Weight < 0 || t.Weight > 1000 {
			return fmt.Errorf("target %d: weight must be 0-1000", i+1)
		}
		if c.Strategy == StrategyWeighted && t.Weight == 0 {
			t.Weight = 1
		}
		if c.Strategy != StrategyWeighted {
			t.Weight = 0
		}
	}
	if c.MaxAttempts < 0 || c.MaxAttempts > comboMaxTargets {
		return fmt.Errorf("max_attempts must be 0-%d", comboMaxTargets)
	}
	for name, v := range map[string]int{"first_byte_seconds": c.FirstByteSeconds, "overall_seconds": c.OverallSeconds} {
		if v < 0 || time.Duration(v)*time.Second > maxComboTimeout {
			return fmt.Errorf("%s must be 0-%d", name, int(maxComboTimeout/time.Second))
		}
	}
	return nil
}

// comboRef returns the combo name a target refers to, if it is a reference.
func comboRef(model string) (string, bool) {
	if len(model) > len(comboPrefix) && strings.EqualFold(model[:len(comboPrefix)], comboPrefix) {
		return strings.ToLower(model[len(comboPrefix):]), true
	}
	return "", false
}

// flatten expands references depth-first, in order, with cycle detection.
// A weighted reference passes its weight on to each expanded target.
func flatten(all map[string]*Combo, name string) ([]ComboTarget, error) {
	var out []ComboTarget
	var walk func(n string, depth int, stack []string, weight int) error
	walk = func(n string, depth int, stack []string, weight int) error {
		for _, s := range stack {
			if s == n {
				return fmt.Errorf("combo %s refers back to itself (%s)", name, strings.Join(append(stack, n), " -> "))
			}
		}
		if depth > comboMaxDepth {
			return fmt.Errorf("combo %s nests deeper than %d levels", name, comboMaxDepth)
		}
		c := all[n]
		if c == nil {
			return fmt.Errorf("combo %s refers to combo %s, which does not exist", name, n)
		}
		stack = append(stack, n)
		for _, t := range c.Targets {
			if ref, ok := comboRef(t.Model); ok {
				if err := walk(ref, depth+1, stack, t.Weight); err != nil {
					return err
				}
				continue
			}
			w := t.Weight
			if weight > 0 {
				w = weight
			}
			out = append(out, ComboTarget{Model: t.Model, Weight: w})
			if len(out) > comboMaxTargets {
				return fmt.Errorf("combo %s expands to more than %d targets", name, comboMaxTargets)
			}
		}
		return nil
	}
	if err := walk(name, 1, nil, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// comboSet is the in-memory view of the combos bucket.
type comboSet struct {
	store *Store
	mu    sync.RWMutex
	defs  map[string]*Combo
	res   map[string]*resolvedCombo
	rr    map[string]*atomic.Uint64
}

func newComboSet(s *Store) (*comboSet, error) {
	cs := &comboSet{store: s, defs: map[string]*Combo{}, res: map[string]*resolvedCombo{}, rr: map[string]*atomic.Uint64{}}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketCombos).ForEach(func(_, v []byte) error {
			var c Combo
			if err := json.Unmarshal(v, &c); err != nil {
				return err
			}
			cs.defs[c.Name] = &c
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	res, err := resolveAll(cs.defs)
	if err != nil {
		return nil, err
	}
	cs.install(res)
	return cs, nil
}

func resolveAll(defs map[string]*Combo) (map[string]*resolvedCombo, error) {
	out := map[string]*resolvedCombo{}
	names := make([]string, 0, len(defs))
	for n := range defs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		flat, err := flatten(defs, n)
		if err != nil {
			return nil, err
		}
		out[n] = &resolvedCombo{Combo: *defs[n], flat: flat}
	}
	return out, nil
}

// install swaps in a new resolved set, keeping round-robin counters.
func (cs *comboSet) install(res map[string]*resolvedCombo) {
	for n, r := range res {
		ctr := cs.rr[n]
		if ctr == nil {
			ctr = &atomic.Uint64{}
			cs.rr[n] = ctr
		}
		r.rr = ctr
	}
	cs.res = res
}

func (cs *comboSet) any() bool {
	if cs == nil {
		return false
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return len(cs.res) > 0
}

// lookup finds a combo by the model name a client sent: "<name>" or
// "combo/<name>". A bare name only matches when it is a combo.
func (cs *comboSet) lookup(model string) *resolvedCombo {
	m := strings.ToLower(strings.TrimSpace(model))
	if ref, ok := comboRef(m); ok {
		m = ref
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.res[m]
}

func (cs *comboSet) list() []Combo {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	out := make([]Combo, 0, len(cs.defs))
	for _, c := range cs.defs {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (cs *comboSet) get(name string) (Combo, []ComboTarget, bool) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	r := cs.res[strings.ToLower(strings.TrimSpace(name))]
	if r == nil {
		return Combo{}, nil, false
	}
	return r.Combo, append([]ComboTarget(nil), r.flat...), true
}

// save validates c and every combo that refers to it, then stores it.
func (cs *comboSet) save(c Combo) (Combo, error) {
	if err := c.normalise(); err != nil {
		return Combo{}, &InputError{Msg: err.Error()}
	}
	c.UpdatedAt = time.Now().UTC()
	cs.mu.Lock()
	defer cs.mu.Unlock()
	next := make(map[string]*Combo, len(cs.defs)+1)
	for n, d := range cs.defs {
		next[n] = d
	}
	cp := c
	next[c.Name] = &cp
	res, err := resolveAll(next)
	if err != nil {
		return Combo{}, &InputError{Msg: err.Error()}
	}
	if err = cs.store.db.Update(func(tx *bbolt.Tx) error {
		return putJSON(tx.Bucket(bucketCombos), []byte(c.Name), c)
	}); err != nil {
		return Combo{}, err
	}
	cs.defs = next
	cs.install(res)
	return c, nil
}

// remove deletes a combo unless another combo refers to it.
func (cs *comboSet) remove(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.defs[name] == nil {
		return ErrNotFound
	}
	for n, d := range cs.defs {
		for _, t := range d.Targets {
			if ref, ok := comboRef(t.Model); ok && ref == name {
				return &InputError{Msg: fmt.Sprintf("combo %s is used by combo %s; change that combo first", name, n)}
			}
		}
	}
	if err := cs.store.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketCombos).Delete([]byte(name))
	}); err != nil {
		return err
	}
	next := make(map[string]*Combo, len(cs.defs))
	for n, d := range cs.defs {
		if n != name {
			next[n] = d
		}
	}
	res, _ := resolveAll(next) // removing an unreferenced combo cannot break others
	cs.defs = next
	cs.install(res)
	delete(cs.rr, name)
	return nil
}

// plan returns the targets a key may use, in the order to try them.
func (r *resolvedCombo) plan(k *Key) []string {
	grant := comboGranted(k, r.Name)
	allowed := make([]ComboTarget, 0, len(r.flat))
	seen := map[string]bool{}
	for _, t := range r.flat {
		lm := strings.ToLower(t.Model)
		if seen[lm] {
			continue
		}
		ok := false
		if grant {
			ok = !modelDenied(k, t.Model)
		} else {
			ok = ModelAllowed(k, t.Model)
		}
		if ok {
			seen[lm] = true
			allowed = append(allowed, t)
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	ordered := make([]ComboTarget, 0, len(allowed))
	switch r.Strategy {
	case StrategyRoundRobin:
		start := int(r.rr.Add(1)-1) % len(allowed)
		ordered = append(ordered, allowed[start:]...)
		ordered = append(ordered, allowed[:start]...)
	case StrategyWeighted:
		ordered = weightedOrder(allowed)
	default:
		ordered = allowed
	}
	n := r.attempts(len(ordered))
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = ordered[i].Model
	}
	return out
}

// comboGranted reports whether the key's combo allowlist names this combo.
// A granted combo may use its targets even if the key's model allowlist does
// not list them; the key's denied models still apply.
func comboGranted(k *Key, name string) bool {
	for _, p := range k.AllowedCombos {
		if globMatch(strings.ToLower(strings.TrimPrefix(strings.ToLower(p), comboPrefix)), name) {
			return true
		}
	}
	return false
}

func modelDenied(k *Key, model string) bool {
	m := strings.ToLower(model)
	for _, d := range k.DeniedModels {
		if globMatch(strings.ToLower(d), m) {
			return true
		}
	}
	return false
}

// weightedOrder is a weighted shuffle (each next target chosen with
// probability proportional to its weight), using crypto/rand.
func weightedOrder(in []ComboTarget) []ComboTarget {
	rest := append([]ComboTarget(nil), in...)
	out := make([]ComboTarget, 0, len(in))
	for len(rest) > 0 {
		total := 0
		for _, t := range rest {
			total += t.Weight
		}
		pick := 0
		if total > 0 {
			r := int(randUint64() % uint64(total))
			for i, t := range rest {
				if r < t.Weight {
					pick = i
					break
				}
				r -= t.Weight
			}
		}
		out = append(out, rest[pick])
		rest = append(rest[:pick], rest[pick+1:]...)
	}
	return out
}

func randUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(b[:])
}
