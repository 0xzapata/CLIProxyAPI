package gateway

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// Price holds per-token prices in pico-dollars for one model or pattern.
type Price struct {
	// Model is an exact model name or a pattern where '*' matches any run of
	// characters (including '/'). Matching is case-insensitive.
	Model      string `json:"model"`
	Input      Pico   `json:"input_pico_per_token"`
	Output     Pico   `json:"output_pico_per_token"`
	CacheRead  Pico   `json:"cache_read_pico_per_token"`
	CacheWrite Pico   `json:"cache_write_pico_per_token"`
	// CacheReadSet and CacheWriteSet record whether the cache prices were
	// given; when not, cache tokens are billed at the input price.
	CacheReadSet  bool `json:"cache_read_set,omitempty"`
	CacheWriteSet bool `json:"cache_write_set,omitempty"`
}

// PriceInput is the human-facing form of a price, in USD per million tokens.
type PriceInput struct {
	Model      string `yaml:"model" json:"model"`
	Input      string `yaml:"input" json:"input"`
	Output     string `yaml:"output" json:"output"`
	CacheRead  string `yaml:"cache-read" json:"cache_read,omitempty"`
	CacheWrite string `yaml:"cache-write" json:"cache_write,omitempty"`
}

// ToPrice validates a PriceInput and converts it to a Price.
func (in PriceInput) ToPrice() (Price, error) {
	model := strings.TrimSpace(in.Model)
	if model == "" {
		return Price{}, fmt.Errorf("price: model is required")
	}
	if len(model) > 200 {
		return Price{}, fmt.Errorf("price: model name too long")
	}
	p := Price{Model: model}
	var err error
	if p.Input, err = ParsePricePerMillion(in.Input); err != nil {
		return Price{}, fmt.Errorf("price %q input: %w", model, err)
	}
	if p.Output, err = ParsePricePerMillion(in.Output); err != nil {
		return Price{}, fmt.Errorf("price %q output: %w", model, err)
	}
	if strings.TrimSpace(in.CacheRead) != "" {
		if p.CacheRead, err = ParsePricePerMillion(in.CacheRead); err != nil {
			return Price{}, fmt.Errorf("price %q cache-read: %w", model, err)
		}
		p.CacheReadSet = true
	}
	if strings.TrimSpace(in.CacheWrite) != "" {
		if p.CacheWrite, err = ParsePricePerMillion(in.CacheWrite); err != nil {
			return Price{}, fmt.Errorf("price %q cache-write: %w", model, err)
		}
		p.CacheWriteSet = true
	}
	return p, nil
}

// Input returns the human-facing form of the price.
func (p Price) ToInput() PriceInput {
	out := PriceInput{
		Model:  p.Model,
		Input:  p.Input.PricePerMillionString(),
		Output: p.Output.PricePerMillionString(),
	}
	if p.CacheReadSet {
		out.CacheRead = p.CacheRead.PricePerMillionString()
	}
	if p.CacheWriteSet {
		out.CacheWrite = p.CacheWrite.PricePerMillionString()
	}
	return out
}

func (p Price) cacheReadPrice() Pico {
	if p.CacheReadSet {
		return p.CacheRead
	}
	return p.Input
}

func (p Price) cacheWritePrice() Pico {
	if p.CacheWriteSet {
		return p.CacheWrite
	}
	return p.Input
}

// Tokens is the billable token breakdown of one execution.
type Tokens struct {
	Input      int64 `json:"input"` // uncached input
	CacheRead  int64 `json:"cache_read"`
	CacheWrite int64 `json:"cache_write"`
	Output     int64 `json:"output"` // includes reasoning
	Reasoning  int64 `json:"reasoning"`
}

// Total returns all billable tokens.
func (t Tokens) Total() int64 {
	return addSatInt(addSatInt(addSatInt(t.Input, t.CacheRead), t.CacheWrite), t.Output)
}

// Cost computes the cost of a token breakdown at this price.
func (p Price) Cost(t Tokens) Pico {
	cost := mulSat(t.Input, p.Input)
	cost = addSat(cost, mulSat(t.CacheRead, p.cacheReadPrice()))
	cost = addSat(cost, mulSat(t.CacheWrite, p.cacheWritePrice()))
	cost = addSat(cost, mulSat(t.Output, p.Output))
	return cost
}

// TokensFromDetail converts CLIProxyAPI's usage detail into a billable
// breakdown. It prefers the normalised TokenBreakdown, which already splits
// uncached input, cache reads and cache writes, and counts reasoning inside
// output. When the breakdown is missing or invalid it falls back to the flat
// fields, assuming cache counts are separate from input (the conservative
// choice: it never bills cache tokens at zero).
func TokensFromDetail(d coreusage.Detail) Tokens {
	if b := d.TokenBreakdown; b.Valid() && b.TotalTokens > 0 {
		return Tokens{
			Input:      b.Input.UncachedTokens,
			CacheRead:  b.Input.CacheReadTokens,
			CacheWrite: b.Input.CacheWriteTokens,
			Output:     b.Output.TotalTokens,
			Reasoning:  b.Output.ReasoningTokens,
		}
	}
	t := Tokens{
		Input:      nonNeg(d.InputTokens),
		CacheRead:  nonNeg(d.CacheReadTokens),
		CacheWrite: nonNeg(d.CacheCreationTokens),
		Output:     nonNeg(d.OutputTokens),
		Reasoning:  nonNeg(d.ReasoningTokens),
	}
	// Some upstreams report reasoning separately from output. Bill it as
	// output in that case, and never count it twice.
	if t.Reasoning > t.Output {
		t.Output = t.Reasoning
	}
	return t
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// PriceTable resolves model names to prices. It is safe for concurrent use.
type PriceTable struct {
	mu       sync.RWMutex
	exact    map[string]Price
	patterns []Price // sorted: longest literal prefix first, then most specific
}

// NewPriceTable builds a table from a list of prices. Later entries replace
// earlier ones with the same model string.
func NewPriceTable(prices []Price) *PriceTable {
	t := &PriceTable{}
	t.Replace(prices)
	return t
}

// Replace swaps the table's contents.
func (t *PriceTable) Replace(prices []Price) {
	exact := make(map[string]Price)
	byPattern := make(map[string]Price)
	for _, p := range prices {
		key := strings.ToLower(strings.TrimSpace(p.Model))
		if key == "" {
			continue
		}
		if strings.Contains(key, "*") {
			byPattern[key] = p
		} else {
			exact[key] = p
		}
	}
	patterns := make([]Price, 0, len(byPattern))
	for _, p := range byPattern {
		patterns = append(patterns, p)
	}
	sort.Slice(patterns, func(i, j int) bool {
		a := strings.ToLower(patterns[i].Model)
		b := strings.ToLower(patterns[j].Model)
		la, lb := literalLen(a), literalLen(b)
		if la != lb {
			return la > lb
		}
		return a < b
	})
	t.mu.Lock()
	t.exact = exact
	t.patterns = patterns
	t.mu.Unlock()
}

// Lookup returns the price for a model and whether one was found.
func (t *PriceTable) Lookup(model string) (Price, bool) {
	if t == nil {
		return Price{}, false
	}
	key := strings.ToLower(strings.TrimSpace(model))
	if key == "" {
		return Price{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if p, ok := t.exact[key]; ok {
		return p, true
	}
	for _, p := range t.patterns {
		if globMatch(strings.ToLower(p.Model), key) {
			return p, true
		}
	}
	return Price{}, false
}

// All returns every price, sorted by model.
func (t *PriceTable) All() []Price {
	t.mu.RLock()
	out := make([]Price, 0, len(t.exact)+len(t.patterns))
	for _, p := range t.exact {
		out = append(out, p)
	}
	out = append(out, t.patterns...)
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Model) < strings.ToLower(out[j].Model) })
	return out
}

func literalLen(pattern string) int {
	return len(strings.ReplaceAll(pattern, "*", ""))
}

// globMatch reports whether name matches pattern, where '*' matches any run
// of characters, including none and including '/'. Both inputs should be
// lower-cased by the caller. It runs in O(len(pattern)*len(name)) worst case
// and does not use regular expressions.
func globMatch(pattern, name string) bool {
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star = p
			mark = n
			p++
		case p < len(pattern) && pattern[p] == name[n]:
			p++
			n++
		case star >= 0:
			p = star + 1
			mark++
			n = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
