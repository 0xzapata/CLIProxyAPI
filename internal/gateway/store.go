package gateway

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

const dbFileName = "gateway.db"

var (
	bucketKeys      = []byte("keys")
	bucketLedger    = []byte("ledger")
	bucketLedgerIDs = []byte("ledger_ids")
	bucketCounters  = []byte("counters")
	bucketPrices    = []byte("prices")
	bucketMeta      = []byte("meta")
	bucketAudit     = []byte("audit")

	allBuckets = [][]byte{bucketKeys, bucketLedger, bucketLedgerIDs, bucketCounters, bucketPrices, bucketMeta, bucketAudit, bucketCombos}

	// ErrNotFound is returned when a key or price does not exist.
	ErrNotFound = errors.New("not found")
)

// GlobalCounterID is the counter owner that sums every gateway key.
const GlobalCounterID = "*"

// Store keeps gateway state in a bbolt file. Keys and prices are cached in
// memory; every write goes to disk first and then replaces the cached value,
// so a revoke or edit applies to the very next request.
//
// Cached *Key values are never mutated after they are published; an update
// stores a new value. Callers may therefore keep and read them freely.
type Store struct {
	db     *bbolt.DB
	hasher keyHasher
	loc    *time.Location
	now    func() time.Time

	mu   sync.RWMutex
	keys map[string]*Key
	// writeMu orders key writes with their publish to the in-memory map, so
	// an older write can never be published after a newer one (for example a
	// rotation landing after a revoke and bringing the key back).
	writeMu sync.Mutex

	prices *PriceTable
}

// OpenStore opens or creates gateway.db in dir.
func OpenStore(dir string, secret []byte, loc *time.Location) (*Store, error) {
	if len(secret) < 32 {
		return nil, errors.New("gateway secret must be at least 32 bytes")
	}
	if loc == nil {
		loc = time.UTC
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create gateway data dir: %w", err)
	}
	db, err := bbolt.Open(filepath.Join(dir, dbFileName), 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open gateway db (is another instance running?): %w", err)
	}
	s := &Store{
		db:     db,
		hasher: keyHasher{secret: append([]byte(nil), secret...)},
		loc:    loc,
		now:    time.Now,
		keys:   map[string]*Key{},
		prices: NewPriceTable(nil),
	}
	if err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range allBuckets {
			if _, errB := tx.CreateBucketIfNotExists(b); errB != nil {
				return errB
			}
		}
		return s.checkSecret(tx)
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err = s.load(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// checkSecret stores a fingerprint of the secret on first use and refuses to
// open the database with a different one, which would silently break every key.
func (s *Store) checkSecret(tx *bbolt.Tx) error {
	meta := tx.Bucket(bucketMeta)
	fp := s.hasher.hash("secret-fingerprint")
	stored := meta.Get([]byte("secret_fp"))
	if stored == nil {
		return meta.Put([]byte("secret_fp"), fp)
	}
	if !hmac.Equal(stored, fp) {
		return errors.New("gateway secret does not match the one this database was created with; restore the original secret or move gateway.db aside")
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) load() error {
	keys := map[string]*Key{}
	var prices []Price
	err := s.db.View(func(tx *bbolt.Tx) error {
		if err := tx.Bucket(bucketKeys).ForEach(func(k, v []byte) error {
			key := &Key{}
			if err := json.Unmarshal(v, key); err != nil {
				return fmt.Errorf("decode key %s: %w", k, err)
			}
			if err := key.prepare(); err != nil {
				return fmt.Errorf("key %s: %w", k, err)
			}
			keys[key.ID] = key
			return nil
		}); err != nil {
			return err
		}
		return tx.Bucket(bucketPrices).ForEach(func(_, v []byte) error {
			var p Price
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			prices = append(prices, p)
			return nil
		})
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.keys = keys
	s.mu.Unlock()
	s.prices.Replace(prices)
	return nil
}

// ---------------------------------------------------------------- keys

// KeySpec describes the editable fields of a key. Nil fields are left as they
// are on update and empty on create.
type KeySpec struct {
	Name          *string    `json:"name,omitempty"`
	Scopes        *[]string  `json:"scopes,omitempty"`
	AllowedModels *[]string  `json:"allowed_models,omitempty"`
	DeniedModels  *[]string  `json:"denied_models,omitempty"`
	AllowedCombos *[]string  `json:"allowed_combos,omitempty"`
	IPAllowlist   *[]string  `json:"ip_allowlist,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	ClearExpiry   bool       `json:"clear_expiry,omitempty"`
	Limits        *Limits    `json:"-"`
}

func (spec KeySpec) apply(k *Key) {
	if spec.Name != nil {
		k.Name = *spec.Name
	}
	if spec.Scopes != nil {
		k.Scopes = append([]string(nil), (*spec.Scopes)...)
	}
	if spec.AllowedModels != nil {
		k.AllowedModels = append([]string(nil), (*spec.AllowedModels)...)
	}
	if spec.DeniedModels != nil {
		k.DeniedModels = append([]string(nil), (*spec.DeniedModels)...)
	}
	if spec.AllowedCombos != nil {
		k.AllowedCombos = append([]string(nil), (*spec.AllowedCombos)...)
	}
	if spec.IPAllowlist != nil {
		k.IPAllowlist = append([]string(nil), (*spec.IPAllowlist)...)
	}
	if spec.ClearExpiry {
		k.ExpiresAt = nil
	} else if spec.ExpiresAt != nil {
		t := spec.ExpiresAt.UTC()
		k.ExpiresAt = &t
	}
	if spec.Limits != nil {
		k.Limits = *spec.Limits
	}
}

// CreateKey makes a new key and returns it with its token. The token is not
// stored anywhere and cannot be shown again.
func (s *Store) CreateKey(spec KeySpec, createdBy string) (*Key, string, error) {
	now := s.now().UTC()
	for attempt := 0; attempt < 5; attempt++ {
		id, secret, err := newKeyMaterial()
		if err != nil {
			return nil, "", err
		}
		k := &Key{ID: id, CreatedAt: now, UpdatedAt: now, CreatedBy: createdBy}
		spec.apply(k)
		if k.Name == "" {
			k.Name = "key-" + id[:6]
		}
		if err = k.prepare(); err != nil {
			return nil, "", err
		}
		k.Hash = s.hasher.hash(secret)
		exists := false
		s.writeMu.Lock()
		err = s.db.Update(func(tx *bbolt.Tx) error {
			b := tx.Bucket(bucketKeys)
			if b.Get([]byte(id)) != nil {
				exists = true
				return nil
			}
			return putJSON(b, []byte(id), k)
		})
		if err == nil && !exists {
			s.publishKey(k)
		}
		s.writeMu.Unlock()
		if err != nil {
			return nil, "", err
		}
		if exists {
			continue
		}
		return k, formatKey(id, secret), nil
	}
	return nil, "", errors.New("could not allocate a unique key id")
}

// UpdateKey applies spec to an existing key.
func (s *Store) UpdateKey(id string, spec KeySpec) (*Key, error) {
	return s.mutateKey(id, func(k *Key) error {
		spec.apply(k)
		return nil
	})
}

// RotateKey replaces a key's secret and returns the new token. The old token
// stops working at once.
func (s *Store) RotateKey(id string) (*Key, string, error) {
	_, secret, err := newKeyMaterial()
	if err != nil {
		return nil, "", err
	}
	k, err := s.mutateKey(id, func(k *Key) error {
		if k.RevokedAt != nil {
			return errors.New("key is revoked")
		}
		k.Hash = s.hasher.hash(secret)
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return k, formatKey(id, secret), nil
}

// RevokeKey disables a key for good. Usage history is kept.
func (s *Store) RevokeKey(id string) (*Key, error) {
	return s.mutateKey(id, func(k *Key) error {
		if k.RevokedAt == nil {
			t := s.now().UTC()
			k.RevokedAt = &t
		}
		return nil
	})
}

func (s *Store) mutateKey(id string, fn func(*Key) error) (*Key, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var out *Key
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketKeys)
		raw := b.Get([]byte(id))
		if raw == nil {
			return ErrNotFound
		}
		k := &Key{}
		if err := json.Unmarshal(raw, k); err != nil {
			return err
		}
		if err := fn(k); err != nil {
			return err
		}
		if err := k.prepare(); err != nil {
			return err
		}
		k.UpdatedAt = s.now().UTC()
		out = k
		return putJSON(b, []byte(id), k)
	})
	if err != nil {
		return nil, err
	}
	s.publishKey(out)
	return out, nil
}

func (s *Store) publishKey(k *Key) {
	s.mu.Lock()
	s.keys[k.ID] = k
	s.mu.Unlock()
}

// GetKey returns a key by id.
func (s *Store) GetKey(id string) (*Key, bool) {
	s.mu.RLock()
	k, ok := s.keys[id]
	s.mu.RUnlock()
	return k, ok
}

// ListKeys returns every key, newest first.
func (s *Store) ListKeys() []*Key {
	s.mu.RLock()
	out := make([]*Key, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// HasActiveAdmin reports whether any usable key holds the admin scope.
func (s *Store) HasActiveAdmin() bool {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.keys {
		if k.Active(now) && k.HasScope(ScopeAdmin) {
			return true
		}
	}
	return false
}

// Authenticate checks a client token. It takes the same time whether the id
// is unknown, the secret is wrong, or the key is revoked.
func (s *Store) Authenticate(token string) (*Key, error) {
	id, secret, ok := splitKey(token)
	if !ok {
		return nil, ErrInvalidKey
	}
	got := s.hasher.hash(secret)
	k, found := s.GetKey(id)
	want := dummyHash
	if found {
		want = k.Hash
	}
	match := hmac.Equal(got, want)
	if !found || !match || !k.Active(s.now()) {
		return nil, ErrInvalidKey
	}
	return k, nil
}

// ---------------------------------------------------------------- prices

// Prices returns the price table.
func (s *Store) Prices() *PriceTable { return s.prices }

// SetPrice adds or replaces a price.
func (s *Store) SetPrice(p Price) error {
	p.Model = strings.TrimSpace(p.Model)
	if p.Model == "" {
		return errors.New("model is required")
	}
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return putJSON(tx.Bucket(bucketPrices), []byte(strings.ToLower(p.Model)), p)
	}); err != nil {
		return err
	}
	return s.reloadPrices()
}

// DeletePrice removes a price.
func (s *Store) DeletePrice(model string) error {
	key := []byte(strings.ToLower(strings.TrimSpace(model)))
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketPrices)
		if b.Get(key) == nil {
			return ErrNotFound
		}
		return b.Delete(key)
	})
	if err != nil {
		return err
	}
	return s.reloadPrices()
}

func (s *Store) reloadPrices() error {
	var prices []Price
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketPrices).ForEach(func(_, v []byte) error {
			var p Price
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			prices = append(prices, p)
			return nil
		})
	})
	if err != nil {
		return err
	}
	s.prices.Replace(prices)
	return nil
}

// ---------------------------------------------------------------- ledger

// LedgerEntry is one priced usage record for a gateway key.
type LedgerEntry struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	TraceID   string    `json:"trace_id,omitempty"`
	KeyID     string    `json:"key_id"`
	Model     string    `json:"model"`
	Alias     string    `json:"alias,omitempty"`
	Provider  string    `json:"provider,omitempty"`
	AuthID    string    `json:"auth_id,omitempty"`
	Stream    bool      `json:"stream,omitempty"`
	Failed    bool      `json:"failed,omitempty"`
	Status    int       `json:"status,omitempty"`
	LatencyMS int64     `json:"latency_ms,omitempty"`
	Tokens    Tokens    `json:"tokens"`
	Cost      Pico      `json:"cost_pico"`
	Unpriced  bool      `json:"unpriced,omitempty"`
	Price     *Price    `json:"price,omitempty"`

	// hold links the entry to the admission reservation of its request.
	hold *hold
	// notStored marks an entry the ledger failed to write. Its hold is left
	// in place so the budget check keeps counting the estimate.
	notStored bool
}

// Totals are summed usage for one key and period.
type Totals struct {
	Requests        int64 `json:"requests"`
	Failed          int64 `json:"failed"`
	Unpriced        int64 `json:"unpriced"`
	InputTokens     int64 `json:"input_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens"`
	CacheWriteToks  int64 `json:"cache_write_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	ReasoningTokens int64 `json:"reasoning_tokens"`
	TotalTokens     int64 `json:"total_tokens"`
	Cost            Pico  `json:"cost_pico"`
}

func (t *Totals) add(e *LedgerEntry) {
	t.Requests = addSatInt(t.Requests, 1)
	if e.Failed {
		t.Failed = addSatInt(t.Failed, 1)
	}
	if e.Unpriced {
		t.Unpriced = addSatInt(t.Unpriced, 1)
	}
	t.InputTokens = addSatInt(t.InputTokens, e.Tokens.Input)
	t.CacheReadTokens = addSatInt(t.CacheReadTokens, e.Tokens.CacheRead)
	t.CacheWriteToks = addSatInt(t.CacheWriteToks, e.Tokens.CacheWrite)
	t.OutputTokens = addSatInt(t.OutputTokens, e.Tokens.Output)
	t.ReasoningTokens = addSatInt(t.ReasoningTokens, e.Tokens.Reasoning)
	t.TotalTokens = addSatInt(t.TotalTokens, e.Tokens.Total())
	t.Cost = addSat(t.Cost, e.Cost)
}

// Period names a budget window.
type Period string

// Budget windows.
const (
	PeriodDay   Period = "day"
	PeriodWeek  Period = "week"
	PeriodMonth Period = "month"
	PeriodAll   Period = "all"
)

// AllPeriods lists every window in display order.
var AllPeriods = []Period{PeriodDay, PeriodWeek, PeriodMonth, PeriodAll}

// periodKey names the window that t falls in, in the store's time zone.
func (s *Store) periodKey(p Period, t time.Time) string {
	t = t.In(s.loc)
	switch p {
	case PeriodDay:
		return "d:" + t.Format("2006-01-02")
	case PeriodWeek:
		y, w := t.ISOWeek()
		return fmt.Sprintf("w:%04d-W%02d", y, w)
	case PeriodMonth:
		return "m:" + t.Format("2006-01")
	default:
		return "all"
	}
}

// PeriodStart returns when the window containing t began.
func (s *Store) PeriodStart(p Period, t time.Time) time.Time {
	t = t.In(s.loc)
	y, m, d := t.Date()
	switch p {
	case PeriodDay:
		return time.Date(y, m, d, 0, 0, 0, 0, s.loc)
	case PeriodWeek:
		wd := (int(t.Weekday()) + 6) % 7 // Monday = 0
		return time.Date(y, m, d-wd, 0, 0, 0, 0, s.loc)
	case PeriodMonth:
		return time.Date(y, m, 1, 0, 0, 0, 0, s.loc)
	default:
		return time.Time{}
	}
}

// PeriodEnd returns when the window containing t ends (zero for PeriodAll).
func (s *Store) PeriodEnd(p Period, t time.Time) time.Time {
	start := s.PeriodStart(p, t)
	switch p {
	case PeriodDay:
		return start.AddDate(0, 0, 1)
	case PeriodWeek:
		return start.AddDate(0, 0, 7)
	case PeriodMonth:
		return start.AddDate(0, 1, 0)
	default:
		return time.Time{}
	}
}

func counterKey(owner, period string) []byte {
	return []byte(owner + "\x00" + period)
}

func ledgerKey(t time.Time, requestID string) []byte {
	buf := make([]byte, 8, 8+len(requestID))
	binary.BigEndian.PutUint64(buf, uint64(t.UnixNano()))
	return append(buf, requestID...)
}

// WriteEntries stores entries and updates period totals in one transaction.
// Entries whose RequestID is already stored are skipped, so a record that is
// delivered twice is only counted once. It returns how many were new.
func (s *Store) WriteEntries(entries []*LedgerEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	written := 0
	err := s.db.Update(func(tx *bbolt.Tx) error {
		written = 0
		ledger := tx.Bucket(bucketLedger)
		ids := tx.Bucket(bucketLedgerIDs)
		counters := tx.Bucket(bucketCounters)
		pending := map[string]*Totals{}
		getTotals := func(k []byte) (*Totals, error) {
			if t, ok := pending[string(k)]; ok {
				return t, nil
			}
			t := &Totals{}
			if raw := counters.Get(k); raw != nil {
				if err := json.Unmarshal(raw, t); err != nil {
					return nil, err
				}
			}
			pending[string(k)] = t
			return t, nil
		}
		for _, e := range entries {
			if e == nil || e.RequestID == "" || e.KeyID == "" {
				continue
			}
			if ids.Get([]byte(e.RequestID)) != nil {
				continue
			}
			lk := ledgerKey(e.Time, e.RequestID)
			if err := putJSON(ledger, lk, e); err != nil {
				return err
			}
			if err := ids.Put([]byte(e.RequestID), lk); err != nil {
				return err
			}
			for _, owner := range []string{e.KeyID, GlobalCounterID} {
				for _, p := range AllPeriods {
					t, err := getTotals(counterKey(owner, s.periodKey(p, e.Time)))
					if err != nil {
						return err
					}
					t.add(e)
				}
			}
			written++
		}
		for k, t := range pending {
			if err := putJSON(counters, []byte(k), t); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return written, nil
}

// Usage returns a key's totals for every window containing now. Use
// GlobalCounterID for the sum over all keys.
func (s *Store) Usage(owner string, now time.Time) (map[Period]Totals, error) {
	out := map[Period]Totals{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCounters)
		for _, p := range AllPeriods {
			var t Totals
			if raw := b.Get(counterKey(owner, s.periodKey(p, now))); raw != nil {
				if err := json.Unmarshal(raw, &t); err != nil {
					return err
				}
			}
			out[p] = t
		}
		return nil
	})
	return out, err
}

// DailyUsage returns a key's totals for each of the last n days, oldest first.
func (s *Store) DailyUsage(owner string, now time.Time, days int) ([]DayTotals, error) {
	if days < 1 {
		days = 1
	}
	if days > 366 {
		days = 366
	}
	start := s.PeriodStart(PeriodDay, now)
	out := make([]DayTotals, 0, days)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCounters)
		for i := days - 1; i >= 0; i-- {
			day := start.AddDate(0, 0, -i)
			var t Totals
			if raw := b.Get(counterKey(owner, s.periodKey(PeriodDay, day))); raw != nil {
				if err := json.Unmarshal(raw, &t); err != nil {
					return err
				}
			}
			out = append(out, DayTotals{Day: day.Format("2006-01-02"), Totals: t})
		}
		return nil
	})
	return out, err
}

// DayTotals is one day of usage.
type DayTotals struct {
	Day string `json:"day"`
	Totals
}

// RecentEntries returns up to limit of the newest ledger rows, optionally for
// one key only.
func (s *Store) RecentEntries(keyID string, limit int) ([]LedgerEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []LedgerEntry
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketLedger).Cursor()
		for k, v := c.Last(); k != nil && len(out) < limit; k, v = c.Prev() {
			var e LedgerEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if keyID != "" && e.KeyID != keyID {
				continue
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// Prune deletes ledger rows and daily totals older than the retention period.
// Weekly, monthly and all-time totals are kept.
func (s *Store) Prune(now time.Time, retentionDays int) (int, error) {
	if retentionDays < 1 {
		return 0, nil
	}
	cutoff := now.AddDate(0, 0, -retentionDays)
	cutoffKey := make([]byte, 8)
	binary.BigEndian.PutUint64(cutoffKey, uint64(cutoff.UnixNano()))
	cutoffDay := "d:" + cutoff.In(s.loc).Format("2006-01-02")
	removed := 0
	// Delete in chunks so one prune never holds the write lock for long.
	for {
		n := 0
		err := s.db.Update(func(tx *bbolt.Tx) error {
			ledger := tx.Bucket(bucketLedger)
			ids := tx.Bucket(bucketLedgerIDs)
			c := ledger.Cursor()
			var toDelete [][]byte
			for k, _ := c.First(); k != nil && bytes.Compare(k[:8], cutoffKey) < 0 && len(toDelete) < 1000; k, _ = c.Next() {
				toDelete = append(toDelete, append([]byte(nil), k...))
			}
			for _, k := range toDelete {
				if err := ledger.Delete(k); err != nil {
					return err
				}
				if err := ids.Delete(k[8:]); err != nil {
					return err
				}
			}
			n = len(toDelete)
			return nil
		})
		if err != nil {
			return removed, err
		}
		removed += n
		if n < 1000 {
			break
		}
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCounters)
		var toDelete [][]byte
		if err := b.ForEach(func(k, _ []byte) error {
			_, period, ok := bytes.Cut(k, []byte{0})
			if ok && bytes.HasPrefix(period, []byte("d:")) && string(period) < cutoffDay {
				toDelete = append(toDelete, append([]byte(nil), k...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range toDelete {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
	return removed, err
}

// Meta reads a value from the meta bucket.
func (s *Store) Meta(key string) []byte {
	var out []byte
	_ = s.db.View(func(tx *bbolt.Tx) error {
		if v := tx.Bucket(bucketMeta).Get([]byte(key)); v != nil {
			out = append([]byte(nil), v...)
		}
		return nil
	})
	return out
}

// SetMeta writes a value to the meta bucket.
func (s *Store) SetMeta(key string, value []byte) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMeta).Put([]byte(key), value)
	})
}

func putJSON(b *bbolt.Bucket, key []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}
