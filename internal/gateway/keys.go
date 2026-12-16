package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// KeyPrefix starts every gateway key, so the middleware can tell gateway keys
// apart from CLIProxyAPI's own config keys without a lookup.
const KeyPrefix = "cpk_"

const (
	keyIDBytes     = 8  // 64-bit public id; collisions are checked on create
	keySecretBytes = 32 // 256-bit secret
	maxListLen     = 256
	maxNameLen     = 120
)

var (
	idEncoding     = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	secretEncoding = base64.RawURLEncoding

	// ErrInvalidKey is returned for any malformed, unknown, revoked or expired
	// key. Callers must not tell these cases apart in responses.
	ErrInvalidKey = errors.New("invalid api key")
)

// Scopes understood by the gateway. Inference needs no scope; management
// scopes are only for the MCP server.
const (
	ScopeAdmin        = "admin"
	ScopeKeysRead     = "keys:read"
	ScopeKeysWrite    = "keys:write"
	ScopeUsageRead    = "usage:read"
	ScopeCombosRead   = "combos:read"
	ScopeCombosWrite  = "combos:write"
	ScopePricingRead  = "pricing:read"
	ScopePricingWrite = "pricing:write"
)

// KnownScopes lists every valid scope.
var KnownScopes = []string{
	ScopeAdmin, ScopeKeysRead, ScopeKeysWrite, ScopeUsageRead,
	ScopeCombosRead, ScopeCombosWrite, ScopePricingRead, ScopePricingWrite,
}

// Limits are per-key caps. Zero means unlimited for every field.
type Limits struct {
	RPM           int64 `json:"rpm,omitempty"`
	TPM           int64 `json:"tpm,omitempty"`
	MaxConcurrent int64 `json:"max_concurrent,omitempty"`

	DailyUSD   Pico `json:"daily_usd_pico,omitempty"`
	WeeklyUSD  Pico `json:"weekly_usd_pico,omitempty"`
	MonthlyUSD Pico `json:"monthly_usd_pico,omitempty"`
	TotalUSD   Pico `json:"total_usd_pico,omitempty"`

	DailyTokens   int64 `json:"daily_tokens,omitempty"`
	WeeklyTokens  int64 `json:"weekly_tokens,omitempty"`
	MonthlyTokens int64 `json:"monthly_tokens,omitempty"`
}

// HasUSDBudget reports whether any dollar cap is set.
func (l Limits) HasUSDBudget() bool {
	return l.DailyUSD > 0 || l.WeeklyUSD > 0 || l.MonthlyUSD > 0 || l.TotalUSD > 0
}

// Key is a stored gateway key. The secret itself is never stored.
type Key struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Hash      []byte     `json:"hash"` // HMAC-SHA256(server secret, key secret)
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedBy string     `json:"created_by,omitempty"`

	Scopes        []string `json:"scopes,omitempty"`
	AllowedModels []string `json:"allowed_models,omitempty"` // empty = any model
	DeniedModels  []string `json:"denied_models,omitempty"`
	AllowedCombos []string `json:"allowed_combos,omitempty"` // combo names that grant their targets
	IPAllowlist   []string `json:"ip_allowlist,omitempty"`   // CIDRs or single addresses; empty = any

	Limits Limits `json:"limits"`

	prefixes []netip.Prefix // parsed IPAllowlist, filled on load
}

// Active reports whether the key can be used at time now.
func (k *Key) Active(now time.Time) bool {
	if k == nil || k.RevokedAt != nil {
		return false
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return false
	}
	return true
}

// HasScope reports whether the key holds a scope (admin holds every scope).
func (k *Key) HasScope(scope string) bool {
	if k == nil {
		return false
	}
	for _, s := range k.Scopes {
		if s == ScopeAdmin || s == scope {
			return true
		}
	}
	return false
}

// IsManager reports whether the key has any management scope.
func (k *Key) IsManager() bool { return k != nil && len(k.Scopes) > 0 }

// AllowsIP reports whether addr is inside the key's IP allowlist.
func (k *Key) AllowsIP(addr netip.Addr) bool {
	if len(k.IPAllowlist) == 0 {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range k.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// prepare validates and normalises the key's lists and caches parsed values.
func (k *Key) prepare() error {
	k.Name = strings.TrimSpace(k.Name)
	if len(k.Name) > maxNameLen {
		return fmt.Errorf("name longer than %d characters", maxNameLen)
	}
	var err error
	if k.Scopes, err = normaliseScopes(k.Scopes); err != nil {
		return err
	}
	if k.AllowedModels, err = normaliseList("allowed_models", k.AllowedModels); err != nil {
		return err
	}
	if k.DeniedModels, err = normaliseList("denied_models", k.DeniedModels); err != nil {
		return err
	}
	if k.AllowedCombos, err = normaliseList("allowed_combos", k.AllowedCombos); err != nil {
		return err
	}
	if len(k.IPAllowlist) > maxListLen {
		return fmt.Errorf("ip_allowlist has more than %d entries", maxListLen)
	}
	prefixes := make([]netip.Prefix, 0, len(k.IPAllowlist))
	cleaned := make([]string, 0, len(k.IPAllowlist))
	for _, raw := range k.IPAllowlist {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, errP := parsePrefix(raw)
		if errP != nil {
			return fmt.Errorf("ip_allowlist entry %q: %w", raw, errP)
		}
		prefixes = append(prefixes, p)
		cleaned = append(cleaned, p.String())
	}
	k.IPAllowlist = cleaned
	k.prefixes = prefixes
	if err = k.Limits.validate(); err != nil {
		return err
	}
	return nil
}

func (l Limits) validate() error {
	for name, v := range map[string]int64{
		"rpm": l.RPM, "tpm": l.TPM, "max_concurrent": l.MaxConcurrent,
		"daily_tokens": l.DailyTokens, "weekly_tokens": l.WeeklyTokens, "monthly_tokens": l.MonthlyTokens,
		"daily_usd": int64(l.DailyUSD), "weekly_usd": int64(l.WeeklyUSD), "monthly_usd": int64(l.MonthlyUSD), "total_usd": int64(l.TotalUSD),
	} {
		if v < 0 {
			return fmt.Errorf("limit %s must not be negative", name)
		}
	}
	return nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func normaliseScopes(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		known := false
		for _, k := range KnownScopes {
			if k == s {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown scope %q", s)
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

func normaliseList(field string, in []string) ([]string, error) {
	if len(in) > maxListLen {
		return nil, fmt.Errorf("%s has more than %d entries", field, maxListLen)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > 200 {
			return nil, fmt.Errorf("%s entry too long", field)
		}
		lower := strings.ToLower(s)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		out = append(out, s)
	}
	return out, nil
}

// newKeyMaterial creates a fresh public id and secret.
func newKeyMaterial() (id, secret string, err error) {
	idBuf := make([]byte, keyIDBytes)
	if _, err = rand.Read(idBuf); err != nil {
		return "", "", err
	}
	secBuf := make([]byte, keySecretBytes)
	if _, err = rand.Read(secBuf); err != nil {
		return "", "", err
	}
	return idEncoding.EncodeToString(idBuf), secretEncoding.EncodeToString(secBuf), nil
}

// formatKey joins an id and secret into the token handed to the client.
func formatKey(id, secret string) string {
	return KeyPrefix + id + "_" + secret
}

// splitKey parses a client token. It only checks the shape; the secret is
// verified by HMAC afterwards.
func splitKey(token string) (id, secret string, ok bool) {
	if !strings.HasPrefix(token, KeyPrefix) {
		return "", "", false
	}
	rest := token[len(KeyPrefix):]
	id, secret, found := strings.Cut(rest, "_")
	if !found || len(id) != idEncoding.EncodedLen(keyIDBytes) || len(secret) != secretEncoding.EncodedLen(keySecretBytes) {
		return "", "", false
	}
	if _, err := idEncoding.DecodeString(id); err != nil {
		return "", "", false
	}
	if _, err := secretEncoding.DecodeString(secret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

// IsGatewayToken reports whether a presented credential claims to be a
// gateway key. A token with the prefix is always handled (and refused if bad)
// by the gateway, never passed on to other providers.
func IsGatewayToken(token string) bool {
	return strings.HasPrefix(token, KeyPrefix)
}

// keyHasher computes the stored form of a secret.
type keyHasher struct {
	secret []byte
}

func (h keyHasher) hash(keySecret string) []byte {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte("cpk-v1\x00"))
	mac.Write([]byte(keySecret))
	return mac.Sum(nil)
}

// digest computes a keyed digest for audit records (never reversible).
func (h keyHasher) digest(label string, data []byte) string {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(label))
	mac.Write([]byte{0})
	mac.Write(data)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// dummyHash is compared against when an id is unknown, so the time taken does
// not reveal whether an id exists.
var dummyHash = make([]byte, sha256.Size)
