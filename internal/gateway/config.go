package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EnvConfigPath points at gateway.yaml explicitly.
const EnvConfigPath = "CLIPROXY_GATEWAY_CONFIG"

// EnvSecret holds the server secret used to hash keys. When unset, a random
// secret is created in the data directory on first start.
const EnvSecret = "CLIPROXY_GATEWAY_SECRET"

// Config is the content of gateway.yaml. The gateway stays off unless this
// file exists and enabled is true.
type Config struct {
	Enabled bool `yaml:"enabled"`

	// DataDir holds gateway.db, the server secret and the bootstrap admin key.
	// Defaults to <auth-dir>/gateway.
	DataDir string `yaml:"data-dir"`

	// TimeZone is the IANA zone that daily, weekly and monthly budgets reset
	// in. Defaults to UTC. Weeks start on Monday.
	TimeZone string `yaml:"time-zone"`

	// RequireGatewayKeys refuses API requests that do not carry a gateway key,
	// even when they carry a valid key from config.yaml's api-keys.
	RequireGatewayKeys bool `yaml:"require-gateway-keys"`

	// LedgerRetentionDays is how long per-request ledger rows are kept.
	// Period totals are kept for good. Defaults to 90.
	LedgerRetentionDays int `yaml:"ledger-retention-days"`

	// FailedAuthPerMinute caps failed gateway-key attempts per client IP.
	// Defaults to 30. Set to -1 to disable.
	FailedAuthPerMinute int `yaml:"failed-auth-per-minute"`

	// DefaultOutputTokens is the output estimate used when a request does not
	// set max_tokens. Used by budget checks. Defaults to 1024.
	DefaultOutputTokens int64 `yaml:"default-output-tokens"`

	// Pricing is written into the price table at every start. Prices are USD
	// per million tokens as decimal strings, for example "3" or "0.075".
	Pricing []PriceInput `yaml:"pricing"`

	// Admin controls the HTTP admin API under /gateway/admin.
	Admin AdminConfig `yaml:"admin"`

	path     string
	location *time.Location
}

// AdminConfig toggles the admin surfaces.
type AdminConfig struct {
	// HTTP enables the JSON admin API. Defaults to true.
	HTTP *bool `yaml:"http"`
	// WriteBootstrapKey writes a one-time admin key to the data dir when no
	// admin key exists. Defaults to true.
	WriteBootstrapKey *bool `yaml:"write-bootstrap-key"`
	// MCP enables the MCP management endpoint at /gateway/mcp. Defaults to
	// true. It takes the same management keys as the HTTP admin API.
	MCP *bool `yaml:"mcp"`
	// MCPBehindProxy turns off the MCP SDK's DNS-rebinding check, which
	// refuses requests that reach a loopback address with a Host header
	// that is not localhost. Set it when a reverse proxy on the same machine
	// forwards a public host name to the gateway.
	MCPBehindProxy bool `yaml:"mcp-behind-proxy"`
}

func boolDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

// HTTPEnabled reports whether the admin API is mounted.
func (c *Config) HTTPEnabled() bool { return boolDefault(c.Admin.HTTP, true) }

// MCPEnabled reports whether the MCP endpoint is mounted.
func (c *Config) MCPEnabled() bool { return boolDefault(c.Admin.MCP, true) }

// BootstrapEnabled reports whether a bootstrap admin key is written.
func (c *Config) BootstrapEnabled() bool { return boolDefault(c.Admin.WriteBootstrapKey, true) }

// Location returns the budget time zone.
func (c *Config) Location() *time.Location {
	if c == nil || c.location == nil {
		return time.UTC
	}
	return c.location
}

// Path returns where the config was loaded from.
func (c *Config) Path() string { return c.path }

// FindConfig returns the gateway.yaml to use, or "" when there is none.
// Order: $CLIPROXY_GATEWAY_CONFIG, next to config.yaml, then in the auth dir.
func FindConfig(mainConfigPath, authDir string) (string, error) {
	if explicit := strings.TrimSpace(os.Getenv(EnvConfigPath)); explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("%s=%s: %w", EnvConfigPath, explicit, err)
		}
		return explicit, nil
	}
	var candidates []string
	if strings.TrimSpace(mainConfigPath) != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(mainConfigPath), "gateway.yaml"))
	}
	if strings.TrimSpace(authDir) != "" {
		candidates = append(candidates, filepath.Join(authDir, "gateway.yaml"))
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", nil
}

// LoadConfig reads and validates gateway.yaml.
func LoadConfig(path, authDir string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err = dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.path = path
	if err = cfg.normalise(authDir); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) normalise(authDir string) error {
	c.DataDir = strings.TrimSpace(c.DataDir)
	if c.DataDir == "" {
		if strings.TrimSpace(authDir) == "" {
			return errors.New("data-dir is required when auth-dir is not set")
		}
		c.DataDir = filepath.Join(authDir, "gateway")
	}
	tz := strings.TrimSpace(c.TimeZone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return fmt.Errorf("time-zone %q: %w", tz, err)
	}
	c.location = loc
	c.TimeZone = tz
	if c.LedgerRetentionDays == 0 {
		c.LedgerRetentionDays = 90
	}
	if c.LedgerRetentionDays < 1 {
		return errors.New("ledger-retention-days must be at least 1")
	}
	if c.FailedAuthPerMinute == 0 {
		c.FailedAuthPerMinute = 30
	}
	if c.DefaultOutputTokens == 0 {
		c.DefaultOutputTokens = 1024
	}
	if c.DefaultOutputTokens < 0 {
		return errors.New("default-output-tokens must not be negative")
	}
	for i, p := range c.Pricing {
		if _, err = p.ToPrice(); err != nil {
			return fmt.Errorf("pricing[%d]: %w", i, err)
		}
	}
	return nil
}
