// Package gateway adds per-key API keys, usage accounting, pricing and an
// admin API on top of CLIProxyAPI. It is off unless a gateway.yaml exists.
//
// Several ideas come from OmniRoute (github.com/diegosouzapw/OmniRoute) and
// 9router (github.com/decolua/9router); see THIRD_PARTY_NOTICES.md. The code
// here is written from scratch.
package gateway

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
	"go.etcd.io/bbolt"
)

const (
	secretFileName    = "gateway-secret"
	bootstrapFileName = "gateway-admin.key"
	usagePluginName   = "gateway-ledger"
)

// Gateway ties the store, ledger and HTTP hooks together.
type Gateway struct {
	cfg      *Config
	store    *Store
	ledger   *Ledger
	throttle *failedAuthThrottle
	admin    *Admin
	limiter  *Limiter
	combos   *comboSet
	engine   *gin.Engine

	// bodyNeeded lets later stages ask the middleware to buffer the body.
	bodyNeeded func(*Key) bool

	routeHooks []func(*gin.Engine)

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// SetupFromConfig starts the gateway when a gateway.yaml exists and is
// enabled. It returns nil, nil when the gateway is off.
func SetupFromConfig(mainCfg *config.Config, mainConfigPath string) (*Gateway, error) {
	authDir := ""
	if mainCfg != nil {
		authDir = mainCfg.AuthDir
	}
	path, err := FindConfig(mainConfigPath, authDir)
	if err != nil || path == "" {
		return nil, err
	}
	cfg, err := LoadConfig(path, authDir)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		log.Infof("gateway: %s found but enabled is false; gateway is off", path)
		return nil, nil
	}
	if mainCfg != nil {
		for _, k := range mainCfg.APIKeys {
			if IsGatewayToken(strings.TrimSpace(k)) {
				return nil, errors.New("gateway: config.yaml api-keys must not start with " + KeyPrefix + "; that prefix is reserved for gateway keys")
			}
		}
	}
	return New(cfg)
}

// New opens the store and starts background work.
func New(cfg *Config) (*Gateway, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("gateway: create data dir: %w", err)
	}
	secret, err := loadSecret(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(cfg.DataDir, secret, cfg.Location())
	if err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}
	for _, in := range cfg.Pricing {
		p, _ := in.ToPrice() // validated by LoadConfig
		if err = store.SetPrice(p); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("gateway: save price %s: %w", p.Model, err)
		}
	}
	g := &Gateway{
		cfg:      cfg,
		store:    store,
		ledger:   NewLedger(store),
		throttle: newFailedAuthThrottle(cfg.FailedAuthPerMinute),
		stop:     make(chan struct{}),
	}
	g.admin = &Admin{gw: g}
	g.limiter = newLimiter(g)
	g.limiter.load()
	g.ledger.AddListener(g.limiter)
	g.combos, err = newComboSet(store)
	if err != nil {
		g.ledger.Close()
		_ = store.Close()
		return nil, fmt.Errorf("gateway: load combos: %w", err)
	}
	g.bodyNeeded = func(k *Key) bool { return k.Limits.needsBody() || g.combos.any() }
	if cfg.BootstrapEnabled() {
		if err = g.bootstrapAdmin(); err != nil {
			g.Close()
			return nil, err
		}
	}
	sdkaccess.RegisterProvider(AccessProviderType, accessProvider{})
	coreusage.RegisterNamedPlugin(usagePluginName, g.ledger)
	g.wg.Add(2)
	go g.pruneLoop()
	go g.windowSaveLoop()
	log.Infof("gateway: enabled (config %s, data %s, time zone %s)", cfg.Path(), cfg.DataDir, cfg.TimeZone)
	return g, nil
}

// Limiter returns the admission controller.
func (g *Gateway) Limiter() *Limiter { return g.limiter }

// windowSaveLoop saves rate-limit windows every few seconds so a crash
// loses little of them.
func (g *Gateway) windowSaveLoop() {
	defer g.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
			g.limiter.save()
		}
	}
}

// Store returns the store (for tests and later stages).
func (g *Gateway) Store() *Store { return g.store }

// Admin returns the management API.
func (g *Gateway) Admin() *Admin { return g.admin }

// Ledger returns the usage ledger.
func (g *Gateway) Ledger() *Ledger { return g.ledger }

// Config returns the gateway config.
func (g *Gateway) Config() *Config { return g.cfg }

// ServerOptions returns the hooks to install in the HTTP server.
func (g *Gateway) ServerOptions() []api.ServerOption {
	opts := []api.ServerOption{api.WithMiddleware(g.authMiddleware())}
	opts = append(opts, api.WithRouterConfigurator(func(e *gin.Engine, _ *handlers.BaseAPIHandler, _ *config.Config) {
		g.engine = e
		if g.cfg.HTTPEnabled() {
			g.registerAdminRoutes(e)
		}
		if g.cfg.MCPEnabled() {
			g.registerMCPRoutes(e)
		}
		for _, hook := range g.routeHooks {
			hook(e)
		}
	}))
	return opts
}

// Close flushes the ledger and closes the database.
func (g *Gateway) Close() {
	if g == nil {
		return
	}
	g.stopOnce.Do(func() {
		close(g.stop)
		g.wg.Wait()
		if g.ledger != nil {
			g.ledger.Close()
		}
		if g.limiter != nil {
			g.limiter.save()
		}
		sdkaccess.UnregisterProvider(AccessProviderType)
		if g.store != nil {
			if err := g.store.Close(); err != nil {
				log.Warnf("gateway: close store: %v", err)
			}
		}
	})
}

func (g *Gateway) pruneLoop() {
	defer g.wg.Done()
	run := func() {
		n, err := g.store.Prune(time.Now(), g.cfg.LedgerRetentionDays)
		if err != nil {
			log.Warnf("gateway: prune ledger: %v", err)
		} else if n > 0 {
			log.Infof("gateway: pruned %d ledger rows older than %d days", n, g.cfg.LedgerRetentionDays)
		}
	}
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-timer.C:
			run()
			timer.Reset(6 * time.Hour)
		}
	}
}

// loadSecret returns the key-hashing secret from the environment or the data
// dir, creating a random one on first start.
func loadSecret(dir string) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv(EnvSecret)); env != "" {
		if len(env) < 32 {
			return nil, fmt.Errorf("gateway: %s must be at least 32 characters", EnvSecret)
		}
		return []byte(env), nil
	}
	path := filepath.Join(dir, secretFileName)
	raw, err := os.ReadFile(path)
	if err == nil {
		if info, errStat := os.Stat(path); errStat == nil && info.Mode().Perm()&0o077 != 0 {
			if errChmod := os.Chmod(path, 0o600); errChmod != nil {
				return nil, fmt.Errorf("gateway: %s is readable by other users and could not be fixed: %w", path, errChmod)
			}
			log.Warnf("gateway: tightened permissions on %s to 0600", path)
		}
		secret := []byte(strings.TrimSpace(string(raw)))
		if len(secret) < 32 {
			return nil, fmt.Errorf("gateway: %s is too short", path)
		}
		return secret, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("gateway: read %s: %w", path, err)
	}
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return nil, err
	}
	secret := []byte(base64.RawURLEncoding.EncodeToString(buf))
	if err = writeFileExclusive(path, append(secret, '\n')); err != nil {
		return nil, fmt.Errorf("gateway: create %s: %w", path, err)
	}
	log.Infof("gateway: created a new key-hashing secret at %s; back it up with gateway.db", path)
	return secret, nil
}

func writeFileExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// writeFileAtomic replaces path with data, readable only by the owner.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// bootstrapAdmin creates an admin key when none is usable, so a fresh install
// can be managed. The key goes to a 0600 file; only its path is logged.
func (g *Gateway) bootstrapAdmin() error {
	if g.store.HasActiveAdmin() {
		return nil
	}
	name := "bootstrap-admin"
	scopes := []string{ScopeAdmin}
	k, token, err := g.store.CreateKey(KeySpec{Name: &name, Scopes: &scopes}, "bootstrap")
	if err != nil {
		return fmt.Errorf("gateway: create bootstrap admin key: %w", err)
	}
	path := filepath.Join(g.cfg.DataDir, bootstrapFileName)
	if err = writeFileAtomic(path, []byte(token+"\n")); err != nil {
		_, _ = g.store.RevokeKey(k.ID)
		return fmt.Errorf("gateway: write %s: %w", path, err)
	}
	log.Warnf("gateway: no admin key existed, so one was created and written to %s (readable only by this user). Use it to create your own keys, then delete the file.", path)
	return nil
}

// AuditEntry records one management action.
type AuditEntry struct {
	Time    time.Time `json:"time"`
	KeyID   string    `json:"key_id"`
	Action  string    `json:"action"`
	Target  string    `json:"target,omitempty"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail,omitempty"`
}

func (g *Gateway) audit(caller *Key, action, target string, failure error) {
	e := AuditEntry{Time: time.Now().UTC(), Action: action, Target: target, Outcome: "ok"}
	if caller != nil {
		e.KeyID = caller.ID
	}
	if failure != nil {
		e.Outcome = "error"
		e.Detail = failure.Error()
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	err = g.store.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketAudit).Put(ledgerKey(e.Time, randomSuffix()), raw)
	})
	if err != nil {
		log.Warnf("gateway: write audit entry: %v", err)
	}
	log.WithFields(log.Fields{"key": e.KeyID, "action": action, "target": target, "outcome": e.Outcome}).Info("gateway admin action")
}

// RecentAudit returns up to limit audit entries, newest first.
func (g *Gateway) RecentAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []AuditEntry
	err := g.store.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketAudit).Cursor()
		for k, v := c.Last(); k != nil && len(out) < limit; k, v = c.Prev() {
			var e AuditEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

func randomSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
