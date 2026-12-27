package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/server/types"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/ha/redact"
	"github.com/netbirdio/netbird/util"
)

const (
	// DefaultHAReconcileInterval is the default periodic peer reconciliation interval in HA mode.
	DefaultHAReconcileInterval = 30 * time.Second

	envStoreEngine                = "NETBIRD_STORE_ENGINE"
	envActivityStoreEngine        = "NB_ACTIVITY_EVENT_STORE_ENGINE"
	envAccessLogStoreEngine       = "NB_ACCESS_LOG_STORE_ENGINE"
	envSessionCookieEncryptionKey = "NB_IDP_SESSION_COOKIE_ENCRYPTION_KEY" //nolint:gosec // env var name, not a credential
)

// HAConfig configures active-active high availability for Management.
type HAConfig struct {
	Enabled           bool           `json:"enabled" yaml:"enabled"`
	NATSEndpoints     string         `json:"natsEndpoints" yaml:"natsEndpoints"`
	TLSCAFile         string         `json:"tlsCaFile,omitempty" yaml:"tlsCaFile,omitempty"`
	TLSCertFile       string         `json:"tlsCertFile,omitempty" yaml:"tlsCertFile,omitempty"`
	TLSKeyFile        string         `json:"tlsKeyFile,omitempty" yaml:"tlsKeyFile,omitempty"`
	RedisAddr         string         `json:"redisAddr" yaml:"redisAddr"`
	ReconcileInterval *util.Duration `json:"reconcileInterval,omitempty" yaml:"reconcileInterval,omitempty"`
	HealthListenAddr  string         `json:"healthListenAddr,omitempty" yaml:"healthListenAddr,omitempty"`
}

// EffectiveReconcileInterval returns the configured reconcile interval or DefaultHAReconcileInterval when unset.
func (h HAConfig) EffectiveReconcileInterval() time.Duration {
	if h.ReconcileInterval == nil {
		return DefaultHAReconcileInterval
	}
	return h.ReconcileInterval.Duration
}

// Validate checks HA configuration invariants when HA is enabled.
// When HA is disabled, Validate is a no-op so standalone behavior is unchanged.
func (h HAConfig) Validate(storeEngine types.Engine, envRedisAddr string) error {
	if !h.Enabled {
		return nil
	}

	if storeEngine != types.PostgresStoreEngine {
		return fmt.Errorf("HA mode requires postgres store engine, got %q", storeEngine)
	}

	if _, err := hanats.ParseEndpoints(h.NATSEndpoints); err != nil {
		return fmt.Errorf("invalid server.ha.natsEndpoints: %w", err)
	}
	if err := hanats.ValidateTLSConfig(h.TLSCAFile, h.TLSCertFile, h.TLSKeyFile); err != nil {
		return fmt.Errorf("invalid server.ha TLS configuration: %w", err)
	}

	trimmedRedis := strings.TrimSpace(h.RedisAddr)
	if trimmedRedis == "" {
		return errors.New("server.ha.redisAddr is required when HA is enabled")
	}
	if err := validateRedisAddr(trimmedRedis); err != nil {
		return fmt.Errorf("invalid server.ha.redisAddr: %w", err)
	}

	trimmedEnvRedis := strings.TrimSpace(envRedisAddr)
	if trimmedEnvRedis != "" && trimmedEnvRedis != trimmedRedis {
		return fmt.Errorf("conflicting cache store endpoints: server.ha.redisAddr (%s) differs from NB_CACHE_REDIS_ADDRESS (%s)",
			redact.URL(trimmedRedis), redact.URL(trimmedEnvRedis))
	}

	if h.ReconcileInterval != nil && h.ReconcileInterval.Duration <= 0 {
		return fmt.Errorf("server.ha.reconcileInterval must be greater than 0, got %s", h.ReconcileInterval.Duration)
	}

	if addr := strings.TrimSpace(h.HealthListenAddr); addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid server.ha.healthListenAddr %q: %w", addr, err)
		}
	}

	return nil
}

// ValidateHA validates HA settings on Config, resolving the effective store engine
// and verifying store compatibility across durable stores.
func (c *Config) ValidateHA(envRedisAddr string) error {
	if c == nil || !c.HA.Enabled {
		return nil
	}

	engine := c.EffectiveStoreEngine()
	if err := c.HA.Validate(engine, envRedisAddr); err != nil {
		return err
	}

	if c.EmbeddedIdP != nil && c.EmbeddedIdP.Enabled {
		authStorage := strings.ToLower(strings.TrimSpace(c.EmbeddedIdP.Storage.Type))
		if authStorage != "postgres" {
			return fmt.Errorf("HA mode requires postgres for embedded IdP storage, got %q", c.EmbeddedIdP.Storage.Type)
		}
		if strings.TrimSpace(c.EmbeddedIdP.Storage.Config.DSN) == "" {
			return errors.New("HA mode requires a postgres DSN for embedded IdP storage")
		}
		if strings.TrimSpace(c.EmbeddedIdP.SessionCookieEncryptionKey) == "" &&
			strings.TrimSpace(os.Getenv(envSessionCookieEncryptionKey)) == "" {
			return fmt.Errorf("HA mode with embedded IdP requires SessionCookieEncryptionKey (or %s) to be identical across all replicas", envSessionCookieEncryptionKey)
		}
	}

	actEngine := strings.ToLower(strings.TrimSpace(os.Getenv(envActivityStoreEngine)))
	if actEngine != string(types.PostgresStoreEngine) {
		if actEngine == "" {
			actEngine = string(types.SqliteStoreEngine)
		}
		return fmt.Errorf("HA mode requires postgres for activity store (%s), got %q", envActivityStoreEngine, actEngine)
	}

	if logEngine := strings.ToLower(strings.TrimSpace(os.Getenv(envAccessLogStoreEngine))); logEngine != "" && logEngine != string(types.PostgresStoreEngine) {
		return fmt.Errorf("HA mode requires postgres for access log store (%s), got %q", envAccessLogStoreEngine, logEngine)
	}

	return nil
}

// EffectiveStoreEngine returns the configured store engine, falling back to
// NETBIRD_STORE_ENGINE and finally sqlite (matching store.OpenConn).
func (c *Config) EffectiveStoreEngine() types.Engine {
	if c != nil && c.StoreConfig.Engine != "" {
		return types.Engine(strings.ToLower(string(c.StoreConfig.Engine)))
	}
	if envEngine := strings.ToLower(strings.TrimSpace(os.Getenv(envStoreEngine))); envEngine != "" {
		return types.Engine(envEngine)
	}
	return types.SqliteStoreEngine
}

func validateRedisAddr(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse url %q: %s", redact.URL(raw), redact.ErrorString(err))
	}

	switch strings.ToLower(parsed.Scheme) {
	case "redis", "rediss":
		if parsed.Hostname() == "" {
			return fmt.Errorf("url %q is missing host", redact.URL(raw))
		}
		return nil
	case "unix":
		if parsed.Path == "" {
			return fmt.Errorf("url %q is missing socket path", redact.URL(raw))
		}
		return nil
	default:
		return fmt.Errorf("unsupported scheme %q in %q (expected redis, rediss, or unix)", parsed.Scheme, redact.URL(raw))
	}
}
