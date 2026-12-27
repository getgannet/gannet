package config

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/util"
)

func durPtr(d time.Duration) *util.Duration {
	return &util.Duration{Duration: d}
}

func TestHAConfigStandaloneDefault(t *testing.T) {
	var cfg Config
	assert.False(t, cfg.HA.Enabled, "HA must default to disabled")
	assert.Equal(t, DefaultHAReconcileInterval, cfg.HA.EffectiveReconcileInterval())
	assert.NoError(t, cfg.ValidateHA(""), "standalone mode with sqlite must pass validation")
}

func TestHAConfigJSONUnmarshal(t *testing.T) {
	t.Setenv(envActivityStoreEngine, "postgres")
	raw := `{
		"StoreConfig": {"Engine": "postgres"},
		"ha": {
			"enabled": true,
			"natsEndpoints": "nats://nats-1:4222,nats://nats-2:4222",
			"tlsCaFile": "/etc/gannet/ca.crt",
			"tlsCertFile": "/etc/gannet/client.crt",
			"tlsKeyFile": "/etc/gannet/client.key",
			"redisAddr": "redis://valkey:6379/0",
			"reconcileInterval": "15s",
			"healthListenAddr": "127.0.0.1:9001"
		}
	}`

	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(raw), &cfg))
	assert.True(t, cfg.HA.Enabled)
	assert.Equal(t, "nats://nats-1:4222,nats://nats-2:4222", cfg.HA.NATSEndpoints)
	assert.Equal(t, "/etc/gannet/ca.crt", cfg.HA.TLSCAFile)
	assert.Equal(t, "/etc/gannet/client.crt", cfg.HA.TLSCertFile)
	assert.Equal(t, "/etc/gannet/client.key", cfg.HA.TLSKeyFile)
	assert.Equal(t, "redis://valkey:6379/0", cfg.HA.RedisAddr)
	assert.Equal(t, 15*time.Second, cfg.HA.EffectiveReconcileInterval())
	assert.Equal(t, "127.0.0.1:9001", cfg.HA.HealthListenAddr)
	assert.NoError(t, cfg.ValidateHA(""))
}

func TestHAConfigValidation(t *testing.T) {
	validBase := func() HAConfig {
		return HAConfig{
			Enabled:       true,
			NATSEndpoints: "nats://u:natssecret@nats-1:4222,tls://tok@nats-2:4222",
			RedisAddr:     "rediss://:redissecret@valkey:6379/0",
		}
	}

	tests := []struct {
		name          string
		engine        types.Engine
		envRedis      string
		mutate        func(*HAConfig)
		wantErr       string
		forbiddenText []string
	}{
		{
			name:   "valid defaults reconcileInterval to 30s",
			engine: types.PostgresStoreEngine,
		},
		{
			name:     "valid matching NB_CACHE_REDIS_ADDRESS",
			engine:   types.PostgresStoreEngine,
			envRedis: "rediss://:redissecret@valkey:6379/0",
		},
		{
			name:    "rejects sqlite engine",
			engine:  types.SqliteStoreEngine,
			wantErr: "requires postgres store engine",
		},
		{
			name:    "rejects empty engine",
			engine:  "",
			wantErr: "requires postgres store engine",
		},
		{
			name:    "rejects missing natsEndpoints",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.NATSEndpoints = "" },
			wantErr: "natsEndpoints",
		},
		{
			name:          "rejects invalid nats endpoint and redacts credentials",
			engine:        types.PostgresStoreEngine,
			mutate:        func(h *HAConfig) { h.NATSEndpoints = "http://user:topsecret@nats-1:4222" },
			wantErr:       "unsupported NATS endpoint scheme",
			forbiddenText: []string{"topsecret"},
		},
		{
			name:    "rejects missing redisAddr",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.RedisAddr = "" },
			wantErr: "redisAddr is required",
		},
		{
			name:          "rejects invalid redisAddr and redacts credentials",
			engine:        types.PostgresStoreEngine,
			mutate:        func(h *HAConfig) { h.RedisAddr = "http://user:badredispass@valkey:6379" },
			wantErr:       "unsupported scheme",
			forbiddenText: []string{"badredispass"},
		},
		{
			name:          "rejects conflicting redisAddr and env var with redaction",
			engine:        types.PostgresStoreEngine,
			envRedis:      "redis://:envsecret@other-valkey:6379/0",
			wantErr:       "conflicting cache store endpoints",
			forbiddenText: []string{"redissecret", "envsecret"},
		},
		{
			name:    "rejects zero reconcileInterval",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.ReconcileInterval = durPtr(0) },
			wantErr: "reconcileInterval must be greater than 0",
		},
		{
			name:    "rejects negative reconcileInterval",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.ReconcileInterval = durPtr(-5 * time.Second) },
			wantErr: "reconcileInterval must be greater than 0",
		},
		{
			name:    "rejects invalid healthListenAddr",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.HealthListenAddr = "not-a-host-port" },
			wantErr: "healthListenAddr",
		},
		{
			name:   "accepts CA-only TLS configuration",
			engine: types.PostgresStoreEngine,
			mutate: func(h *HAConfig) { h.TLSCAFile = "/etc/gannet/ca.crt" },
		},
		{
			name:   "accepts mTLS certificate and key pair",
			engine: types.PostgresStoreEngine,
			mutate: func(h *HAConfig) {
				h.TLSCAFile = "/etc/gannet/ca.crt"
				h.TLSCertFile = "/etc/gannet/client.crt"
				h.TLSKeyFile = "/etc/gannet/client.key"
			},
		},
		{
			name:    "rejects TLS cert without key",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.TLSCertFile = "/etc/gannet/client.crt" },
			wantErr: "TLS configuration",
		},
		{
			name:    "rejects TLS key without cert",
			engine:  types.PostgresStoreEngine,
			mutate:  func(h *HAConfig) { h.TLSKeyFile = "/etc/gannet/client.key" },
			wantErr: "TLS configuration",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ha := validBase()
			if tt.mutate != nil {
				tt.mutate(&ha)
			}
			err := ha.Validate(tt.engine, tt.envRedis)
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, DefaultHAReconcileInterval, ha.EffectiveReconcileInterval())
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			for _, secret := range tt.forbiddenText {
				assert.NotContains(t, err.Error(), secret, "validation error must not leak secret %q", secret)
			}
		})
	}
}

func TestConfigValidateHADurableStores(t *testing.T) {
	baseCfg := func() *Config {
		return &Config{
			StoreConfig: StoreConfig{Engine: types.PostgresStoreEngine},
			HA: HAConfig{
				Enabled:       true,
				NATSEndpoints: "nats://nats-1:4222",
				RedisAddr:     "redis://valkey:6379/0",
			},
		}
	}

	t.Run("rejects sqlite embedded IdP storage", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "postgres")
		cfg := baseCfg()
		cfg.EmbeddedIdP = &idp.EmbeddedIdPConfig{
			Enabled: true,
			Storage: idp.EmbeddedStorageConfig{Type: "sqlite3"},
		}
		require.ErrorContains(t, cfg.ValidateHA(""), "embedded IdP storage")
	})

	t.Run("rejects postgres embedded IdP storage without DSN", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "postgres")
		cfg := baseCfg()
		cfg.EmbeddedIdP = &idp.EmbeddedIdPConfig{
			Enabled: true,
			Storage: idp.EmbeddedStorageConfig{Type: "postgres"},
		}
		require.ErrorContains(t, cfg.ValidateHA(""), "postgres DSN for embedded IdP storage")
	})

	t.Run("rejects postgres embedded IdP storage without sessionCookieEncryptionKey", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "postgres")
		t.Setenv(envSessionCookieEncryptionKey, "")
		cfg := baseCfg()
		cfg.EmbeddedIdP = &idp.EmbeddedIdPConfig{
			Enabled: true,
			Storage: idp.EmbeddedStorageConfig{
				Type:   "postgres",
				Config: idp.EmbeddedStorageTypeConfig{DSN: "postgres://pg:5432/auth"},
			},
		}
		require.ErrorContains(t, cfg.ValidateHA(""), "SessionCookieEncryptionKey")
	})

	t.Run("accepts postgres embedded IdP storage with sessionCookieEncryptionKey", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "postgres")
		cfg := baseCfg()
		cfg.EmbeddedIdP = &idp.EmbeddedIdPConfig{
			Enabled:                    true,
			SessionCookieEncryptionKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
			Storage: idp.EmbeddedStorageConfig{
				Type:   "postgres",
				Config: idp.EmbeddedStorageTypeConfig{DSN: "postgres://pg:5432/auth"},
			},
		}
		require.NoError(t, cfg.ValidateHA(""))
	})

	t.Run("rejects unset activity store env var in HA mode", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "")
		require.ErrorContains(t, baseCfg().ValidateHA(""), "activity store")
	})

	t.Run("rejects sqlite activity store env override", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "sqlite")
		require.ErrorContains(t, baseCfg().ValidateHA(""), "activity store")
	})

	t.Run("rejects sqlite access log store env override", func(t *testing.T) {
		t.Setenv(envActivityStoreEngine, "postgres")
		t.Setenv(envAccessLogStoreEngine, "sqlite")
		require.ErrorContains(t, baseCfg().ValidateHA(""), "access log store")
	})
}
