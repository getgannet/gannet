package manager

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/util"
)

func TestConfigFromEnv_DefaultsAndOverrides(t *testing.T) {
	t.Setenv(EnvFlowReceiverURL, "")
	t.Setenv(EnvRetentionDays, "")
	t.Setenv(EnvCleanupIntervalHours, "")
	t.Setenv(EnvFlowInterval, "")
	t.Setenv(EnvFlowTokenTTL, "")
	t.Setenv(EnvQueueSize, "")

	serverCfg := &nbconfig.Config{
		DataStoreEncryptionKey: "test-key",
		HttpConfig: &nbconfig.HttpServerConfig{
			LetsEncryptDomain: "mgmt.example.com",
		},
	}

	cfg := ConfigFromEnv(serverCfg, 443)
	assert.Equal(t, "https://mgmt.example.com:443", cfg.ReceiverURL)
	assert.Equal(t, "test-key", cfg.SigningSecret)
	assert.Equal(t, defaultRetentionDays, cfg.RetentionDays)
	assert.Equal(t, defaultCleanupInterval, cfg.CleanupInterval)
	assert.Equal(t, defaultFlowInterval, cfg.FlowInterval)
	assert.Equal(t, defaultQueueSize, cfg.QueueSize)
}

func TestConfigFromEnv_EnvTakesPrecedence(t *testing.T) {
	t.Setenv(EnvFlowReceiverURL, "https://flow.example.com")
	t.Setenv(EnvRetentionDays, "14")
	t.Setenv(EnvCleanupIntervalHours, "6")
	t.Setenv(EnvFlowInterval, "15s")
	t.Setenv(EnvFlowTokenTTL, "2h")
	t.Setenv(EnvQueueSize, "512")

	serverCfg := &nbconfig.Config{
		DataStoreEncryptionKey: "test-key",
		TrafficFlow: &nbconfig.TrafficFlowConfig{
			ReceiverURL:          "http://ignored:8080",
			RetentionDays:        90,
			CleanupIntervalHours: 12,
			Interval:             util.Duration{Duration: 30 * time.Second},
			TokenTTL:             util.Duration{Duration: 4 * time.Hour},
			QueueSize:            1024,
		},
	}

	cfg := ConfigFromEnv(serverCfg, 80)
	assert.Equal(t, "https://flow.example.com:443", cfg.ReceiverURL)
	assert.Equal(t, 14, cfg.RetentionDays)
	assert.Equal(t, 6*time.Hour, cfg.CleanupInterval)
	assert.Equal(t, 15*time.Second, cfg.FlowInterval)
	assert.Equal(t, 2*time.Hour, cfg.TokenTTL)
	assert.Equal(t, 512, cfg.QueueSize)
}

func TestConfigFromEnv_EmbeddedIdPFallbackAndInvalidURL(t *testing.T) {
	t.Run("embedded IdP issuer fallback", func(t *testing.T) {
		t.Setenv(EnvFlowReceiverURL, "")
		serverCfg := &nbconfig.Config{
			EmbeddedIdP: &idp.EmbeddedIdPConfig{
				Enabled: true,
				Issuer:  "https://netbird.internal:8443/oauth2",
			},
		}
		cfg := ConfigFromEnv(serverCfg, 8443)
		assert.Equal(t, "https://netbird.internal:8443", cfg.ReceiverURL)
	})

	t.Run("AuthCallbackURL fallback when LetsEncryptDomain empty and EmbeddedIdP disabled", func(t *testing.T) {
		t.Setenv(EnvFlowReceiverURL, "")
		serverCfg := &nbconfig.Config{
			HttpConfig: &nbconfig.HttpServerConfig{
				AuthCallbackURL: "https://netbird.corp.local/auth/callback?foo=bar",
			},
		}
		cfg := ConfigFromEnv(serverCfg, 80)
		assert.Equal(t, "https://netbird.corp.local:443", cfg.ReceiverURL)
	})

	t.Run("AuthCallbackURL preserves explicit port and ignores invalid schemes", func(t *testing.T) {
		t.Setenv(EnvFlowReceiverURL, "")
		serverCfg := &nbconfig.Config{
			HttpConfig: &nbconfig.HttpServerConfig{
				AuthCallbackURL: "https://netbird.corp.local:8443/callback",
			},
		}
		cfg := ConfigFromEnv(serverCfg, 80)
		assert.Equal(t, "https://netbird.corp.local:8443", cfg.ReceiverURL)

		badCfg := &nbconfig.Config{
			HttpConfig: &nbconfig.HttpServerConfig{
				AuthCallbackURL: "javascript:alert(1)",
			},
		}
		assert.Empty(t, ConfigFromEnv(badCfg, 80).ReceiverURL)
	})

	t.Run("unsupported URL scheme rejected fail-closed", func(t *testing.T) {
		t.Setenv(EnvFlowReceiverURL, "ftp://bad.example.com:21")
		cfg := ConfigFromEnv(&nbconfig.Config{}, 80)
		assert.Empty(t, cfg.ReceiverURL)
	})
}
