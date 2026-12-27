package manager

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
)

func TestConfigFromEnv(t *testing.T) {
	t.Run("defaults when unset", func(t *testing.T) {
		for _, env := range []string{
			EnvSMTPHost, EnvSMTPPort, EnvSMTPUsername, EnvSMTPPassword,
			EnvSMTPFrom, EnvSMTPTLS, EnvAllowHTTPWebhooks, EnvAllowPrivateWebhooks,
		} {
			t.Setenv(env, "")
			require.NoError(t, os.Unsetenv(env))
		}

		cfg := ConfigFromEnv(nil)
		assert.False(t, cfg.SMTP.Configured())
		assert.Equal(t, uint16(587), cfg.SMTP.Port)
		assert.True(t, cfg.SMTP.TLS)
		assert.False(t, cfg.SMTP.ImplicitTLS)
		assert.False(t, cfg.AllowHTTPWebhooks)
		assert.False(t, cfg.AllowPrivateWebhooks)
	})

	t.Run("env overrides file config and enables implicit TLS on 465", func(t *testing.T) {
		tlsOff := false
		fileCfg := &nbconfig.SMTPConfig{
			Host:     "file.smtp.example.com",
			Port:     2525,
			Username: "file-user",
			Password: "file-pass",
			From:     "file@example.com",
			TLS:      &tlsOff,
		}

		t.Setenv(EnvSMTPHost, "env.smtp.example.com")
		t.Setenv(EnvSMTPPort, "465")
		t.Setenv(EnvSMTPUsername, "env-user")
		t.Setenv(EnvSMTPPassword, "env-pass")
		t.Setenv(EnvSMTPFrom, "alerts@example.com")
		t.Setenv(EnvSMTPTLS, "true")
		t.Setenv(EnvAllowHTTPWebhooks, "true")
		t.Setenv(EnvAllowPrivateWebhooks, "true")

		cfg := ConfigFromEnv(fileCfg)
		assert.True(t, cfg.SMTP.Configured())
		assert.Equal(t, "env.smtp.example.com", cfg.SMTP.Host)
		assert.Equal(t, uint16(465), cfg.SMTP.Port)
		assert.Equal(t, "env-user", cfg.SMTP.Username)
		assert.Equal(t, "env-pass", cfg.SMTP.Password)
		assert.Equal(t, "alerts@example.com", cfg.SMTP.From)
		assert.True(t, cfg.SMTP.TLS)
		assert.True(t, cfg.SMTP.ImplicitTLS)
		assert.True(t, cfg.AllowHTTPWebhooks)
		assert.True(t, cfg.AllowPrivateWebhooks)
	})

	t.Run("invalid bool and port fall back safely", func(t *testing.T) {
		t.Setenv(EnvSMTPHost, "smtp.example.com")
		t.Setenv(EnvSMTPPort, "not-a-port")
		t.Setenv(EnvSMTPTLS, "definitely-not-bool")
		t.Setenv(EnvSMTPInsecureSkipVerify, "not-a-bool")
		t.Setenv(EnvAllowHTTPWebhooks, "nope")

		cfg := ConfigFromEnv(nil)
		assert.Equal(t, uint16(587), cfg.SMTP.Port)
		assert.True(t, cfg.SMTP.TLS)
		assert.False(t, cfg.SMTP.InsecureSkipVerify)
		assert.False(t, cfg.AllowHTTPWebhooks)
	})

	t.Run("NB_SMTP_INSECURE_SKIP_VERIFY opt-in", func(t *testing.T) {
		t.Setenv(EnvSMTPHost, "smtp-relay.lan")
		t.Setenv(EnvSMTPFrom, "alerts@example.com")
		t.Setenv(EnvSMTPInsecureSkipVerify, "true")

		cfg := ConfigFromEnv(nil)
		assert.True(t, cfg.SMTP.InsecureSkipVerify)
	})
}
