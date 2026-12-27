package dispatcher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clearSignalHAEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvSingleNodeMode, "")
	t.Setenv(EnvNATSEndpoints, "")
	t.Setenv(EnvNATSTLSCAFile, "")
	t.Setenv(EnvNATSTLSCertFile, "")
	t.Setenv(EnvNATSTLSKeyFile, "")
	t.Setenv(EnvPeerQueueSize, "")
	t.Setenv(EnvHealthListenAddr, "")
}

func TestLoadConfigFromEnv_SingleNodeDefault(t *testing.T) {
	clearSignalHAEnv(t)

	cfg, err := LoadConfigFromEnv()
	require.NoError(t, err)
	assert.True(t, cfg.SingleNodeMode)
	assert.False(t, cfg.HAEnabled())
	assert.Equal(t, DefaultPeerQueueSize, cfg.PeerQueueSize)
	assert.Empty(t, cfg.HealthListenAddr)
}

func TestLoadConfigFromEnv_SingleNodeExplicitTrueIgnoresMissingNATS(t *testing.T) {
	clearSignalHAEnv(t)
	t.Setenv(EnvSingleNodeMode, "true")

	cfg, err := LoadConfigFromEnv()
	require.NoError(t, err)
	assert.True(t, cfg.SingleNodeMode)
	assert.False(t, cfg.HAEnabled())
}

func TestLoadConfigFromEnv_InvalidSingleNodeModeFails(t *testing.T) {
	clearSignalHAEnv(t)
	t.Setenv(EnvSingleNodeMode, "maybe")

	_, err := LoadConfigFromEnv()
	require.Error(t, err)
	assert.ErrorContains(t, err, EnvSingleNodeMode)
}

func TestLoadConfigFromEnv_HAModeValidation(t *testing.T) {
	t.Run("valid HA config", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvSingleNodeMode, "false")
		t.Setenv(EnvNATSEndpoints, "nats://svc:secret@nats-1:4222,nats://svc:secret@nats-2:4222")
		t.Setenv(EnvPeerQueueSize, "64")
		t.Setenv(EnvHealthListenAddr, "127.0.0.1:8081")

		cfg, err := LoadConfigFromEnv()
		require.NoError(t, err)
		assert.False(t, cfg.SingleNodeMode)
		assert.True(t, cfg.HAEnabled())
		assert.Equal(t, 64, cfg.PeerQueueSize)
		assert.Equal(t, "127.0.0.1:8081", cfg.HealthListenAddr)
	})

	t.Run("missing NATS_ENDPOINTS fails startup", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvSingleNodeMode, "false")

		_, err := LoadConfigFromEnv()
		require.Error(t, err)
		assert.ErrorContains(t, err, EnvNATSEndpoints)
	})

	t.Run("invalid NATS_ENDPOINTS fails with redacted credentials", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvSingleNodeMode, "false")
		t.Setenv(EnvNATSEndpoints, "http://svc:supersecretpass@nats-1:4222")

		_, err := LoadConfigFromEnv()
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "supersecretpass")
	})

	t.Run("invalid health listen address fails", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvHealthListenAddr, "not-a-host-port")

		_, err := LoadConfigFromEnv()
		require.Error(t, err)
		assert.ErrorContains(t, err, EnvHealthListenAddr)
	})

	t.Run("loads valid NATS TLS/mTLS env vars", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvSingleNodeMode, "false")
		t.Setenv(EnvNATSEndpoints, "tls://nats-1:4222")
		t.Setenv(EnvNATSTLSCAFile, "/etc/nats/ca.crt")
		t.Setenv(EnvNATSTLSCertFile, "/etc/nats/client.crt")
		t.Setenv(EnvNATSTLSKeyFile, "/etc/nats/client.key")

		cfg, err := LoadConfigFromEnv()
		require.NoError(t, err)
		assert.Equal(t, "/etc/nats/ca.crt", cfg.TLSCAFile)
		assert.Equal(t, "/etc/nats/client.crt", cfg.TLSCertFile)
		assert.Equal(t, "/etc/nats/client.key", cfg.TLSKeyFile)
	})

	t.Run("rejects partial NATS mTLS cert/key env vars", func(t *testing.T) {
		clearSignalHAEnv(t)
		t.Setenv(EnvSingleNodeMode, "false")
		t.Setenv(EnvNATSEndpoints, "tls://nats-1:4222")
		t.Setenv(EnvNATSTLSCertFile, "/etc/nats/client.crt")

		_, err := LoadConfigFromEnv()
		require.ErrorContains(t, err, "TLS configuration")
	})
}

func TestPeerQueueSizeFromEnv(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want int
	}{
		{name: "unset uses default", raw: "", want: DefaultPeerQueueSize},
		{name: "positive integer", raw: "128", want: 128},
		{name: "positive integer with whitespace", raw: " 16 ", want: 16},
		{name: "zero falls back to default", raw: "0", want: DefaultPeerQueueSize},
		{name: "negative falls back to default", raw: "-10", want: DefaultPeerQueueSize},
		{name: "non-numeric falls back to default", raw: "abc", want: DefaultPeerQueueSize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvPeerQueueSize, tc.raw)
			assert.Equal(t, tc.want, PeerQueueSizeFromEnv())
		})
	}
}
