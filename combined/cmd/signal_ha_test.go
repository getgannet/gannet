package cmd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	sharedMetrics "github.com/netbirdio/netbird/shared/metrics"
	signaldispatcher "github.com/netbirdio/netbird/signal/dispatcher"
)

func TestCombinedCreateSignalServer_StandaloneVsHA(t *testing.T) {
	t.Run("standalone keeps in-memory signal dispatcher", func(t *testing.T) {
		metricsSrv, err := sharedMetrics.NewServer(0, "")
		require.NoError(t, err)

		cfg := DefaultConfig()
		cfg.Signal.Enabled = true
		cfg.Server.HA.Enabled = false

		instances := &serverInstances{metricsServer: metricsSrv}
		require.NoError(t, instances.createSignalServer(context.Background(), cfg))
		t.Cleanup(instances.signalSrv.Stop)

		assert.Nil(t, instances.signalNATS)
		_, isNATS := instances.signalSrv.Dispatcher().(*signaldispatcher.NATSDispatcher)
		assert.False(t, isNATS, "standalone combined mode must keep the default in-memory dispatcher")
	})

	t.Run("HA config wires NATS dispatcher with configured queue size", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		unreachableAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		t.Setenv(signaldispatcher.EnvPeerQueueSize, "64")

		metricsSrv, err := sharedMetrics.NewServer(0, "")
		require.NoError(t, err)

		cfg := DefaultConfig()
		cfg.Signal.Enabled = true
		cfg.Server.HA.Enabled = true
		cfg.Server.HA.NATSEndpoints = "nats://svc:combinedsecret@" + unreachableAddr

		instances := &serverInstances{metricsServer: metricsSrv}
		require.NoError(t, instances.createSignalServer(context.Background(), cfg))

		require.NotNil(t, instances.signalNATS)
		natsDisp, isNATS := instances.signalSrv.Dispatcher().(*signaldispatcher.NATSDispatcher)
		require.True(t, isNATS, "HA combined mode must wire NATSDispatcher into embedded Signal")
		assert.Equal(t, 64, natsDisp.PeerQueueSize())

		// Verify combined NATS dependency health reports redacted error while NATS is unreachable.
		healthHandler := health.NewHandler()
		registerCombinedNATSHealth(healthHandler, nil, instances.signalNATS)
		rec := httptest.NewRecorder()
		healthHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.DependenciesPath, nil))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.NotContains(t, rec.Body.String(), "combinedsecret")

		var depResp health.DependenciesResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &depResp))
		assert.Equal(t, "unhealthy", depResp.Dependencies[health.DependencyNATS].Status)

		// Stopping signal server closes the owned NATS client cleanly.
		instances.signalSrv.Stop()
		assert.Equal(t, hanats.StateClosed, instances.signalNATS.Status().State)
	})

	t.Run("combined NATS health joins both management and signal errors with redaction", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		unreachableAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		mgmtNATS, err := hanats.Connect(hanats.Config{
			Endpoints: "nats://mgmt:mgmtsecret@" + unreachableAddr,
			Name:      "test-combined-mgmt-nats",
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = mgmtNATS.Close() })

		sigNATS, err := hanats.Connect(hanats.Config{
			Endpoints: "nats://sig:sigsecret@" + unreachableAddr,
			Name:      "test-combined-sig-nats",
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = sigNATS.Close() })

		healthHandler := health.NewHandler()
		registerCombinedNATSHealth(healthHandler, mgmtNATS, sigNATS)

		rec := httptest.NewRecorder()
		healthHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.DependenciesPath, nil))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.NotContains(t, rec.Body.String(), "mgmtsecret")
		assert.NotContains(t, rec.Body.String(), "sigsecret")

		var depResp health.DependenciesResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &depResp))
		assert.Equal(t, "unhealthy", depResp.Dependencies[health.DependencyNATS].Status)
		assert.Contains(t, depResp.Dependencies[health.DependencyNATS].Error, "management:")
		assert.Contains(t, depResp.Dependencies[health.DependencyNATS].Error, "signal:")
	})
}
