package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/signal/proto"
	signaldispatcher "github.com/netbirdio/netbird/signal/dispatcher"
	"github.com/netbirdio/netbird/signal/server"
)

func clearSignalCmdHAEnv(t *testing.T) {
	t.Helper()
	t.Setenv(signaldispatcher.EnvSingleNodeMode, "")
	t.Setenv(signaldispatcher.EnvNATSEndpoints, "")
	t.Setenv(signaldispatcher.EnvNATSTLSCAFile, "")
	t.Setenv(signaldispatcher.EnvNATSTLSCertFile, "")
	t.Setenv(signaldispatcher.EnvNATSTLSKeyFile, "")
	t.Setenv(signaldispatcher.EnvPeerQueueSize, "")
	t.Setenv(signaldispatcher.EnvHealthListenAddr, "")
}

func TestInitSignalHA_SingleNodeUnchanged(t *testing.T) {
	clearSignalCmdHAEnv(t)
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("test")

	rt, err := initSignalHA(context.Background(), meter)
	require.NoError(t, err)
	t.Cleanup(rt.closeOnStartupError)

	assert.Nil(t, rt.natsClient)
	assert.Nil(t, rt.dispatcher)
	assert.Nil(t, rt.healthServer)
	assert.Empty(t, rt.serverOptions())
}

func TestInitSignalHA_RejectsInvalidConfig(t *testing.T) {
	clearSignalCmdHAEnv(t)
	t.Setenv(signaldispatcher.EnvSingleNodeMode, "false")
	t.Setenv(signaldispatcher.EnvNATSEndpoints, "http://svc:supersecret@nats-1:4222")
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("test")

	rt, err := initSignalHA(context.Background(), meter)
	require.Error(t, err)
	assert.Nil(t, rt)
	assert.NotContains(t, err.Error(), "supersecret")
}

func TestSignalHAHealthProbesPublic405AndGracefulDrain(t *testing.T) {
	clearSignalCmdHAEnv(t)

	// Reserve a closed port so NATS is unreachable during the test.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unreachableNATS := closedLn.Addr().String()
	require.NoError(t, closedLn.Close())

	t.Setenv(signaldispatcher.EnvSingleNodeMode, "false")
	t.Setenv(signaldispatcher.EnvNATSEndpoints, "nats://siguser:topsecretpass@"+unreachableNATS)
	t.Setenv(signaldispatcher.EnvPeerQueueSize, "16")
	t.Setenv(signaldispatcher.EnvHealthListenAddr, "127.0.0.1:0")

	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("test")
	rt, err := initSignalHA(context.Background(), meter)
	require.NoError(t, err)
	t.Cleanup(rt.closeOnStartupError)
	require.NotNil(t, rt.healthServer)
	require.NotNil(t, rt.natsClient)
	require.NotNil(t, rt.dispatcher)

	srv, err := server.NewServerWithOptions(context.Background(), meter, rt.serverOptions()...)
	require.NoError(t, err)
	t.Cleanup(srv.Stop)

	grpcServer := grpc.NewServer()
	proto.RegisterSignalExchangeServer(grpcServer, srv)

	publicLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	publicHTTP := serveHTTP(publicLn, grpcHandlerFunc(grpcServer, meter))

	healthBase := "http://" + rt.healthServer.Addr()
	publicBase := "http://" + publicLn.Addr().String()

	httpClient := &http.Client{Timeout: 2 * time.Second}

	// Before markReady: /livez is 200 and /readyz is 503 (starting).
	resp, err := httpClient.Get(healthBase + health.LivezPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	resp, err = httpClient.Get(healthBase + health.ReadyzPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	_ = resp.Body.Close()

	// After listeners start: markReady makes /readyz return 200 even though NATS is down.
	rt.markReady()

	resp, err = httpClient.Get(healthBase + health.ReadyzPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// /healthz/dependencies reports NATS unhealthy with credentials redacted.
	resp, err = httpClient.Get(healthBase + health.DependenciesPath)
	require.NoError(t, err)
	bodyBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.NotContains(t, string(bodyBytes), "topsecretpass")
	assert.NotContains(t, string(bodyBytes), "siguser")

	var depResp health.DependenciesResponse
	require.NoError(t, json.Unmarshal(bodyBytes, &depResp))
	assert.Equal(t, "degraded", depResp.Status)
	assert.Equal(t, "unhealthy", depResp.Dependencies[health.DependencyNATS].Status)

	// Public load-balancer probe GET / MUST return HTTP 405 independent of NATS outage.
	resp, err = httpClient.Get(publicBase + "/")
	require.NoError(t, err)
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	_ = resp.Body.Close()

	// Graceful drain marks /readyz irreversibly 503, drains listeners, and closes NATS.
	drainSignalServer(context.Background(), srv, grpcServer, []*http.Server{publicHTTP}, []net.Listener{publicLn}, rt)

	assert.True(t, srv.IsDraining())
	assert.Equal(t, health.ReadinessDraining, rt.healthHandler.State())
	rt.markReady() // must remain draining irreversibly
	assert.Equal(t, health.ReadinessDraining, rt.healthHandler.State())

	rec := httptest.NewRecorder()
	rt.healthHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.ReadyzPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	assert.Equal(t, hanats.StateClosed, rt.natsClient.Status().State)
}
