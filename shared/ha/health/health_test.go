package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandlerReadinessAndDrainTransitions(t *testing.T) {
	h := NewHandler()

	// /livez is 200 even before ready.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, LivezPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// /readyz starts 503 (starting).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadyzPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	var probe ProbeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &probe))
	assert.Equal(t, string(ReadinessStarting), probe.Status)

	// Transition to ready -> 200.
	h.SetReady()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadyzPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &probe))
	assert.Equal(t, string(ReadinessReady), probe.Status)

	// Transition to draining -> 503, and late SetReady cannot revert drain.
	h.StartDraining()
	h.SetReady()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadyzPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &probe))
	assert.Equal(t, string(ReadinessDraining), probe.Status)

	// /livez remains 200 while draining.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, LivezPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestHandlerDependenciesIsolatedFromReadinessAndRedacted(t *testing.T) {
	h := NewHandler()
	h.SetReady()

	var pgDown atomic.Bool
	var cacheDown atomic.Bool
	var natsDown atomic.Bool

	h.RegisterDependency(DependencyPostgres, func(context.Context) error {
		if pgDown.Load() {
			return errors.New("dial postgres://admin:pgsecret@pg.internal:5432/gannet failed")
		}
		return nil
	})
	h.RegisterDependency(DependencyCache, func(context.Context) error {
		if cacheDown.Load() {
			return errors.New("dial redis://:valkeysecret@valkey.internal:6379/0 refused")
		}
		return nil
	})
	h.RegisterDependency(DependencyNATS, func(context.Context) error {
		if natsDown.Load() {
			return errors.New("nats reconnecting: nats://svc:natssecret@nats-1:4222")
		}
		return nil
	})

	// All dependencies healthy -> /healthz/dependencies returns 200.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, DependenciesPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	var deps DependenciesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &deps))
	assert.Equal(t, "ok", deps.Status)
	assert.Equal(t, "ok", deps.Dependencies[DependencyPostgres].Status)
	assert.Equal(t, "ok", deps.Dependencies[DependencyCache].Status)
	assert.Equal(t, "ok", deps.Dependencies[DependencyNATS].Status)

	// Fail all shared dependencies -> /healthz/dependencies returns 503 with redacted errors,
	// while /readyz MUST stay 200!
	pgDown.Store(true)
	cacheDown.Store(true)
	natsDown.Store(true)

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadyzPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code, "/readyz must not fail on shared dependency outages")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, DependenciesPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	body := rec.Body.String()
	assert.NotContains(t, body, "pgsecret", "postgres password must be redacted")
	assert.NotContains(t, body, "valkeysecret", "cache password must be redacted")
	assert.NotContains(t, body, "natssecret", "nats password must be redacted")

	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &deps))
	assert.Equal(t, "degraded", deps.Status)
	assert.Equal(t, "unhealthy", deps.Dependencies[DependencyPostgres].Status)
	assert.Equal(t, "unhealthy", deps.Dependencies[DependencyCache].Status)
	assert.Equal(t, "unhealthy", deps.Dependencies[DependencyNATS].Status)
}

func TestHandlerMethodNotAllowed(t *testing.T) {
	h := NewHandler()
	for _, path := range []string{LivezPath, ReadyzPath, DependenciesPath} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

		headRec := httptest.NewRecorder()
		h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, path, nil))
		assert.Empty(t, headRec.Body.Bytes(), "HEAD %s must not write a response body", path)
	}
}

func TestServerLifecycle(t *testing.T) {
	h := NewHandler()
	srv := NewServer(h)

	ln, err := srv.Start("127.0.0.1:0")
	require.NoError(t, err)
	require.NotNil(t, ln)

	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 2 * time.Second}

	resp, err := client.Get(baseURL + ReadyzPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)

	h.SetReady()
	resp, err = client.Get(baseURL + ReadyzPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, srv.Shutdown(ctx))
	// Shutdown must be idempotent.
	require.NoError(t, srv.Shutdown(ctx))
}
