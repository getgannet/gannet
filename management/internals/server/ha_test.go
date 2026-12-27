package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	haworker "github.com/netbirdio/netbird/management/internals/ha/worker"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/ha/health"
	"github.com/netbirdio/netbird/util/crypt"
)

type testHealthCacheStore struct {
	nbcache.Store
	pingErr atomic.Pointer[error]
	closed  atomic.Bool
}

func (s *testHealthCacheStore) Ping(context.Context) error {
	if ptr := s.pingErr.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

func (s *testHealthCacheStore) Close() error {
	s.closed.Store(true)
	return nil
}

func closedTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestBaseServerStandaloneLeavesHADisabled(t *testing.T) {
	srv := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			Datadir: t.TempDir(),
		},
	})
	assert.NotEmpty(t, srv.HAInstanceID())
	assert.Nil(t, srv.HALeaseManager())
	assert.Nil(t, srv.HANATSClient())
	assert.Nil(t, srv.HAHealthHandler())
	assert.Nil(t, srv.HAFanoutCoordinator())
	assert.Nil(t, srv.HAJobRouter())
	assert.Nil(t, srv.HAJobReaper())
	assert.Nil(t, srv.HAWorkerRegistry())
	assert.Nil(t, srv.HAWorkerMetrics())
	assert.NoError(t, srv.initHA(context.Background()))
	assert.Nil(t, srv.haState)
}

func TestBaseServerHAInitRejectsInvalidConfigAndUnreachableCache(t *testing.T) {
	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	t.Run("rejects sqlite in HA mode before opening listeners", func(t *testing.T) {
		srv := NewServer(&Config{
			NbConfig: &nbconfig.Config{
				Datadir:                t.TempDir(),
				DataStoreEncryptionKey: encKey,
				StoreConfig:            nbconfig.StoreConfig{Engine: types.SqliteStoreEngine},
				HA: nbconfig.HAConfig{
					Enabled:       true,
					NATSEndpoints: "nats://127.0.0.1:4222",
					RedisAddr:     "redis://127.0.0.1:6379/0",
				},
			},
		})
		require.ErrorContains(t, srv.Start(context.Background()), "requires postgres store engine")
		assert.Nil(t, srv.listener, "public listener must not open when HA validation fails")
	})

	t.Run("fails startup when mandatory cache store is unreachable", func(t *testing.T) {
		t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
		conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "ha_cache_fail.db")
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		srv := NewServer(&Config{
			NbConfig: &nbconfig.Config{
				Datadir:                t.TempDir(),
				DataStoreEncryptionKey: encKey,
				StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
				HA: nbconfig.HAConfig{
					Enabled:          true,
					NATSEndpoints:    "nats://127.0.0.1:4222",
					RedisAddr:        "redis://default:cachesecret@" + closedTCPAddr(t) + "/0",
					HealthListenAddr: "127.0.0.1:0",
				},
			},
		})
		Inject[*db.Conn](srv, conn)
		Inject[telemetry.AppMetrics](srv, &telemetry.MockAppMetrics{})

		err = srv.initHA(context.Background())
		require.ErrorContains(t, err, "mandatory HA cache store")
		assert.NotContains(t, err.Error(), "cachesecret", "cache credentials must be redacted")
		assert.Nil(t, srv.haState, "coupled HA state must not be published on init failure")
	})
}

func TestBaseServerHAFoundationSharedKeyMigrationsLeasesHealthAndDrain(t *testing.T) {
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	ctx := context.Background()
	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	sharedDir := t.TempDir()
	conn, err := db.OpenSqliteFile(ctx, sharedDir, "ha_shared.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	memCache, err := nbcache.NewStore(ctx, time.Minute, time.Minute, 10)
	require.NoError(t, err)
	cacheStub := &testHealthCacheStore{Store: memCache}

	unreachableNATS := "nats://svc:natssecret@" + closedTCPAddr(t)

	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)

	newReplica := func() *BaseServer {
		srv := NewServer(&Config{
			NbConfig: &nbconfig.Config{
				Datadir:                sharedDir,
				DataStoreEncryptionKey: encKey,
				StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
				HA: nbconfig.HAConfig{
					Enabled:          true,
					NATSEndpoints:    unreachableNATS,
					RedisAddr:        "redis://valkey.internal:6379/0",
					HealthListenAddr: "127.0.0.1:0",
				},
			},
		})
		Inject[*db.Conn](srv, conn)
		Inject[nbcache.Store](srv, cacheStub)
		Inject[telemetry.AppMetrics](srv, appMetrics)
		return srv
	}

	replica1 := newReplica()
	replica2 := newReplica()
	assert.NotEqual(t, replica1.HAInstanceID(), replica2.HAInstanceID(), "each replica needs a distinct stable haInstanceID")

	// Startup must succeed even though NATS is currently unreachable (background reconnect).
	require.NoError(t, replica1.initHA(ctx))
	t.Cleanup(func() { replica1.stopHA(context.Background()) })

	require.NoError(t, replica2.initHA(ctx))
	t.Cleanup(func() { replica2.stopHA(context.Background()) })

	// Verify pinned migration ledger recorded all 5 HA steps including Gannet modules upgrade.
	runner, err := migrate.NewRunner(conn, migrate.StoreManagement)
	require.NoError(t, err)
	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, migrate.Version("0001_base_schema"))
	assert.Contains(t, applied, migrate.Version("0002_ha_worker_leases"))
	assert.Contains(t, applied, migrate.Version("0003_ha_server_key"))
	assert.Contains(t, applied, migrate.Version("0004_ha_peer_jobs"))
	assert.Contains(t, applied, migrate.Version("0005_gannet_modules_schema"))

	// Both replicas must share the exact same Management server WireGuard key.
	key1, ok1 := replica1.haServerKey()
	key2, ok2 := replica2.haServerKey()
	require.True(t, ok1)
	require.True(t, ok2)
	assert.Equal(t, key1, key2, "both HA replicas must load the same shared server WireGuard key")

	// Lease manager works across both replicas using their distinct stable haInstanceIDs.
	l1, acquired, err := replica1.HALeaseManager().Acquire(ctx, lease.TaskName("reconcile_job"), 30*time.Second)
	require.NoError(t, err)
	require.True(t, acquired)
	_, acquiredBy2, err := replica2.HALeaseManager().Acquire(ctx, lease.TaskName("reconcile_job"), 30*time.Second)
	require.NoError(t, err)
	assert.False(t, acquiredBy2, "second replica must not acquire lease held by first replica")
	require.NoError(t, replica1.HALeaseManager().Release(ctx, l1))

	// Health transitions on replica1: /readyz starts 503, becomes 200 after markHAReady
	// even while NATS and cache report unhealthy on /healthz/dependencies.
	h := replica1.HAHealthHandler()
	require.NotNil(t, h)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.ReadyzPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	replica1.markHAReady()

	cacheOutage := errors.New("dial redis://:valkeypass@valkey.internal:6379/0 refused")
	cacheStub.pingErr.Store(&cacheOutage)

	// /readyz stays 200 during cache + NATS outages.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.ReadyzPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code, "/readyz must remain healthy during shared-dependency outages")

	// /healthz/dependencies reports degraded and redacts all credentials.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.DependenciesPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.NotContains(t, rec.Body.String(), "valkeypass")
	assert.NotContains(t, rec.Body.String(), "natssecret")

	var deps health.DependenciesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &deps))
	assert.Equal(t, "ok", deps.Dependencies[health.DependencyPostgres].Status)
	assert.Equal(t, "unhealthy", deps.Dependencies[health.DependencyCache].Status)
	assert.Equal(t, "unhealthy", deps.Dependencies[health.DependencyNATS].Status)

	// Drain flips /readyz to 503 while /livez remains 200.
	replica1.beginHADrain()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.ReadyzPath, nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, health.LivezPath, nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// Idempotent stop closes NATS and cache store cleanly.
	replica1.stopHA(ctx)
	replica1.stopHA(ctx)
	assert.True(t, cacheStub.closed.Load())
}

func TestBaseServerWithHAAuthStoreLock(t *testing.T) {
	var lockedStore string
	var called bool

	srv := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			EmbeddedIdP: &idp.EmbeddedIdPConfig{
				Enabled: true,
				Storage: idp.EmbeddedStorageConfig{
					Type:   "postgres",
					Config: idp.EmbeddedStorageTypeConfig{DSN: "postgres://pg:5432/auth"},
				},
			},
			HA: nbconfig.HAConfig{Enabled: true},
		},
	})
	srv.haAuthLockFn = func(ctx context.Context, storeName string, fn func(context.Context) error) error {
		lockedStore = storeName
		return fn(ctx)
	}

	err := srv.withHAAuthStoreLock(context.Background(), func(context.Context) error {
		called = true
		return nil
	})
	require.NoError(t, err)
	assert.True(t, called)
	assert.Equal(t, string(migrate.StoreAuth), lockedStore, "HA embedded IdP startup must lock StoreAuth")
}

type testScripterCacheStore struct {
	nbcache.Store
	scripter redis.Scripter
}

func (s *testScripterCacheStore) RedisScripter() redis.Scripter {
	return s.scripter
}

func TestBaseServerConfigureHALoginFilterRejectsNonRedisStore(t *testing.T) {
	ctx := context.Background()
	memCache, err := nbcache.NewStore(ctx, time.Minute, time.Minute, 10)
	require.NoError(t, err)
	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)

	srv := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			HA: nbconfig.HAConfig{Enabled: true},
		},
	})
	Inject[nbcache.Store](srv, memCache)
	Inject[telemetry.AppMetrics](srv, appMetrics)

	grpcSrv := &nbgrpc.Server{}
	err = srv.configureHALoginFilter(grpcSrv)
	require.ErrorContains(t, err, "Redis/Valkey cache store", "HA mode must reject non-Redis cache store for login filter")

	// Providing a ScripterProvider succeeds and wires the shared login filter.
	redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	t.Cleanup(func() { _ = redisClient.Close() })

	srvWithRedis := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			HA: nbconfig.HAConfig{Enabled: true},
		},
	})
	Inject[nbcache.Store](srvWithRedis, &testScripterCacheStore{Store: memCache, scripter: redisClient})
	Inject[telemetry.AppMetrics](srvWithRedis, appMetrics)

	require.NoError(t, srvWithRedis.configureHALoginFilter(grpcSrv))
}

func TestBaseServerHAJobManagerAndWorkerShutdownOrder(t *testing.T) {
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	ctx := context.Background()
	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_slice3_wiring.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	memCache, err := nbcache.NewStore(ctx, time.Minute, time.Minute, 10)
	require.NoError(t, err)
	cacheStub := &testHealthCacheStore{Store: memCache}
	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)

	srv := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			Datadir:                t.TempDir(),
			DataStoreEncryptionKey: encKey,
			StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
			HA: nbconfig.HAConfig{
				Enabled:       true,
				NATSEndpoints: "nats://" + closedTCPAddr(t),
				RedisAddr:     "redis://valkey.internal:6379/0",
			},
		},
	})
	Inject[*db.Conn](srv, conn)
	Inject[nbcache.Store](srv, cacheStub)
	Inject[telemetry.AppMetrics](srv, appMetrics)

	require.NoError(t, srv.initHA(ctx))
	t.Cleanup(func() { srv.stopHA(context.Background()) })

	jm := srv.JobManager()
	require.True(t, jm.IsHAEnabled(), "HA mode must wire HA job handler into JobManager")
	require.NotNil(t, srv.HAJobRouter())
	require.NotNil(t, srv.HAJobReaper())

	require.NoError(t, srv.HAJobRouter().Start(ctx))
	require.NoError(t, srv.HAJobReaper().Start(ctx))

	// Stopping HA workers before closing dependencies must be idempotent and clean.
	srv.stopHAWorkers()
	srv.stopHAWorkers()
	srv.stopHA(ctx)
}

func TestBaseServerHAWorkerRegistryLifecycleAndImmediateLeaseRelease(t *testing.T) {
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	ctx := context.Background()
	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_slice4_workers.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	memCache, err := nbcache.NewStore(ctx, time.Minute, time.Minute, 10)
	require.NoError(t, err)
	cacheStub := &testHealthCacheStore{Store: memCache}
	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)

	newReplica := func() *BaseServer {
		srv := NewServer(&Config{
			NbConfig: &nbconfig.Config{
				Datadir:                t.TempDir(),
				DataStoreEncryptionKey: encKey,
				StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
				HA: nbconfig.HAConfig{
					Enabled:       true,
					NATSEndpoints: "nats://" + closedTCPAddr(t),
					RedisAddr:     "redis://valkey.internal:6379/0",
				},
			},
		})
		Inject[*db.Conn](srv, conn)
		Inject[nbcache.Store](srv, cacheStub)
		Inject[telemetry.AppMetrics](srv, appMetrics)
		return srv
	}

	replica1 := newReplica()
	replica2 := newReplica()
	require.NoError(t, replica1.initHA(ctx))
	t.Cleanup(func() { replica1.stopHA(context.Background()) })
	require.NoError(t, replica2.initHA(ctx))
	t.Cleanup(func() { replica2.stopHA(context.Background()) })

	require.NotNil(t, replica1.HAWorkerRegistry())
	require.NotNil(t, replica1.HAWorkerMetrics())

	started := make(chan lease.Lease, 1)
	_, err = replica1.HAWorkerRegistry().Register(haworker.SingletonConfig{
		TaskName:      haworker.TaskDomainValidationCleanup,
		TTL:           15 * time.Second,
		RenewInterval: 200 * time.Millisecond,
	}, func(workCtx context.Context, held lease.Lease) error {
		started <- held
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)
	require.NoError(t, replica1.HAWorkerRegistry().StartAll(ctx))

	held1 := <-started
	assert.Equal(t, replica1.HAInstanceID(), held1.OwnerID, "worker lease must be owned by stable haInstanceID")
	assert.Equal(t, int64(1), replica1.HAWorkerMetrics().Stats().ActiveLeasedWorkers)

	// Stopping HA workers on replica1 must release the lease immediately while DB is still open.
	replica1.stopHAWorkers()
	assert.Equal(t, int64(0), replica1.HAWorkerMetrics().Stats().ActiveLeasedWorkers)

	held2, acquired, err := replica2.HALeaseManager().Acquire(ctx, haworker.TaskDomainValidationCleanup, 5*time.Second)
	require.NoError(t, err)
	require.True(t, acquired, "replica2 must acquire released lease immediately after replica1 stopHAWorkers")
	assert.Equal(t, replica2.HAInstanceID(), held2.OwnerID)
	assert.Equal(t, lease.FencingToken(2), held2.FencingToken)
	require.NoError(t, replica2.HALeaseManager().Release(ctx, held2))
}

func TestBaseServerConcurrentStopHAWorkersWaitsForTeardown(t *testing.T) {
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	ctx := context.Background()
	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_concurrent_stop.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	memCache, err := nbcache.NewStore(ctx, time.Minute, time.Minute, 10)
	require.NoError(t, err)
	cacheStub := &testHealthCacheStore{Store: memCache}
	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)

	srv := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			Datadir:                t.TempDir(),
			DataStoreEncryptionKey: encKey,
			StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
			HA: nbconfig.HAConfig{
				Enabled:       true,
				NATSEndpoints: "nats://" + closedTCPAddr(t),
				RedisAddr:     "redis://valkey.internal:6379/0",
			},
		},
	})
	Inject[*db.Conn](srv, conn)
	Inject[nbcache.Store](srv, cacheStub)
	Inject[telemetry.AppMetrics](srv, appMetrics)

	require.NoError(t, srv.initHA(ctx))
	t.Cleanup(func() { srv.stopHA(context.Background()) })

	started := make(chan struct{})
	release := make(chan struct{})
	var exited atomic.Bool

	_, err = srv.HAWorkerRegistry().Register(haworker.SingletonConfig{
		TaskName:      haworker.TaskExposeReaper,
		TTL:           5 * time.Second,
		RenewInterval: 200 * time.Millisecond,
	}, func(workCtx context.Context, _ lease.Lease) error {
		close(started)
		<-workCtx.Done()
		<-release
		exited.Store(true)
		return workCtx.Err()
	})
	require.NoError(t, err)
	require.NoError(t, srv.HAWorkerRegistry().StartAll(ctx))
	<-started

	stop1Done := make(chan struct{})
	stop2Done := make(chan struct{})
	go func() { srv.stopHAWorkers(); close(stop1Done) }()
	go func() { srv.stopHAWorkers(); close(stop2Done) }()

	select {
	case <-stop1Done:
		t.Fatal("first stopHAWorkers returned before worker teardown completed")
	case <-stop2Done:
		t.Fatal("concurrent stopHAWorkers returned before worker teardown completed")
	case <-time.After(60 * time.Millisecond):
	}

	close(release)
	<-stop1Done
	<-stop2Done
	assert.True(t, exited.Load())
}

func TestHAManagementMigrationUpgradeStep0005(t *testing.T) {
	ctx := context.Background()

	steps := haManagementMigrationSteps()
	var foundStep *migrate.Step
	for i := range steps {
		if steps[i].Version == migrate.Version("0005_gannet_modules_schema") {
			foundStep = &steps[i]
			break
		}
	}
	require.NotNil(t, foundStep, "haManagementMigrationSteps must include 0005_gannet_modules_schema")
	assert.True(t, foundStep.NonTransactional, "0005_gannet_modules_schema must be non-transactional")

	// Simulate an existing HA cluster DB that already recorded steps 0001..0004 before
	// Gannet module tables existed.
	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_upgrade_0005.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.DB(nil).AutoMigrate(&migrate.Record{}))
	now := time.Now().UTC()
	for _, ver := range []string{
		"0001_base_schema",
		"0002_ha_worker_leases",
		"0003_ha_server_key",
		"0004_ha_peer_jobs",
	} {
		require.NoError(t, conn.DB(nil).Create(&migrate.Record{
			StoreName:   string(migrate.StoreManagement),
			Version:     ver,
			Description: "pre-upgrade step",
			AppliedAt:   now,
		}).Error)
	}

	runner, err := migrate.NewRunner(conn, migrate.StoreManagement)
	require.NoError(t, err)
	require.NoError(t, runner.Run(ctx, steps))

	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, migrate.Version("0005_gannet_modules_schema"))

	for _, table := range []string{
		"edr_integrations",
		"edr_devices",
		"edr_peer_bypasses",
		"idp_pull_integrations",
		"scim_integrations",
		"notification_channels",
		"event_streaming_integrations",
		"flow_settings",
		"network_traffic_events",
	} {
		assert.True(t, conn.DB(nil).Migrator().HasTable(table), "expected table %s after 0005_gannet_modules_schema", table)
	}

	// Re-running migrations must be a clean no-op.
	require.NoError(t, runner.Run(ctx, steps))
}
