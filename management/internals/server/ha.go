package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	nmapcontroller "github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/ha/fanout"
	hajobs "github.com/netbirdio/netbird/management/internals/ha/jobs"
	"github.com/netbirdio/netbird/management/internals/ha/lease"
	haloginfilter "github.com/netbirdio/netbird/management/internals/ha/loginfilter"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	"github.com/netbirdio/netbird/management/internals/ha/serverkey"
	haworker "github.com/netbirdio/netbird/management/internals/ha/worker"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmtserver "github.com/netbirdio/netbird/management/server"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/metrics"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	haHealthShutdownTimeout       = 2 * time.Second
	haStaleProxyCleanupInterval   = 5 * time.Minute
	haStaleProxyThreshold         = 1 * time.Hour
	authStoreBaseMigrationVersion = migrate.Version("0001_auth_embedded_idp_schema")
)

type haRuntime struct {
	mu                      sync.Mutex
	healthHandler           *health.Handler
	healthServer            *health.Server
	natsClient              *hanats.Client
	leaseManager            *lease.Manager
	workerMetrics           *haworker.Metrics
	workerRegistry          *haworker.Registry
	peerLoginScheduler      *haworker.LeasedScheduler
	peerInactivityScheduler *haworker.LeasedScheduler
	fanoutCoord             *fanout.Coordinator
	jobRouter               *hajobs.Router
	jobReaper               *hajobs.Reaper
	serverKey               wgtypes.Key
	cacheStore              nbcache.Store
	workersStopOnce         sync.Once
	depsClosed              bool
	healthStopped           bool
}

func (s *BaseServer) isHAEnabled() bool {
	return s.Config != nil && s.Config.HA.Enabled
}

// HAFanoutCoordinator returns the HA change-hint and reconciliation coordinator when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAFanoutCoordinator() *fanout.Coordinator {
	if s.haState == nil {
		return nil
	}
	s.haState.mu.Lock()
	defer s.haState.mu.Unlock()
	return s.haState.fanoutCoord
}

// HAJobRouter returns the HA cross-replica peer job router when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAJobRouter() *hajobs.Router {
	if s.haState == nil {
		return nil
	}
	s.haState.mu.Lock()
	defer s.haState.mu.Unlock()
	return s.haState.jobRouter
}

// HAJobReaper returns the HA expired peer-job reaper when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAJobReaper() *hajobs.Reaper {
	if s.haState == nil {
		return nil
	}
	s.haState.mu.Lock()
	defer s.haState.mu.Unlock()
	return s.haState.jobReaper
}

// HAInstanceID returns the stable process-lifetime HA instance identifier.
func (s *BaseServer) HAInstanceID() lease.InstanceID {
	return s.haInstanceID
}

// HALeaseManager returns the PostgreSQL worker lease manager when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HALeaseManager() *lease.Manager {
	if s.haState == nil {
		return nil
	}
	return s.haState.leaseManager
}

// HAWorkerRegistry returns the HA singleton worker registry when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAWorkerRegistry() *haworker.Registry {
	if s.haState == nil {
		return nil
	}
	s.haState.mu.Lock()
	defer s.haState.mu.Unlock()
	return s.haState.workerRegistry
}

// HAWorkerMetrics returns the HA worker lease metrics recorder when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAWorkerMetrics() *haworker.Metrics {
	if s.haState == nil {
		return nil
	}
	s.haState.mu.Lock()
	defer s.haState.mu.Unlock()
	return s.haState.workerMetrics
}

// HANATSClient returns the managed NATS Core client when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HANATSClient() *hanats.Client {
	if s.haState == nil {
		return nil
	}
	return s.haState.natsClient
}

// HAHealthHandler returns the internal health handler when HA is enabled, or nil in standalone mode.
func (s *BaseServer) HAHealthHandler() *health.Handler {
	if s.haState == nil {
		return nil
	}
	return s.haState.healthHandler
}

// HAHealthServer returns the internal health HTTP server when HA is enabled and
// a health listen address is configured, or nil otherwise.
func (s *BaseServer) HAHealthServer() *health.Server {
	if s.haState == nil {
		return nil
	}
	return s.haState.healthServer
}

// ListenAddr returns the bound public HTTP/gRPC listener address, or empty if
// not started. It is safe to call after Start returns; s.listener is assigned
// once during Start and is never reassigned afterwards.
func (s *BaseServer) ListenAddr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *BaseServer) haServerKey() (wgtypes.Key, bool) {
	if s.haState == nil || s.haState.serverKey == (wgtypes.Key{}) {
		return wgtypes.Key{}, false
	}
	return s.haState.serverKey, true
}

// withHAAuthStoreLock serializes embedded IdP (Dex) startup and internal SQL
// schema migration across HA replicas using a PostgreSQL session advisory lock.
func (s *BaseServer) withHAAuthStoreLock(ctx context.Context, fn func(context.Context) error) error {
	if s.Config == nil || !s.Config.HA.Enabled || s.Config.EmbeddedIdP == nil || !s.Config.EmbeddedIdP.Enabled {
		return fn(ctx)
	}
	if s.haAuthLockFn != nil {
		return s.haAuthLockFn(ctx, string(migrate.StoreAuth), fn)
	}
	dsn := s.Config.EmbeddedIdP.Storage.Config.DSN
	if dsn == "" {
		return errors.New("HA mode requires a postgres DSN for embedded IdP storage")
	}
	return migrate.WithPostgresSessionLockAndLedger(
		ctx,
		dsn,
		migrate.StoreAuth,
		authStoreBaseMigrationVersion,
		"embedded IdP (Dex) schema initialization",
		fn,
	)
}

func haManagementMigrationSteps() []migrate.Step {
	return []migrate.Step{
		{
			Version:          "0001_base_schema",
			Description:      "management base schema pre-auto, models, and post-auto migrations",
			NonTransactional: true,
			Apply:            store.RunBaseSchemaMigrations,
		},
		{
			Version:     "0002_ha_worker_leases",
			Description: "active-active HA worker_leases table",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.AutoMigrate(&lease.WorkerLease{})
			},
		},
		{
			Version:     "0003_ha_server_key",
			Description: "active-active HA encrypted shared server WireGuard key table",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.AutoMigrate(&serverkey.Record{})
			},
		},
		{
			Version:     "0004_ha_peer_jobs",
			Description: "active-active HA peer job response_deadline and one-active-pending-job constraint",
			Apply:       hajobs.RunSchemaMigration,
		},
		{
			Version:          "0005_gannet_modules_schema",
			Description:      "idempotent schema reconciliation for Gannet modules and upstream schema updates",
			NonTransactional: true,
			Apply:            store.RunBaseSchemaMigrations,
		},
	}
}

func (s *BaseServer) initHA(ctx context.Context) error {
	if s.Config == nil || !s.Config.HA.Enabled {
		return nil
	}

	if err := s.Config.ValidateHA(nbcache.GetAddrFromEnv()); err != nil {
		return fmt.Errorf("validate HA config: %w", err)
	}

	if s.Config.DataStoreEncryptionKey == "" {
		return errors.New("HA mode requires a shared DataStoreEncryptionKey configured identically across replicas")
	}

	fieldEncrypt, err := crypt.NewFieldEncrypt(s.Config.DataStoreEncryptionKey)
	if err != nil {
		return fmt.Errorf("create store field encryptor: %w", err)
	}

	healthHandler := health.NewHandler()
	var healthServer *health.Server
	if addr := s.Config.HA.HealthListenAddr; addr != "" {
		healthServer = health.NewServer(healthHandler)
		if _, err := healthServer.Start(addr); err != nil {
			return fmt.Errorf("start internal health server: %w", err)
		}
	}
	cleanupHealth := func() {
		if healthServer != nil {
			sdCtx, sdCancel := context.WithTimeout(context.Background(), haHealthShutdownTimeout)
			_ = healthServer.Shutdown(sdCtx)
			sdCancel()
		}
	}

	conn, openedConn, err := s.openHADBConn(ctx)
	if err != nil {
		cleanupHealth()
		return err
	}
	cleanupConn := func() {
		if openedConn {
			_ = conn.Close()
		}
	}

	sharedKey, err := runHAMigrationsAndBootstrapKey(ctx, conn, fieldEncrypt)
	if err != nil {
		cleanupConn()
		cleanupHealth()
		return err
	}

	if err := s.initHAStore(ctx, conn, fieldEncrypt); err != nil {
		cleanupConn()
		cleanupHealth()
		return err
	}

	cacheStore, openedCache, err := s.openHACacheStore(ctx)
	if err != nil {
		cleanupConn()
		cleanupHealth()
		return err
	}
	cleanupCache := func() {
		if openedCache {
			if closer, ok := cacheStore.(io.Closer); ok {
				_ = closer.Close()
			}
		}
	}

	workerMetrics, err := haworker.NewMetrics(s.Metrics().GetMeter())
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("create HA worker metrics: %w", err)
	}

	leaseMgr, err := lease.NewManager(conn, s.haInstanceID, lease.WithObserver(workerMetrics))
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("create HA lease manager: %w", err)
	}

	workerRegistry, err := haworker.NewRegistry(leaseMgr, workerMetrics)
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("create HA worker registry: %w", err)
	}

	natsClient, err := hanats.Connect(hanats.Config{
		Endpoints:   s.Config.HA.NATSEndpoints,
		Name:        "gannet-management-" + string(s.haInstanceID),
		TLSCAFile:   s.Config.HA.TLSCAFile,
		TLSCertFile: s.Config.HA.TLSCertFile,
		TLSKeyFile:  s.Config.HA.TLSKeyFile,
	})
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("initialize HA NATS client: %w", err)
	}

	registerHADependencyChecks(healthHandler, conn, cacheStore, natsClient)

	s.haState = &haRuntime{
		healthHandler:  healthHandler,
		healthServer:   healthServer,
		natsClient:     natsClient,
		leaseManager:   leaseMgr,
		workerMetrics:  workerMetrics,
		workerRegistry: workerRegistry,
		serverKey:      sharedKey,
		cacheStore:     cacheStore,
	}

	log.WithContext(ctx).Infof("active-active HA foundation initialized (haInstanceID=%s, reconcileInterval=%s)",
		s.haInstanceID, s.Config.HA.EffectiveReconcileInterval())
	return nil
}

func (s *BaseServer) openHADBConn(ctx context.Context) (*db.Conn, bool, error) {
	if existing, ok := lookupInjected[*db.Conn](s); ok && existing != nil {
		return existing, false, nil
	}
	conn, err := store.OpenConn(ctx, s.Config.StoreConfig.Engine, s.Config.Datadir)
	if err != nil {
		return nil, false, fmt.Errorf("open HA database connection: %w", err)
	}
	Inject[*db.Conn](s, conn)
	return conn, true, nil
}

func runHAMigrationsAndBootstrapKey(ctx context.Context, conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) (wgtypes.Key, error) {
	runner, err := migrate.NewRunner(conn, migrate.StoreManagement)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("create HA migration runner: %w", err)
	}

	var sharedKey wgtypes.Key
	err = runner.RunWithBootstrap(ctx, haManagementMigrationSteps(), func(bCtx context.Context, tx *gorm.DB) error {
		var keyErr error
		sharedKey, keyErr = serverkey.Bootstrap(bCtx, tx, fieldEncrypt)
		return keyErr
	})
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("run HA migrations and server key bootstrap: %w", err)
	}
	return sharedKey, nil
}

func (s *BaseServer) initHAStore(ctx context.Context, conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) error {
	if existing, ok := lookupInjected[store.Store](s); ok && existing != nil {
		return nil
	}
	sqlStore, err := store.NewSqlStore(ctx, conn, s.Metrics(), true)
	if err != nil {
		return fmt.Errorf("create HA sql store: %w", err)
	}
	sqlStore.SetFieldEncrypt(fieldEncrypt)
	Inject[store.Store](s, sqlStore)
	return nil
}

func (s *BaseServer) openHACacheStore(ctx context.Context) (nbcache.Store, bool, error) {
	if existing, ok := lookupInjected[nbcache.Store](s); ok && existing != nil {
		return existing, false, nil
	}
	cs, err := nbcache.NewRequiredRedisStore(ctx, s.Config.HA.RedisAddr, nbcache.DefaultStoreMaxConn)
	if err != nil {
		return nil, false, fmt.Errorf("create mandatory HA cache store: %w", err)
	}
	Inject[nbcache.Store](s, cs)
	return cs, true, nil
}

func registerHADependencyChecks(h *health.Handler, conn *db.Conn, cacheStore nbcache.Store, natsClient *hanats.Client) {
	h.RegisterDependency(health.DependencyPostgres, func(ctx context.Context) error {
		sqlDB, err := conn.DB(nil).DB()
		if err != nil {
			return err
		}
		return sqlDB.PingContext(ctx)
	})

	h.RegisterDependency(health.DependencyCache, func(ctx context.Context) error {
		checker, ok := cacheStore.(nbcache.HealthChecker)
		if !ok {
			return nil
		}
		return checker.Ping(ctx)
	})

	h.RegisterDependency(health.DependencyNATS, func(ctx context.Context) error {
		return natsClient.HealthCheck(ctx)
	})
}

func (s *BaseServer) markHAReady() {
	if s.haState != nil && s.haState.healthHandler != nil {
		s.haState.healthHandler.SetReady()
	}
}

func (s *BaseServer) beginHADrain() {
	if s.haState != nil && s.haState.healthHandler != nil {
		s.haState.healthHandler.StartDraining()
	}
}

func (s *BaseServer) configureHANetworkMapController(inner *nmapcontroller.Controller) network_map.Controller {
	if !s.isHAEnabled() || s.haState == nil {
		return inner
	}

	coord, err := fanout.NewCoordinator(fanout.NewNATSBus(s.haState.natsClient), inner, fanout.Config{
		InstanceID:        s.haInstanceID,
		ReconcileInterval: s.Config.HA.EffectiveReconcileInterval(),
		Meter:             s.Metrics().GetMeter(),
	})
	if err != nil {
		log.Fatalf("create HA fanout coordinator: %v", err)
	}

	if overflowMgr, ok := s.PeersUpdateManager().(interface {
		SetOnOverflow(func(context.Context, string))
	}); ok {
		overflowMgr.SetOnOverflow(coord.HandleStreamOverflow)
	}

	s.haState.mu.Lock()
	s.haState.fanoutCoord = coord
	s.haState.mu.Unlock()

	return fanout.NewControllerWrapper(inner, coord)
}

func (s *BaseServer) configureHAJobManager(jm *job.Manager) {
	if !s.isHAEnabled() || s.haState == nil {
		return
	}

	jobStore, err := hajobs.NewStore(s.DBConn())
	if err != nil {
		log.Fatalf("create HA job store: %v", err)
	}

	router, err := hajobs.NewRouter(jobStore, hajobs.NewNATSBus(s.haState.natsClient), jm, s.PeerLiveness(), hajobs.RouterConfig{
		InstanceID: s.haInstanceID,
		Meter:      s.Metrics().GetMeter(),
	})
	if err != nil {
		log.Fatalf("create HA job router: %v", err)
	}

	reaper, err := hajobs.NewReaper(jobStore, hajobs.ReaperConfig{
		Meter: s.Metrics().GetMeter(),
	})
	if err != nil {
		log.Fatalf("create HA job reaper: %v", err)
	}

	jm.SetHAHandler(router)
	if livenessCtrl, ok := s.PeerLiveness().(interface{ SetOnInstanceIDChange(func(string)) }); ok {
		livenessCtrl.SetOnInstanceIDChange(router.OnInstanceIDChanged)
	}

	s.haState.mu.Lock()
	s.haState.jobRouter = router
	s.haState.jobReaper = reaper
	s.haState.mu.Unlock()
}

func (s *BaseServer) configureHALoginFilter(srv *nbgrpc.Server) error {
	if !s.isHAEnabled() {
		return nil
	}

	provider, ok := s.CacheStore().(nbcache.ScripterProvider)
	if !ok || provider.RedisScripter() == nil {
		return errors.New("HA mode requires a Redis/Valkey cache store supporting Lua scripts for the shared login filter")
	}

	sharedFilter, err := haloginfilter.NewSharedFilter(
		provider.RedisScripter(),
		haloginfilter.DefaultConfig(),
		haloginfilter.WithMeter(s.Metrics().GetMeter()),
	)
	if err != nil {
		return fmt.Errorf("create HA shared login filter: %w", err)
	}

	srv.SetSharedLoginFilter(sharedFilter)
	return nil
}

func (s *BaseServer) configureHAAccountSchedulers(am *mgmtserver.DefaultAccountManager) {
	if !s.isHAEnabled() || s.haState == nil || am == nil {
		return
	}

	loginSched, err := haworker.NewLeasedScheduler(
		mgmtserver.NewDefaultScheduler(),
		s.haState.leaseManager,
		haworker.LeasedSchedulerConfig{
			Namespace: haworker.KeyedNamespacePeerLoginExpiry,
			Metrics:   s.haState.workerMetrics,
		},
	)
	if err != nil {
		log.Fatalf("create HA peer login expiry scheduler: %v", err)
	}

	inactivitySched, err := haworker.NewLeasedScheduler(
		mgmtserver.NewDefaultScheduler(),
		s.haState.leaseManager,
		haworker.LeasedSchedulerConfig{
			Namespace: haworker.KeyedNamespacePeerInactivityExpiry,
			Metrics:   s.haState.workerMetrics,
		},
	)
	if err != nil {
		log.Fatalf("create HA peer inactivity expiry scheduler: %v", err)
	}

	am.SetPeerExpirySchedulers(loginSched, inactivitySched)

	s.haState.mu.Lock()
	s.haState.peerLoginScheduler = loginSched
	s.haState.peerInactivityScheduler = inactivitySched
	s.haState.mu.Unlock()
}

func (s *BaseServer) registerHASingletonWorkers(metricsWorker *metrics.Worker) error {
	if !s.isHAEnabled() || s.haState == nil {
		return nil
	}

	// Ensure every PostgreSQL-backed store is opened and migrated before public
	// listeners accept traffic.
	s.EventStore()
	s.AccessLogsManager()
	if s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled {
		s.IdpManager()
	}

	// Ensure controllers that register HA workers are constructed before starting them.
	s.NetworkMapController()
	s.JobManager()

	reg := s.HAWorkerRegistry()
	if reg == nil {
		return errors.New("HA worker registry is not initialized")
	}

	domainMgr := s.ReverseProxyDomainManager()
	if _, err := reg.Register(haworker.SingletonConfig{
		TaskName: haworker.TaskDomainValidationCleanup,
	}, func(workCtx context.Context, _ lease.Lease) error {
		domainMgr.RunValidationCleanup(workCtx)
		return workCtx.Err()
	}); err != nil {
		return fmt.Errorf("register domain validation cleanup worker: %w", err)
	}

	if svcMgr, ok := s.ServiceManager().(interface{ RunExposeReaper(context.Context) }); ok {
		if _, err := reg.Register(haworker.SingletonConfig{
			TaskName: haworker.TaskExposeReaper,
		}, func(workCtx context.Context, _ lease.Lease) error {
			svcMgr.RunExposeReaper(workCtx)
			return workCtx.Err()
		}); err != nil {
			return fmt.Errorf("register expose reaper worker: %w", err)
		}
	}

	if retentionDays := s.Config.ReverseProxy.AccessLogRetentionDays; retentionDays >= 0 {
		if retentionDays == 0 {
			retentionDays = 7
		}
		intervalHours := s.Config.ReverseProxy.AccessLogCleanupIntervalHours
		if intervalHours <= 0 {
			intervalHours = 24
		}
		accessLogMgr := s.AccessLogsManager()
		if _, err := reg.RegisterPeriodic(
			haworker.SingletonConfig{TaskName: haworker.TaskAccessLogCleanup},
			time.Duration(intervalHours)*time.Hour,
			true,
			func(workCtx context.Context, _ lease.Lease) error {
				_, err := accessLogMgr.CleanupOldAccessLogs(workCtx, retentionDays)
				return err
			},
		); err != nil {
			return fmt.Errorf("register access log cleanup worker: %w", err)
		}
	}

	if anMgr, ok := s.AgentNetworkManager().(interface{ RunAccessLogCleanup(context.Context, int) }); ok {
		cleanupHours := s.Config.ReverseProxy.AccessLogCleanupIntervalHours
		if _, err := reg.Register(haworker.SingletonConfig{
			TaskName: haworker.TaskAgentNetworkAccessLogCleanup,
		}, func(workCtx context.Context, _ lease.Lease) error {
			anMgr.RunAccessLogCleanup(workCtx, cleanupHours)
			return workCtx.Err()
		}); err != nil {
			return fmt.Errorf("register agent-network access log cleanup worker: %w", err)
		}
	}

	proxyMgr := s.ProxyManager()
	if _, err := reg.RegisterPeriodic(
		haworker.SingletonConfig{TaskName: haworker.TaskStaleProxyCleanup},
		haStaleProxyCleanupInterval,
		false,
		func(workCtx context.Context, _ lease.Lease) error {
			return proxyMgr.CleanupStale(workCtx, haStaleProxyThreshold)
		},
	); err != nil {
		return fmt.Errorf("register stale proxy cleanup worker: %w", err)
	}

	if reaper := s.HAJobReaper(); reaper != nil {
		if _, err := reg.RegisterPeriodic(
			haworker.SingletonConfig{TaskName: haworker.TaskPeerJobReaper},
			hajobs.DefaultReaperInterval,
			true,
			func(workCtx context.Context, _ lease.Lease) error {
				reaper.ReapOnce(workCtx)
				return nil
			},
		); err != nil {
			return fmt.Errorf("register peer job reaper worker: %w", err)
		}
	}

	if metricsWorker != nil {
		if _, err := reg.Register(haworker.SingletonConfig{
			TaskName: haworker.TaskSelfHostedMetrics,
		}, func(workCtx context.Context, _ lease.Lease) error {
			metricsWorker.Run(workCtx)
			return workCtx.Err()
		}); err != nil {
			return fmt.Errorf("register self-hosted metrics worker: %w", err)
		}
	}

	edrMgr := s.edrManagerImpl()
	if _, err := reg.Register(haworker.SingletonConfig{
		TaskName: haworker.TaskEDRSync,
	}, func(workCtx context.Context, _ lease.Lease) error {
		edrMgr.RunScheduler(workCtx)
		return workCtx.Err()
	}); err != nil {
		return fmt.Errorf("register EDR sync worker: %w", err)
	}

	idpPullMgr := s.IdpPullManager()
	if _, err := reg.Register(haworker.SingletonConfig{
		TaskName: haworker.TaskIdpPullSync,
	}, func(workCtx context.Context, _ lease.Lease) error {
		idpPullMgr.RunScheduler(workCtx)
		return workCtx.Err()
	}); err != nil {
		return fmt.Errorf("register IdP pull sync worker: %w", err)
	}

	tfMgr := s.TrafficFlowManager()
	if retentionDays, cleanupInterval := tfMgr.RetentionConfig(); retentionDays > 0 {
		if _, err := reg.RegisterPeriodic(
			haworker.SingletonConfig{TaskName: haworker.TaskTrafficFlowRetentionCleanup},
			cleanupInterval,
			true,
			func(workCtx context.Context, _ lease.Lease) error {
				return tfMgr.CleanupExpiredEvents(workCtx)
			},
		); err != nil {
			return fmt.Errorf("register traffic flow retention cleanup worker: %w", err)
		}
	}

	if coord := s.HAFanoutCoordinator(); coord != nil {
		esDispatcher := s.EventStreamingDispatcher()
		coord.RegisterCacheInvalidator(func(_ context.Context, accountID fanout.AccountID) {
			esDispatcher.InvalidateAccount(string(accountID))
		})
		coord.RegisterCacheInvalidator(func(_ context.Context, accountID fanout.AccountID) {
			tfMgr.InvalidateAccountCache(string(accountID))
		})
	}

	return nil
}

func (s *BaseServer) startHAWorkers(ctx context.Context) error {
	if !s.isHAEnabled() || s.haState == nil {
		return nil
	}

	// Ensure controllers that register HA workers are constructed before starting them.
	s.NetworkMapController()
	s.JobManager()

	s.haState.mu.Lock()
	coord := s.haState.fanoutCoord
	router := s.haState.jobRouter
	reg := s.haState.workerRegistry
	s.haState.mu.Unlock()

	if coord != nil {
		if err := coord.Start(ctx); err != nil {
			return fmt.Errorf("start HA fanout coordinator: %w", err)
		}
	}
	if router != nil {
		if err := router.Start(ctx); err != nil {
			if coord != nil {
				coord.Stop()
			}
			return fmt.Errorf("start HA job router: %w", err)
		}
	}
	if reg != nil {
		if err := reg.StartAll(ctx); err != nil {
			if router != nil {
				router.Stop()
			}
			if coord != nil {
				coord.Stop()
			}
			return fmt.Errorf("start HA singleton workers: %w", err)
		}
	}
	return nil
}

func (s *BaseServer) stopHAWorkers() {
	if s.haState == nil {
		return
	}
	s.haState.workersStopOnce.Do(func() {
		s.haState.mu.Lock()
		reg := s.haState.workerRegistry
		loginSched := s.haState.peerLoginScheduler
		inactivitySched := s.haState.peerInactivityScheduler
		coord := s.haState.fanoutCoord
		reaper := s.haState.jobReaper
		router := s.haState.jobRouter
		s.haState.mu.Unlock()

		// Stop leased singleton and keyed workers first while PostgreSQL is still open
		// so every held lease is released cleanly without waiting for TTL expiry.
		if reg != nil {
			reg.StopAll()
		}
		if loginSched != nil {
			loginSched.Stop(context.Background())
		}
		if inactivitySched != nil {
			inactivitySched.Stop(context.Background())
		}
		if coord != nil {
			coord.Stop()
		}
		if reaper != nil {
			reaper.Stop()
		}
		if router != nil {
			router.Stop()
		}
	})
}

func (s *BaseServer) closeHADependencies() {
	if s.haState == nil {
		return
	}
	s.haState.mu.Lock()
	if s.haState.depsClosed {
		s.haState.mu.Unlock()
		return
	}
	s.haState.depsClosed = true
	nc := s.haState.natsClient
	cs := s.haState.cacheStore
	s.haState.mu.Unlock()

	if nc != nil {
		if err := nc.Close(); err != nil {
			log.Warnf("close HA NATS client: %v", err)
		}
	}
	if closer, ok := cs.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			log.Debugf("close HA cache store: %v", err)
		}
	}
}

func (s *BaseServer) stopHAHealth(ctx context.Context) {
	if s.haState == nil {
		return
	}
	s.haState.mu.Lock()
	if s.haState.healthStopped {
		s.haState.mu.Unlock()
		return
	}
	s.haState.healthStopped = true
	hs := s.haState.healthServer
	s.haState.mu.Unlock()

	if hs != nil {
		sdCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), haHealthShutdownTimeout)
		defer cancel()
		if err := hs.Shutdown(sdCtx); err != nil {
			log.Debugf("shutdown internal health server: %v", err)
		}
	}
}

func (s *BaseServer) stopHA(ctx context.Context) {
	s.beginHADrain()
	s.stopHAWorkers()
	s.closeHADependencies()
	s.stopHAHealth(ctx)
}

func lookupInjected[T any](s Server) (T, bool) {
	var zero T
	val, ok := s.GetContainer(typeKeyOf[T]())
	if !ok || val == nil {
		return zero, false
	}
	typed, ok := val.(T)
	if !ok {
		return zero, false
	}
	return typed, true
}
