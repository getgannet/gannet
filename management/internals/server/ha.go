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

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	"github.com/netbirdio/netbird/management/internals/ha/serverkey"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/util/crypt"
)

const haHealthShutdownTimeout = 2 * time.Second

type haRuntime struct {
	mu            sync.Mutex
	healthHandler *health.Handler
	healthServer  *health.Server
	natsClient    *hanats.Client
	leaseManager  *lease.Manager
	serverKey     wgtypes.Key
	cacheStore    nbcache.Store
	depsClosed    bool
	healthStopped bool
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
	return migrate.WithPostgresSessionLock(ctx, dsn, migrate.StoreAuth, fn)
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

	leaseMgr, err := lease.NewManager(conn, s.haInstanceID)
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("create HA lease manager: %w", err)
	}

	natsClient, err := hanats.Connect(hanats.Config{
		Endpoints: s.Config.HA.NATSEndpoints,
		Name:      "gannet-management-" + string(s.haInstanceID),
	})
	if err != nil {
		cleanupCache()
		cleanupConn()
		cleanupHealth()
		return fmt.Errorf("initialize HA NATS client: %w", err)
	}

	registerHADependencyChecks(healthHandler, conn, cacheStore, natsClient)

	s.haState = &haRuntime{
		healthHandler: healthHandler,
		healthServer:  healthServer,
		natsClient:    natsClient,
		leaseManager:  leaseMgr,
		serverKey:     sharedKey,
		cacheStore:    cacheStore,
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
