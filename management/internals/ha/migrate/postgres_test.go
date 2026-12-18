package migrate_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	testcontainerspostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	"github.com/netbirdio/netbird/management/internals/ha/serverkey"
	accesslogsmanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/accesslogs/manager"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	activitystore "github.com/netbirdio/netbird/management/server/activity/store"
	"github.com/netbirdio/netbird/util/crypt"
)

func startMigrateTestPostgres(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	container, err := testcontainerspostgres.Run(
		ctx,
		"postgres:16-alpine",
		testcontainerspostgres.WithDatabase("gannet_migrate_test"),
		testcontainerspostgres.WithUsername("gannet"),
		testcontainerspostgres.WithPassword("gannet_test_pass"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start postgres testcontainer")
	t.Cleanup(func() {
		_ = container.Terminate(context.Background())
	})

	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	return dsn
}

func openPostgresMigrateConn(t *testing.T, dsn string) *db.Conn {
	t.Helper()
	conn, err := db.OpenPostgresWithoutPool(context.Background(), dsn, db.WithMaxOpenConns(4))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestPostgresConcurrentFirstStartupAcrossAllStores(t *testing.T) {
	ctx := context.Background()
	dsn := startMigrateTestPostgres(t)

	// Point activity and access-log store factories to the PostgreSQL testcontainer.
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	t.Setenv("NB_ACTIVITY_EVENT_POSTGRES_DSN", dsn)
	t.Setenv(accesslogsmanager.StoreEngineEnv, "postgres")
	t.Setenv(accesslogsmanager.PostgresDSNEnv, dsn)

	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(encKey)
	require.NoError(t, err)

	// 1. StoreManagement: 4 concurrent migrators running non-transactional CONCURRENTLY
	// index creation + transactional HA tables + shared server key bootstrap.
	t.Run("StoreManagement concurrent startup and bootstrap", func(t *testing.T) {
		var nonTxRuns atomic.Int32
		var txRuns atomic.Int32
		steps := []migrate.Step{
			{
				Version:          "0001_mgmt_concurrent_idx",
				Description:      "create table and CONCURRENTLY index outside tx",
				NonTransactional: true,
				Apply: func(_ context.Context, tx *gorm.DB) error {
					nonTxRuns.Add(1)
					if err := tx.Exec("CREATE TABLE IF NOT EXISTS ha_test_mgmt_items (id SERIAL PRIMARY KEY, code TEXT NOT NULL)").Error; err != nil {
						return err
					}
					return tx.Exec("CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ha_test_mgmt_items_code ON ha_test_mgmt_items (code)").Error
				},
			},
			{
				Version:     "0002_mgmt_ha_tables",
				Description: "create HA worker_leases and ha_server_keys transactionally",
				Apply: func(_ context.Context, tx *gorm.DB) error {
					txRuns.Add(1)
					if err := tx.AutoMigrate(&lease.WorkerLease{}); err != nil {
						return err
					}
					return tx.AutoMigrate(&serverkey.Record{})
				},
			},
		}

		const replicas = 4
		keys := make([]string, replicas)
		errs := make(chan error, replicas)
		var wg sync.WaitGroup
		for i := range replicas {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn := openPostgresMigrateConn(t, dsn)
				runner, rErr := migrate.NewRunner(conn, migrate.StoreManagement)
				if rErr != nil {
					errs <- rErr
					return
				}
				errs <- runner.RunWithBootstrap(ctx, steps, func(bCtx context.Context, tx *gorm.DB) error {
					k, bErr := serverkey.Bootstrap(bCtx, tx, fieldEncrypt)
					if bErr != nil {
						return bErr
					}
					keys[idx] = k.PublicKey().String()
					return nil
				})
			}(i)
		}
		wg.Wait()
		close(errs)

		for rErr := range errs {
			require.NoError(t, rErr)
		}
		assert.Equal(t, int32(1), nonTxRuns.Load(), "non-transactional step must apply exactly once")
		assert.Equal(t, int32(1), txRuns.Load(), "transactional step must apply exactly once")
		for i := 1; i < replicas; i++ {
			assert.Equal(t, keys[0], keys[i], "all replicas must bootstrap the same shared server key")
		}
	})

	// 2. StoreActivity: 4 concurrent startups via activitystore.NewSqlStoreWithHA.
	t.Run("StoreActivity concurrent HA startup", func(t *testing.T) {
		const replicas = 4
		errs := make(chan error, replicas)
		var wg sync.WaitGroup
		for range replicas {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, sErr := activitystore.NewSqlStoreWithHA(ctx, t.TempDir(), encKey, true)
				if sErr == nil {
					_ = st.Close(ctx)
				}
				errs <- sErr
			}()
		}
		wg.Wait()
		close(errs)

		for sErr := range errs {
			require.NoError(t, sErr)
		}

		checkConn := openPostgresMigrateConn(t, dsn)
		runner, err := migrate.NewRunner(checkConn, migrate.StoreActivity)
		require.NoError(t, err)
		applied, err := runner.AppliedVersions(ctx)
		require.NoError(t, err)
		assert.Contains(t, applied, migrate.Version("0001_activity_base_schema"))
	})

	// 3. StoreAccessLogs: 4 concurrent startups via accesslogsmanager.OpenConnWithHA.
	t.Run("StoreAccessLogs concurrent HA startup", func(t *testing.T) {
		const replicas = 4
		errs := make(chan error, replicas)
		var wg sync.WaitGroup
		for range replicas {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, cErr := accesslogsmanager.OpenConnWithHA(ctx, t.TempDir(), db.PostgresStoreEngine, true)
				if cErr == nil {
					_ = conn.Close()
				}
				errs <- cErr
			}()
		}
		wg.Wait()
		close(errs)

		for cErr := range errs {
			require.NoError(t, cErr)
		}

		checkConn := openPostgresMigrateConn(t, dsn)
		runner, err := migrate.NewRunner(checkConn, migrate.StoreAccessLogs)
		require.NoError(t, err)
		applied, err := runner.AppliedVersions(ctx)
		require.NoError(t, err)
		assert.Contains(t, applied, migrate.Version("0001_access_logs_base_schema"))
	})

	// 4. StoreAuth: failure does NOT record ledger; concurrent startups serialize cleanly
	// and record the ledger once.
	t.Run("StoreAuth advisory lock serialization and ledger", func(t *testing.T) {
		const authVersion = migrate.Version("0001_auth_embedded_idp_schema")

		// Failed startup must not record the ledger entry.
		failErr := migrate.WithPostgresSessionLockAndLedger(
			ctx, dsn, migrate.StoreAuth, authVersion, "embedded IdP schema",
			func(context.Context) error {
				return errors.New("simulated embedded IdP startup failure")
			},
		)
		require.ErrorContains(t, failErr, "simulated embedded IdP startup failure")

		checkConn := openPostgresMigrateConn(t, dsn)
		runner, err := migrate.NewRunner(checkConn, migrate.StoreAuth)
		require.NoError(t, err)
		applied, err := runner.AppliedVersions(ctx)
		require.NoError(t, err)
		assert.NotContains(t, applied, authVersion, "failed auth store startup must not write ledger")

		// Concurrent startups must be strictly serialized under StoreAuth advisory lock.
		const replicas = 4
		var active atomic.Int32
		var maxActive atomic.Int32
		errs := make(chan error, replicas)
		var wg sync.WaitGroup
		for range replicas {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- migrate.WithPostgresSessionLockAndLedger(
					ctx, dsn, migrate.StoreAuth, authVersion, "embedded IdP schema",
					func(context.Context) error {
						cur := active.Add(1)
						for {
							prev := maxActive.Load()
							if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
								break
							}
						}
						time.Sleep(40 * time.Millisecond)
						active.Add(-1)
						return nil
					},
				)
			}()
		}
		wg.Wait()
		close(errs)

		for sErr := range errs {
			require.NoError(t, sErr)
		}
		assert.Equal(t, int32(1), maxActive.Load(), "StoreAuth startups must be strictly serialized by advisory lock")

		applied, err = runner.AppliedVersions(ctx)
		require.NoError(t, err)
		assert.Contains(t, applied, authVersion, "successful auth store startup must record ledger entry")
	})
}

func TestPostgresMidMigrationKilledConnectionRollsBackAndRecovers(t *testing.T) {
	ctx := context.Background()
	dsn := startMigrateTestPostgres(t)

	killerConn := openPostgresMigrateConn(t, dsn)
	victimConn := openPostgresMigrateConn(t, dsn)

	runner, err := migrate.NewRunner(victimConn, migrate.StoreName("upgrade_kill_test"))
	require.NoError(t, err)

	backendPIDCh := make(chan int, 1)
	killAttempted := make(chan struct{})
	var shouldBlock atomic.Bool
	shouldBlock.Store(true)

	steps := []migrate.Step{
		{
			Version:     "0001_transactional_ddl",
			Description: "create table and seed row inside transaction",
			Apply: func(mCtx context.Context, tx *gorm.DB) error {
				if err := tx.Exec("CREATE TABLE kill_test_records (id INT PRIMARY KEY, val TEXT NOT NULL)").Error; err != nil {
					return err
				}
				if err := tx.Exec("INSERT INTO kill_test_records (id, val) VALUES (1, 'committed')").Error; err != nil {
					return err
				}
				if shouldBlock.Load() {
					var pid int
					if err := tx.Raw("SELECT pg_backend_pid()").Scan(&pid).Error; err != nil {
						return err
					}
					backendPIDCh <- pid
					// Block in PostgreSQL until the killer terminates our backend connection.
					return tx.WithContext(mCtx).Exec("SELECT pg_sleep(10)").Error
				}
				return nil
			},
		},
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- runner.Run(ctx, steps)
	}()

	pid := <-backendPIDCh
	var terminated bool
	require.NoError(t, killerConn.DB(nil).Raw("SELECT pg_terminate_backend(?)", pid).Scan(&terminated).Error)
	require.True(t, terminated, "pg_terminate_backend must kill the active migration backend")
	close(killAttempted)

	runErr := <-runErrCh
	require.Error(t, runErr, "killed mid-migration connection must return an error")

	// Verify zero half-applied state: table does not exist and ledger has no record.
	var tableExists bool
	require.NoError(t, killerConn.DB(nil).Raw(
		"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'kill_test_records')",
	).Scan(&tableExists).Error)
	assert.False(t, tableExists, "transactional DDL must roll back completely when backend dies mid-migration")

	retryRunner, err := migrate.NewRunner(killerConn, migrate.StoreName("upgrade_kill_test"))
	require.NoError(t, err)
	applied, err := retryRunner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.NotContains(t, applied, migrate.Version("0001_transactional_ddl"), "ledger must not record killed migration")

	// Retry on a clean connection: advisory lock was released on disconnect, migration applies cleanly.
	shouldBlock.Store(false)
	require.NoError(t, retryRunner.Run(ctx, steps))

	applied, err = retryRunner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, migrate.Version("0001_transactional_ddl"))

	var val string
	require.NoError(t, killerConn.DB(nil).Raw("SELECT val FROM kill_test_records WHERE id = 1").Scan(&val).Error)
	assert.Equal(t, "committed", val)
}

func TestPostgresIdempotentRestartAndAdditiveUpgrade(t *testing.T) {
	ctx := context.Background()
	dsn := startMigrateTestPostgres(t)
	conn := openPostgresMigrateConn(t, dsn)

	runner, err := migrate.NewRunner(conn, migrate.StoreName("upgrade_additive_test"))
	require.NoError(t, err)

	var v1Calls atomic.Int32
	var v2Calls atomic.Int32

	v1 := migrate.Step{
		Version:     "0001_v1_schema",
		Description: "v1 base table",
		Apply: func(_ context.Context, tx *gorm.DB) error {
			v1Calls.Add(1)
			if err := tx.Exec("CREATE TABLE additive_upgrade_items (id INT PRIMARY KEY, name TEXT NOT NULL)").Error; err != nil {
				return err
			}
			return tx.Exec("INSERT INTO additive_upgrade_items (id, name) VALUES (1, 'existing-v1-row')").Error
		},
	}

	// Initial v1 startup.
	require.NoError(t, runner.Run(ctx, []migrate.Step{v1}))
	assert.Equal(t, int32(1), v1Calls.Load())

	// Restart with same v1 schema -> completely idempotent, v1 skipped.
	require.NoError(t, runner.Run(ctx, []migrate.Step{v1}))
	assert.Equal(t, int32(1), v1Calls.Load())

	// Additive v2 upgrade: adds nullable/defaulted column without re-running v1.
	v2 := migrate.Step{
		Version:     "0002_v2_additive_col",
		Description: "add backward-compatible notes column",
		Apply: func(_ context.Context, tx *gorm.DB) error {
			v2Calls.Add(1)
			return tx.Exec("ALTER TABLE additive_upgrade_items ADD COLUMN notes TEXT NOT NULL DEFAULT ''").Error
		},
	}

	require.NoError(t, runner.Run(ctx, []migrate.Step{v1, v2}))
	assert.Equal(t, int32(1), v1Calls.Load(), "v1 must not re-run during v2 upgrade")
	assert.Equal(t, int32(1), v2Calls.Load(), "v2 must run once")

	// Restart at v2 -> both skipped.
	require.NoError(t, runner.Run(ctx, []migrate.Step{v1, v2}))
	assert.Equal(t, int32(1), v1Calls.Load())
	assert.Equal(t, int32(1), v2Calls.Load())

	// Existing v1 data survives intact with the new default column.
	var row struct {
		Name  string
		Notes string
	}
	require.NoError(t, conn.DB(nil).Raw("SELECT name, notes FROM additive_upgrade_items WHERE id = 1").Scan(&row).Error)
	assert.Equal(t, "existing-v1-row", row.Name)
	assert.Equal(t, "", row.Notes)

	applied, err := runner.AppliedVersions(ctx)
	require.NoError(t, err)
	assert.Contains(t, applied, migrate.Version("0001_v1_schema"))
	assert.Contains(t, applied, migrate.Version("0002_v2_additive_col"))
}
