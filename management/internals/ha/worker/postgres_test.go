package worker

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	testcontainerspostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.opentelemetry.io/otel/metric/noop"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	mgmtserver "github.com/netbirdio/netbird/management/server"
)

func startWorkerTestPostgres(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	container, err := testcontainerspostgres.Run(
		ctx,
		"postgres:16-alpine",
		testcontainerspostgres.WithDatabase("gannet_worker_test"),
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

func openPostgresWorkerConn(t *testing.T, dsn string) *db.Conn {
	t.Helper()
	conn, err := db.OpenPostgresWithoutPool(context.Background(), dsn, db.WithMaxOpenConns(8))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestPostgresSingletonContentionTakeoverAndFencing(t *testing.T) {
	ctx := context.Background()
	dsn := startWorkerTestPostgres(t)

	connA := openPostgresWorkerConn(t, dsn)
	connB := openPostgresWorkerConn(t, dsn)

	runner, err := migrate.NewRunner(connA, migrate.StoreManagement)
	require.NoError(t, err)
	require.NoError(t, runner.Run(ctx, []migrate.Step{
		{
			Version:     "0001_worker_test_tables",
			Description: "create worker_leases and fenced_audit_rows",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.AutoMigrate(&lease.WorkerLease{}, &fencedAuditRow{})
			},
		},
	}))

	metricsA, err := NewMetrics(noop.NewMeterProvider().Meter("pg-A"))
	require.NoError(t, err)
	metricsB, err := NewMetrics(noop.NewMeterProvider().Meter("pg-B"))
	require.NoError(t, err)

	mgrA, err := lease.NewManager(connA, lease.NewInstanceID(), lease.WithObserver(metricsA))
	require.NoError(t, err)
	mgrB, err := lease.NewManager(connB, lease.NewInstanceID(), lease.WithObserver(metricsB))
	require.NoError(t, err)

	const task = TaskDomainValidationCleanup
	const ttl = 450 * time.Millisecond

	leaseACh := make(chan lease.Lease, 1)
	cancelledACh := make(chan time.Time, 1)

	wA, err := NewSingletonWorker(mgrA, SingletonConfig{
		TaskName:      task,
		TTL:           ttl,
		RenewInterval: 90 * time.Millisecond,
		RetryInterval: 50 * time.Millisecond,
		SafetyMargin:  80 * time.Millisecond,
		Metrics:       metricsA,
	}, func(workCtx context.Context, held lease.Lease) error {
		select {
		case leaseACh <- held:
		default:
		}
		if err := RunFencedTx(workCtx, connA, mgrA, held, func(tx *db.Tx) error {
			return connA.DB(tx).Create(&fencedAuditRow{
				OwnerID: string(held.OwnerID),
				Token:   int64(held.FencingToken),
				Note:    "pg-leader-a-initial",
			}).Error
		}); err != nil {
			return err
		}
		<-workCtx.Done()
		select {
		case cancelledACh <- time.Now().UTC():
		default:
		}
		return workCtx.Err()
	})
	require.NoError(t, err)

	require.NoError(t, wA.Start(ctx))
	t.Cleanup(wA.Stop)

	heldA := <-leaseACh
	assert.Equal(t, lease.FencingToken(1), heldA.FencingToken)

	// Wait for at least one real PostgreSQL clock_timestamp() renewal.
	require.Eventually(t, func() bool {
		return metricsA.Stats().LeaseRenewals >= 1
	}, 2*time.Second, 20*time.Millisecond)

	// Replica B must not steal the active lease.
	_, acquiredB, err := mgrB.Acquire(ctx, task, 5*time.Second)
	require.NoError(t, err)
	assert.False(t, acquiredB, "standby must not acquire active PostgreSQL lease")

	// Simulate lease expiry + standby takeover in PostgreSQL (FOR UPDATE).
	require.NoError(t, connB.DB(nil).Model(&lease.WorkerLease{}).
		Where("task_name = ?", string(task)).
		Updates(map[string]any{
			"owner_id":   "",
			"expires_at": time.Unix(0, 0).UTC(),
		}).Error)

	heldB, acquiredB, err := mgrB.Acquire(ctx, task, 5*time.Second)
	require.NoError(t, err)
	require.True(t, acquiredB)
	assert.Equal(t, lease.FencingToken(2), heldB.FencingToken)

	// Leader A's renewal loop detects lease loss and cancels workCtx.
	select {
	case <-cancelledACh:
	case <-time.After(2 * time.Second):
		t.Fatal("leader A did not cancel workCtx after PostgreSQL lease takeover")
	}

	// Stale leader A attempting RunFencedTx (FOR SHARE on worker_leases) must fail with ErrLeaseLost.
	err = RunFencedTx(ctx, connA, mgrA, heldA, func(tx *db.Tx) error {
		return connA.DB(tx).Create(&fencedAuditRow{
			OwnerID: string(heldA.OwnerID),
			Token:   int64(heldA.FencingToken),
			Note:    "pg-stale-must-not-commit",
		}).Error
	})
	assert.ErrorIs(t, err, lease.ErrLeaseLost)

	// New leader B commits cleanly with FencingToken 2.
	require.NoError(t, RunFencedTx(ctx, connB, mgrB, heldB, func(tx *db.Tx) error {
		return connB.DB(tx).Create(&fencedAuditRow{
			OwnerID: string(heldB.OwnerID),
			Token:   int64(heldB.FencingToken),
			Note:    "pg-leader-b-commit",
		}).Error
	}))

	var rows []fencedAuditRow
	require.NoError(t, connB.DB(nil).Order("id asc").Find(&rows).Error)
	require.Len(t, rows, 2)
	assert.Equal(t, "pg-leader-a-initial", rows[0].Note)
	assert.Equal(t, int64(1), rows[0].Token)
	assert.Equal(t, "pg-leader-b-commit", rows[1].Note)
	assert.Equal(t, int64(2), rows[1].Token)

	// Clean release by B lets A acquire with monotonically incremented token 3.
	wA.Stop()
	require.NoError(t, mgrB.Release(ctx, heldB))

	heldA2, acquiredA2, err := mgrA.Acquire(ctx, task, 5*time.Second)
	require.NoError(t, err)
	require.True(t, acquiredA2)
	assert.Equal(t, lease.FencingToken(3), heldA2.FencingToken)
	require.NoError(t, mgrA.Release(ctx, heldA2))

	// Also verify LeasedScheduler mutual exclusion against real PostgreSQL.
	schedA, err := NewLeasedScheduler(mgmtserver.NewDefaultScheduler(), mgrA, LeasedSchedulerConfig{
		Namespace:               KeyedNamespacePeerLoginExpiry,
		TTL:                     2 * time.Second,
		RenewInterval:           200 * time.Millisecond,
		ContentionRetryInterval: 30 * time.Millisecond,
	})
	require.NoError(t, err)
	schedB, err := NewLeasedScheduler(mgmtserver.NewDefaultScheduler(), mgrB, LeasedSchedulerConfig{
		Namespace:               KeyedNamespacePeerLoginExpiry,
		TTL:                     2 * time.Second,
		RenewInterval:           200 * time.Millisecond,
		ContentionRetryInterval: 30 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		schedA.Stop(context.Background())
		schedB.Stop(context.Background())
	})

	var active atomic.Int32
	var maxActive atomic.Int32
	var doneCount atomic.Int32

	job := func() (time.Duration, bool) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		active.Add(-1)
		doneCount.Add(1)
		return 0, false
	}

	schedA.Schedule(ctx, 10*time.Millisecond, "pg-acct-1", job)
	schedB.Schedule(ctx, 10*time.Millisecond, "pg-acct-1", job)

	require.Eventually(t, func() bool {
		return doneCount.Load() == 2
	}, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, int32(1), maxActive.Load(), "PostgreSQL keyed leases must serialize same-account scheduled jobs")
}
