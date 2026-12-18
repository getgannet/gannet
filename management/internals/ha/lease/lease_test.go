package lease

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/shared/db"
)

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func newManualClock(start time.Time) *manualClock {
	return &manualClock{now: start.UTC()}
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func openLeaseTestConn(t *testing.T) *db.Conn {
	t.Helper()
	conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "leases_test.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.AutoMigrate(&WorkerLease{}))
	return conn
}

func TestNewInstanceIDStableAndUnique(t *testing.T) {
	id1 := NewInstanceID()
	id2 := NewInstanceID()
	assert.NotEmpty(t, id1)
	assert.NotEmpty(t, id2)
	assert.NotEqual(t, id1, id2)
}

func TestAcquireContentionRenewExpiryTakeoverAndFencing(t *testing.T) {
	ctx := context.Background()
	conn := openLeaseTestConn(t)
	clk := newManualClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	idA := NewInstanceID()
	idB := NewInstanceID()
	mgrA, err := NewManager(conn, idA, WithClock(clk.Now))
	require.NoError(t, err)
	mgrB, err := NewManager(conn, idB, WithClock(clk.Now))
	require.NoError(t, err)

	const task = TaskName("cleanup_expired_jobs")
	const ttl = 30 * time.Second

	// Replica A acquires first with fencing token 1.
	leaseA, ok, err := mgrA.Acquire(ctx, task, ttl)
	require.NoError(t, err)
	require.True(t, ok, "replica A should acquire unheld lease")
	assert.Equal(t, idA, leaseA.OwnerID)
	assert.Equal(t, FencingToken(1), leaseA.FencingToken)

	// Replica B contends while lease is active -> denied.
	_, ok, err = mgrB.Acquire(ctx, task, ttl)
	require.NoError(t, err)
	assert.False(t, ok, "replica B must not acquire active lease")

	// Even replica A itself must not steal its own unexpired active lease.
	_, ok, err = mgrA.Acquire(ctx, task, ttl)
	require.NoError(t, err)
	assert.False(t, ok, "same instance must not steal its own unexpired active lease")

	// Fencing check passes for A inside a transaction.
	require.NoError(t, conn.RunInTx(ctx, func(tx *db.Tx) error {
		return mgrA.VerifyFencing(ctx, tx, leaseA)
	}))

	// Advance 10s and renew: fencing token stays 1, expiry extends.
	clk.Advance(10 * time.Second)
	renewedA, err := mgrA.Renew(ctx, leaseA, ttl)
	require.NoError(t, err)
	assert.Equal(t, FencingToken(1), renewedA.FencingToken, "renew must preserve fencing token")
	assert.True(t, renewedA.ExpiresAt.After(leaseA.ExpiresAt))

	// Advance past expiry -> replica B takes over with strictly incremented token 2.
	clk.Advance(ttl + time.Second)
	leaseB, ok, err := mgrB.Acquire(ctx, task, ttl)
	require.NoError(t, err)
	require.True(t, ok, "replica B should take over expired lease")
	assert.Equal(t, idB, leaseB.OwnerID)
	assert.Equal(t, FencingToken(2), leaseB.FencingToken, "takeover must increment fencing token")

	// Stale owner A fails Renew, Release, and VerifyFencing with ErrLeaseLost.
	_, err = mgrA.Renew(ctx, renewedA, ttl)
	assert.ErrorIs(t, err, ErrLeaseLost)

	err = mgrA.Release(ctx, renewedA)
	assert.ErrorIs(t, err, ErrLeaseLost)

	err = conn.RunInTx(ctx, func(tx *db.Tx) error {
		return mgrA.VerifyFencing(ctx, tx, renewedA)
	})
	assert.ErrorIs(t, err, ErrLeaseLost)

	// Active owner B passes VerifyFencing and releases cleanly.
	require.NoError(t, conn.RunInTx(ctx, func(tx *db.Tx) error {
		return mgrB.VerifyFencing(ctx, tx, leaseB)
	}))
	require.NoError(t, mgrB.Release(ctx, leaseB))

	// After clean release, next acquisition still monotonically increments fencing token to 3.
	leaseA2, ok, err := mgrA.Acquire(ctx, task, ttl)
	require.NoError(t, err)
	require.True(t, ok, "replica A should immediately acquire released lease")
	assert.Equal(t, FencingToken(3), leaseA2.FencingToken, "fencing token must stay monotonic across clean release")
}

func TestAcquireAndRunCancelsBeforeExpiryWhenRenewalFails(t *testing.T) {
	ctx := context.Background()
	conn := openLeaseTestConn(t)

	mgrA, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)
	mgrB, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	const task = TaskName("singleton_reaper")
	const ttl = 300 * time.Millisecond

	workStarted := make(chan Lease, 1)
	var cancelledAt atomic.Int64

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgrA.AcquireAndRun(ctx, RunConfig{
			TaskName:      task,
			TTL:           ttl,
			RenewInterval: 60 * time.Millisecond,
			SafetyMargin:  60 * time.Millisecond,
		}, func(workCtx context.Context, lease Lease) error {
			workStarted <- lease
			<-workCtx.Done()
			cancelledAt.Store(time.Now().UTC().UnixNano())
			return workCtx.Err()
		})
	}()

	held := <-workStarted

	// Simulate lease loss in DB (e.g., fencing token bumped by takeover).
	require.NoError(t, conn.DB(nil).Model(&WorkerLease{}).
		Where("task_name = ?", string(task)).
		Updates(map[string]any{
			"owner_id":      string(mgrB.OwnerID()),
			"fencing_token": int64(held.FencingToken) + 1,
		}).Error)

	err = <-errCh
	assert.ErrorIs(t, err, ErrLeaseLost)

	cancelTime := time.Unix(0, cancelledAt.Load()).UTC()
	assert.True(t, cancelTime.Before(held.ExpiresAt),
		"worker context must be cancelled before lease expiry (%v < %v)", cancelTime, held.ExpiresAt)
}

func TestAcquireAndRunCancelsBeforeExpiryOnDBOutage(t *testing.T) {
	ctx := context.Background()
	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "outage_test.db")
	require.NoError(t, err)
	require.NoError(t, conn.AutoMigrate(&WorkerLease{}))

	mgr, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	workStarted := make(chan Lease, 1)
	var cancelledAt atomic.Int64

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.AcquireAndRun(ctx, RunConfig{
			TaskName:      TaskName("db_outage_task"),
			TTL:           240 * time.Millisecond,
			RenewInterval: 50 * time.Millisecond,
			SafetyMargin:  60 * time.Millisecond,
		}, func(workCtx context.Context, lease Lease) error {
			workStarted <- lease
			<-workCtx.Done()
			cancelledAt.Store(time.Now().UTC().UnixNano())
			return workCtx.Err()
		})
	}()

	held := <-workStarted
	// Simulate database outage while work is running.
	require.NoError(t, conn.Close())

	err = <-errCh
	assert.ErrorIs(t, err, ErrLeaseLost)

	cancelTime := time.Unix(0, cancelledAt.Load()).UTC()
	assert.True(t, cancelTime.Before(held.ExpiresAt),
		"worker context must cancel before expiry during DB outage (%v < %v)", cancelTime, held.ExpiresAt)
}

func TestRunWithLeaseCleanShutdownReleasesLease(t *testing.T) {
	conn := openLeaseTestConn(t)

	mgrA, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)
	mgrB, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	const task = TaskName("shutdown_release_task")

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})

	done := make(chan error, 1)
	go func() {
		done <- mgrA.RunWithLease(ctx, RunConfig{
			TaskName:      task,
			TTL:           5 * time.Second,
			RenewInterval: 50 * time.Millisecond,
		}, func(workCtx context.Context, _ Lease) error {
			close(started)
			<-workCtx.Done()
			return workCtx.Err()
		})
	}()

	<-started
	// Wait for at least one renewal cycle.
	time.Sleep(120 * time.Millisecond)

	cancel()
	err = <-done
	assert.ErrorIs(t, err, context.Canceled)

	// Because clean shutdown released the lease, replica B acquires immediately without waiting for TTL.
	leaseB, ok, err := mgrB.Acquire(context.Background(), task, 5*time.Second)
	require.NoError(t, err)
	assert.True(t, ok, "replica B should immediately acquire lease after replica A's clean shutdown")
	assert.Equal(t, FencingToken(2), leaseB.FencingToken)
}

func TestConcurrentAcquireGrantsSingleWinner(t *testing.T) {
	ctx := context.Background()
	conn := openLeaseTestConn(t)
	const task = TaskName("concurrent_task")

	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		mgr, err := NewManager(conn, NewInstanceID())
		require.NoError(t, err)
		wg.Add(1)
		go func(m *Manager) {
			defer wg.Done()
			_, ok, acqErr := m.Acquire(ctx, task, 10*time.Second)
			require.NoError(t, acqErr)
			if ok {
				winners.Add(1)
			}
		}(mgr)
	}
	wg.Wait()

	assert.Equal(t, int32(1), winners.Load(), "exactly one replica must acquire the lease")
}

func TestRunConfigRejectsInvalidRenewPlusSafetyMargin(t *testing.T) {
	conn := openLeaseTestConn(t)
	mgr, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	err = mgr.AcquireAndRun(context.Background(), RunConfig{
		TaskName:      "bad_config",
		TTL:           100 * time.Millisecond,
		RenewInterval: 60 * time.Millisecond,
		SafetyMargin:  50 * time.Millisecond,
	}, func(context.Context, Lease) error { return nil })
	require.ErrorContains(t, err, "renew interval plus safety margin must be less than TTL")
}

func TestClockSkewBetweenDBAndLocalHost(t *testing.T) {
	t.Run("DB clock 10 minutes behind local clock does not false-cancel", func(t *testing.T) {
		conn := openLeaseTestConn(t)
		mgr, err := NewManager(conn, NewInstanceID(), WithDBClock(func() time.Time {
			return time.Now().UTC().Add(-10 * time.Minute)
		}))
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var renewalsObserved atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- mgr.AcquireAndRun(ctx, RunConfig{
				TaskName:      "skew_behind_task",
				TTL:           300 * time.Millisecond,
				RenewInterval: 60 * time.Millisecond,
				SafetyMargin:  60 * time.Millisecond,
			}, func(workCtx context.Context, _ Lease) error {
				select {
				case <-workCtx.Done():
					return workCtx.Err()
				case <-time.After(180 * time.Millisecond):
					renewalsObserved.Add(1)
					return nil
				}
			})
		}()

		err = <-errCh
		require.NoError(t, err, "worker must stay healthy and renew even when DB clock lags host clock by 10m")
		assert.Equal(t, int32(1), renewalsObserved.Load())
	})

	t.Run("DB clock 10 minutes ahead of local clock still cancels before real TTL expiry on outage", func(t *testing.T) {
		conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "skew_ahead.db")
		require.NoError(t, err)
		require.NoError(t, conn.AutoMigrate(&WorkerLease{}))

		mgr, err := NewManager(conn, NewInstanceID(), WithDBClock(func() time.Time {
			return time.Now().UTC().Add(10 * time.Minute)
		}))
		require.NoError(t, err)

		const ttl = 240 * time.Millisecond
		started := make(chan time.Time, 1)
		var cancelledAt atomic.Int64

		errCh := make(chan error, 1)
		go func() {
			errCh <- mgr.AcquireAndRun(context.Background(), RunConfig{
				TaskName:      "skew_ahead_task",
				TTL:           ttl,
				RenewInterval: 50 * time.Millisecond,
				SafetyMargin:  60 * time.Millisecond,
			}, func(workCtx context.Context, _ Lease) error {
				started <- time.Now()
				<-workCtx.Done()
				cancelledAt.Store(time.Now().UnixNano())
				return workCtx.Err()
			})
		}()

		startAt := <-started
		require.NoError(t, conn.Close())

		err = <-errCh
		assert.ErrorIs(t, err, ErrLeaseLost)
		elapsed := time.Unix(0, cancelledAt.Load()).Sub(startAt)
		assert.Less(t, elapsed, ttl, "worker must cancel before real TTL expiry even when DB clock is 10m ahead")
	})
}

func TestRunWithLeaseRetriesTransientDBAcquireErrors(t *testing.T) {
	conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "retry_acquire.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// Intentionally omit WorkerLease table initially so Acquire fails with a DB error,
	// then create the table while RunWithLease is retrying to simulate DB recovery.
	mgr, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = conn.AutoMigrate(&WorkerLease{})
	}()

	ran := make(chan struct{})
	err = mgr.RunWithLease(ctx, RunConfig{
		TaskName:      "transient_retry_task",
		TTL:           time.Second,
		RenewInterval: 100 * time.Millisecond,
		RetryInterval: 25 * time.Millisecond,
	}, func(_ context.Context, _ Lease) error {
		close(ran)
		return nil
	})
	require.NoError(t, err, "RunWithLease must recover from transient Acquire DB errors")
	<-ran
}

func TestAcquireAndRunCleansUpRenewerOnWorkPanic(t *testing.T) {
	conn := openLeaseTestConn(t)
	mgr, err := NewManager(conn, NewInstanceID())
	require.NoError(t, err)

	assert.PanicsWithValue(t, "worker boom", func() {
		_ = mgr.AcquireAndRun(context.Background(), RunConfig{
			TaskName:      "panic_task",
			TTL:           time.Second,
			RenewInterval: 50 * time.Millisecond,
		}, func(context.Context, Lease) error {
			panic("worker boom")
		})
	})
}

type recordingObserver struct {
	acquired       atomic.Int32
	renewed        atomic.Int32
	renewFailed    atomic.Int32
	leaseLost      atomic.Int32
	released       atomic.Int32
	fencingRejects atomic.Int32
}

func (o *recordingObserver) OnAcquired(context.Context, Lease)              { o.acquired.Add(1) }
func (o *recordingObserver) OnRenewed(context.Context, Lease)               { o.renewed.Add(1) }
func (o *recordingObserver) OnRenewFailed(context.Context, TaskName, error) { o.renewFailed.Add(1) }
func (o *recordingObserver) OnLeaseLost(context.Context, Lease)             { o.leaseLost.Add(1) }
func (o *recordingObserver) OnReleased(context.Context, Lease)              { o.released.Add(1) }
func (o *recordingObserver) OnFencingRejected(context.Context, Lease)       { o.fencingRejects.Add(1) }

func TestManagerObserverReceivesLifecycleCallbacks(t *testing.T) {
	ctx := context.Background()
	conn := openLeaseTestConn(t)
	obs := &recordingObserver{}

	mgr, err := NewManager(conn, NewInstanceID(), WithObserver(obs))
	require.NoError(t, err)

	held, ok, err := mgr.Acquire(ctx, TaskName("obs_task"), 5*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, int32(1), obs.acquired.Load())

	renewed, err := mgr.Renew(ctx, held, 5*time.Second)
	require.NoError(t, err)
	assert.Equal(t, int32(1), obs.renewed.Load())

	require.NoError(t, mgr.Release(ctx, renewed))
	assert.Equal(t, int32(1), obs.released.Load())

	// Renewing and verifying fencing on a released lease must fire failure/rejection callbacks.
	_, err = mgr.Renew(ctx, renewed, 5*time.Second)
	assert.ErrorIs(t, err, ErrLeaseLost)
	assert.Equal(t, int32(1), obs.renewFailed.Load())

	err = mgr.VerifyFencing(ctx, nil, renewed)
	assert.ErrorIs(t, err, ErrLeaseLost)
	assert.Equal(t, int32(1), obs.fencingRejects.Load())
}

func TestVerifyFencingRejectsExpiredLeaseBeforeTakeoverAndWrongOwner(t *testing.T) {
	ctx := context.Background()
	conn := openLeaseTestConn(t)
	clk := newManualClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	obsA := &recordingObserver{}
	obsB := &recordingObserver{}
	mgrA, err := NewManager(conn, NewInstanceID(), WithClock(clk.Now), WithObserver(obsA))
	require.NoError(t, err)
	mgrB, err := NewManager(conn, NewInstanceID(), WithClock(clk.Now), WithObserver(obsB))
	require.NoError(t, err)

	heldA, ok, err := mgrA.Acquire(ctx, TaskName("fence_expiry_task"), 30*time.Second)
	require.NoError(t, err)
	require.True(t, ok)

	// Passing A's active lease to manager B must fail because OwnerID != mgrB.ownerID.
	err = conn.RunInTx(ctx, func(tx *db.Tx) error {
		return mgrB.VerifyFencing(ctx, tx, heldA)
	})
	assert.ErrorIs(t, err, ErrLeaseLost)
	assert.Equal(t, int32(1), obsB.fencingRejects.Load())

	// Advance past TTL with NO new leader acquiring the lease: VerifyFencing must still reject.
	clk.Advance(31 * time.Second)
	err = conn.RunInTx(ctx, func(tx *db.Tx) error {
		return mgrA.VerifyFencing(ctx, tx, heldA)
	})
	assert.ErrorIs(t, err, ErrLeaseLost)
	assert.Equal(t, int32(1), obsA.fencingRejects.Load())
}

func TestRenewCanceledContextDoesNotRecordRenewFailure(t *testing.T) {
	conn := openLeaseTestConn(t)
	obs := &recordingObserver{}
	mgr, err := NewManager(conn, NewInstanceID(), WithObserver(obs))
	require.NoError(t, err)

	held, ok, err := mgr.Acquire(context.Background(), TaskName("cancel_renew_task"), 5*time.Second)
	require.NoError(t, err)
	require.True(t, ok)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = mgr.Renew(canceledCtx, held, 5*time.Second)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), obs.renewFailed.Load(), "clean context cancellation must not inflate renew failure metrics")
}
