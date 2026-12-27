package worker

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness"
	peerlivenesscontroller "github.com/netbirdio/netbird/management/internals/controllers/peerliveness/controller"
	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	mgmtserver "github.com/netbirdio/netbird/management/server"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

type fencedAuditRow struct {
	ID      uint   `gorm:"primaryKey;autoIncrement"`
	OwnerID string `gorm:"not null"`
	Token   int64  `gorm:"not null"`
	Note    string `gorm:"not null"`
}

func openWorkerTestConn(t *testing.T) *db.Conn {
	t.Helper()
	conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "ha_worker_test.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.AutoMigrate(&lease.WorkerLease{}, &fencedAuditRow{}))
	return conn
}

func newTestLeaseManager(t *testing.T, conn *db.Conn, metrics *Metrics) *lease.Manager {
	t.Helper()
	var opts []lease.Option
	if metrics != nil {
		opts = append(opts, lease.WithObserver(metrics))
	}
	mgr, err := lease.NewManager(conn, lease.NewInstanceID(), opts...)
	require.NoError(t, err)
	return mgr
}

func TestInventoryCompletenessAndTaskNames(t *testing.T) {
	entries := Inventory()
	require.NotEmpty(t, entries)

	seenTasks := make(map[lease.TaskName]bool)
	categoryCounts := make(map[Category]int)

	for _, e := range entries {
		assert.NotEmpty(t, e.Service)
		assert.NotEmpty(t, e.Name)
		assert.NotEmpty(t, e.Location)
		assert.NotEmpty(t, e.Rationale)
		categoryCounts[e.Category]++

		if e.Category == CategorySingletonLease {
			require.NotEmpty(t, e.TaskName, "singleton entry %s must define TaskName", e.Name)
			assert.LessOrEqual(t, len(e.TaskName), 255)
			assert.False(t, seenTasks[e.TaskName], "duplicate singleton TaskName %s", e.TaskName)
			seenTasks[e.TaskName] = true
		}
	}

	assert.GreaterOrEqual(t, categoryCounts[CategorySingletonLease], 10)
	assert.True(t, seenTasks[TaskEDRSync], "inventory must include TaskEDRSync")
	assert.True(t, seenTasks[TaskIdpPullSync], "inventory must include TaskIdpPullSync")
	assert.True(t, seenTasks[TaskTrafficFlowRetentionCleanup], "inventory must include TaskTrafficFlowRetentionCleanup")
	assert.GreaterOrEqual(t, categoryCounts[CategoryKeyedOrIdempotent], 3)
	assert.GreaterOrEqual(t, categoryCounts[CategoryEveryReplica], 10)
}

func TestSingletonWorkerContentionOnlyOneRunsSideEffects(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)

	metricsA, err := NewMetrics(noop.NewMeterProvider().Meter("testA"))
	require.NoError(t, err)
	metricsB, err := NewMetrics(noop.NewMeterProvider().Meter("testB"))
	require.NoError(t, err)

	mgrA := newTestLeaseManager(t, conn, metricsA)
	mgrB := newTestLeaseManager(t, conn, metricsB)

	var concurrent atomic.Int32
	var maxConcurrent atomic.Int32
	var ticksA atomic.Int32
	var ticksB atomic.Int32

	cfg := SingletonConfig{
		TaskName:      TaskDomainValidationCleanup,
		TTL:           400 * time.Millisecond,
		RenewInterval: 80 * time.Millisecond,
		RetryInterval: 40 * time.Millisecond,
		SafetyMargin:  60 * time.Millisecond,
	}

	makeTick := func(counter *atomic.Int32) func(context.Context, lease.Lease) error {
		return func(workCtx context.Context, held lease.Lease) error {
			cur := concurrent.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer concurrent.Add(-1)

			counter.Add(1)
			return RunFencedTx(workCtx, conn, mgrForOwner(held.OwnerID, mgrA, mgrB), held, func(tx *db.Tx) error {
				return conn.DB(tx).Create(&fencedAuditRow{
					OwnerID: string(held.OwnerID),
					Token:   int64(held.FencingToken),
					Note:    "tick",
				}).Error
			})
		}
	}

	cfgA := cfg
	cfgA.Metrics = metricsA
	wA, err := NewPeriodicSingleton(mgrA, cfgA, 25*time.Millisecond, true, makeTick(&ticksA))
	require.NoError(t, err)

	cfgB := cfg
	cfgB.Metrics = metricsB
	wB, err := NewPeriodicSingleton(mgrB, cfgB, 25*time.Millisecond, true, makeTick(&ticksB))
	require.NoError(t, err)

	require.NoError(t, wA.Start(ctx))
	require.NoError(t, wB.Start(ctx))
	t.Cleanup(func() {
		wA.Stop()
		wB.Stop()
	})

	require.Eventually(t, func() bool {
		return ticksA.Load()+ticksB.Load() >= 4
	}, 3*time.Second, 15*time.Millisecond)

	assert.Equal(t, int32(1), maxConcurrent.Load(), "at most one replica may execute singleton side effects")
	assert.True(t, wA.IsLeader() != wB.IsLeader(), "exactly one replica must be leader")

	// Exactly one replica performed all ticks while holding the lease.
	assert.True(t, (ticksA.Load() > 0 && ticksB.Load() == 0) || (ticksB.Load() > 0 && ticksA.Load() == 0),
		"only the single lease holder must run side effects (ticksA=%d, ticksB=%d)", ticksA.Load(), ticksB.Load())

	totalActive := metricsA.Stats().ActiveLeasedWorkers + metricsB.Stats().ActiveLeasedWorkers
	assert.Equal(t, int64(1), totalActive, "active leased worker gauge across pool must equal 1")

	wA.Stop()
	wB.Stop()
	assert.Equal(t, int64(0), metricsA.Stats().ActiveLeasedWorkers)
	assert.Equal(t, int64(0), metricsB.Stats().ActiveLeasedWorkers)
}

func mgrForOwner(owner lease.InstanceID, a, b *lease.Manager) *lease.Manager {
	if owner == a.OwnerID() {
		return a
	}
	return b
}

func TestSingletonWorkerCleanShutdownImmediateFailover(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)

	mgrA := newTestLeaseManager(t, conn, nil)
	mgrB := newTestLeaseManager(t, conn, nil)

	// Use a long TTL (15s) to prove replica B takes over immediately on replica A's
	// clean shutdown rather than waiting for TTL expiry.
	cfg := SingletonConfig{
		TaskName:      TaskExposeReaper,
		TTL:           15 * time.Second,
		RenewInterval: 200 * time.Millisecond,
		RetryInterval: 30 * time.Millisecond,
		SafetyMargin:  100 * time.Millisecond,
	}

	leaseACh := make(chan lease.Lease, 1)
	wA, err := NewSingletonWorker(mgrA, cfg, func(workCtx context.Context, held lease.Lease) error {
		select {
		case leaseACh <- held:
		default:
		}
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)

	leaseBCh := make(chan lease.Lease, 1)
	wB, err := NewSingletonWorker(mgrB, cfg, func(workCtx context.Context, held lease.Lease) error {
		select {
		case leaseBCh <- held:
		default:
		}
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)

	require.NoError(t, wA.Start(ctx))
	heldA := <-leaseACh
	assert.Equal(t, lease.FencingToken(1), heldA.FencingToken)

	require.NoError(t, wB.Start(ctx))
	t.Cleanup(func() {
		wA.Stop()
		wB.Stop()
	})

	startShutdown := time.Now()
	wA.Stop()

	select {
	case heldB := <-leaseBCh:
		assert.Equal(t, mgrB.OwnerID(), heldB.OwnerID)
		assert.Equal(t, lease.FencingToken(2), heldB.FencingToken, "takeover after release must increment fencing token")
		assert.Less(t, time.Since(startShutdown), 2*time.Second, "standby must acquire released lease without waiting for 15s TTL")
	case <-time.After(3 * time.Second):
		t.Fatal("standby replica did not acquire lease after clean shutdown")
	}
}

func TestSingletonWorkerLeaseLossCancelsBeforeExpiryAndFencesStaleLeader(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)

	metricsA, err := NewMetrics(noop.NewMeterProvider().Meter("leaderA"))
	require.NoError(t, err)
	metricsB, err := NewMetrics(noop.NewMeterProvider().Meter("standbyB"))
	require.NoError(t, err)

	mgrA := newTestLeaseManager(t, conn, metricsA)
	mgrB := newTestLeaseManager(t, conn, metricsB)

	const task = TaskAccessLogCleanup
	const ttl = 300 * time.Millisecond

	leaderAStarted := make(chan lease.Lease, 1)
	leaderACancelled := make(chan time.Time, 1)

	wA, err := NewSingletonWorker(mgrA, SingletonConfig{
		TaskName:      task,
		TTL:           ttl,
		RenewInterval: 50 * time.Millisecond,
		RetryInterval: 50 * time.Millisecond,
		SafetyMargin:  60 * time.Millisecond,
		Metrics:       metricsA,
	}, func(workCtx context.Context, held lease.Lease) error {
		select {
		case leaderAStarted <- held:
		default:
		}
		<-workCtx.Done()
		select {
		case leaderACancelled <- time.Now().UTC():
		default:
		}
		return workCtx.Err()
	})
	require.NoError(t, err)

	require.NoError(t, wA.Start(ctx))
	t.Cleanup(wA.Stop)

	staleLease := <-leaderAStarted
	assert.Equal(t, lease.FencingToken(1), staleLease.FencingToken)

	// Force lease takeover in DB (simulating leader A paused past expiry and replica B taking over).
	require.NoError(t, conn.DB(nil).Model(&lease.WorkerLease{}).
		Where("task_name = ?", string(task)).
		Updates(map[string]any{
			"owner_id":      "",
			"expires_at":    time.Unix(0, 0).UTC(),
			"fencing_token": int64(staleLease.FencingToken),
		}).Error)

	// Standby B acquires with strictly incremented fencing token 2.
	leaseB, acquired, err := mgrB.Acquire(ctx, task, 5*time.Second)
	require.NoError(t, err)
	require.True(t, acquired)
	assert.Equal(t, lease.FencingToken(2), leaseB.FencingToken)

	// Leader A's renewal detects loss and cancels workCtx strictly before its original expiry.
	select {
	case cancelledAt := <-leaderACancelled:
		assert.True(t, cancelledAt.Before(staleLease.ExpiresAt),
			"leader context must cancel strictly before lease expiry (%v < %v)", cancelledAt, staleLease.ExpiresAt)
	case <-time.After(2 * time.Second):
		t.Fatal("leader A context was not cancelled after lease loss")
	}

	// Stale leader A attempts a fenced write using its old lease: MUST fail with ErrLeaseLost and write zero rows.
	staleWriteCalled := false
	err = RunFencedTx(ctx, conn, mgrA, staleLease, func(tx *db.Tx) error {
		staleWriteCalled = true
		return conn.DB(tx).Create(&fencedAuditRow{
			OwnerID: string(staleLease.OwnerID),
			Token:   int64(staleLease.FencingToken),
			Note:    "stale-must-not-commit",
		}).Error
	})
	assert.ErrorIs(t, err, lease.ErrLeaseLost, "stale owner fenced write must be rejected")
	assert.False(t, staleWriteCalled, "fenced write callback must not run after fencing fails")

	// New leader B succeeds with its incremented fencing token.
	require.NoError(t, RunFencedTx(ctx, conn, mgrB, leaseB, func(tx *db.Tx) error {
		return conn.DB(tx).Create(&fencedAuditRow{
			OwnerID: string(leaseB.OwnerID),
			Token:   int64(leaseB.FencingToken),
			Note:    "active-leader-commit",
		}).Error
	}))

	var rows []fencedAuditRow
	require.NoError(t, conn.DB(nil).Find(&rows).Error)
	require.Len(t, rows, 1)
	assert.Equal(t, string(mgrB.OwnerID()), rows[0].OwnerID)
	assert.Equal(t, int64(2), rows[0].Token)

	statsA := metricsA.Stats()
	assert.GreaterOrEqual(t, statsA.LeaseAcquisitions, int64(1))
	assert.GreaterOrEqual(t, statsA.LeaseRenewalFailures, int64(1))
	assert.GreaterOrEqual(t, statsA.LeadershipLosses, int64(1))
	assert.GreaterOrEqual(t, statsA.FencedWritesRejected, int64(1))
}

func TestPeerLivenessHeartbeatLapseDoesNotRotateHAInstanceIDOrDropWorkerLease(t *testing.T) {
	conn := openWorkerTestConn(t)

	// Stable HA process identity used by the lease manager and singleton worker.
	stableHAID := lease.NewInstanceID()
	metrics, err := NewMetrics(noop.NewMeterProvider().Meter("liveness_isolation"))
	require.NoError(t, err)
	mgr, err := lease.NewManager(conn, stableHAID, lease.WithObserver(metrics))
	require.NoError(t, err)

	// Start a real singleton worker holding a PostgreSQL lease under stableHAID.
	acquiredCh := make(chan lease.Lease, 1)
	w, err := NewSingletonWorker(mgr, SingletonConfig{
		TaskName:      TaskAgentNetworkAccessLogCleanup,
		TTL:           600 * time.Millisecond,
		RenewInterval: 80 * time.Millisecond,
		SafetyMargin:  60 * time.Millisecond,
		Metrics:       metrics,
	}, func(workCtx context.Context, held lease.Lease) error {
		select {
		case acquiredCh <- held:
		default:
		}
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)
	require.NoError(t, w.Start(context.Background()))
	t.Cleanup(w.Stop)

	initialLease := <-acquiredCh
	assert.Equal(t, stableHAID, initialLease.OwnerID)
	assert.Equal(t, lease.FencingToken(1), initialLease.FencingToken)

	// Exercise real peerliveness.Controller heartbeat lapse + re-registration in a
	// synctest bubble so we rotate peerliveness.InstanceID() deterministically.
	var rotatedIDs []string
	synctest.Test(t, func(t *testing.T) {
		mockStore := peerliveness.NewMockStore(gomock.NewController(t))
		mockStore.EXPECT().RegisterInstance(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).Times(2)
		mockStore.EXPECT().ListStaleInstances(gomock.Any()).Return(nil, nil).AnyTimes()
		// First heartbeat reports instance row missing (heartbeat lapsed) -> triggers reRegister!
		mockStore.EXPECT().HeartbeatInstance(gomock.Any(), gomock.Any()).Return(false, nil).Times(1)
		mockStore.EXPECT().ReRegisterPeers(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, _ string, _ []types.PeerSession) error { return nil },
		).AnyTimes()

		liveness := peerlivenesscontroller.NewController(mockStore)
		liveness.SetOnInstanceIDChange(func(newID string) {
			rotatedIDs = append(rotatedIDs, newID)
		})
		require.NoError(t, liveness.Start(context.Background()))
		firstEpoch := liveness.InstanceID()

		time.Sleep(nbpeer.InstanceHeartbeatInterval + time.Second)
		synctest.Wait()

		secondEpoch := liveness.InstanceID()
		assert.NotEqual(t, firstEpoch, secondEpoch, "peer-liveness epoch must rotate after heartbeat lapse")
		assert.Len(t, rotatedIDs, 2)

		mockStore.EXPECT().ReleaseInstance(gomock.Any(), secondEpoch).Return(nil)
		require.NoError(t, liveness.Release(context.Background()))
	})

	// Wait across at least two lease renewal intervals after the peer-liveness rotation.
	time.Sleep(200 * time.Millisecond)

	// Verify stableHAID, lease ownership, and fencing token are completely unaffected.
	assert.Equal(t, stableHAID, mgr.OwnerID(), "haInstanceID must never rotate on peer-liveness re-registration")
	require.True(t, w.IsLeader(), "worker must retain leadership across peer-liveness epoch rotation")

	current, ok := w.CurrentLease()
	require.True(t, ok)
	assert.Equal(t, stableHAID, current.OwnerID)
	assert.Equal(t, initialLease.FencingToken, current.FencingToken, "fencing token must not change across peer-liveness rotation")
	assert.Equal(t, int64(0), metrics.Stats().LeadershipLosses, "no leadership loss may occur from peer-liveness rotation")
	assert.GreaterOrEqual(t, metrics.Stats().LeaseRenewals, int64(1), "lease renewal must continue independently of peer liveness")
}

func TestRegistryLifecycleAndRollback(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgr := newTestLeaseManager(t, conn, nil)

	reg, err := NewRegistry(mgr, nil)
	require.NoError(t, err)

	ran1 := make(chan struct{}, 1)
	ran2 := make(chan struct{}, 1)

	_, err = reg.Register(SingletonConfig{
		TaskName:      TaskStaleProxyCleanup,
		TTL:           2 * time.Second,
		RenewInterval: 200 * time.Millisecond,
	}, func(workCtx context.Context, _ lease.Lease) error {
		select {
		case ran1 <- struct{}{}:
		default:
		}
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)

	// Duplicate task registration must be rejected.
	_, err = reg.Register(SingletonConfig{TaskName: TaskStaleProxyCleanup}, func(context.Context, lease.Lease) error {
		return nil
	})
	require.ErrorContains(t, err, "duplicate")

	_, err = reg.RegisterPeriodic(SingletonConfig{
		TaskName:      TaskPeerJobReaper,
		TTL:           2 * time.Second,
		RenewInterval: 200 * time.Millisecond,
	}, 20*time.Millisecond, true, func(context.Context, lease.Lease) error {
		select {
		case ran2 <- struct{}{}:
		default:
		}
		return nil
	})
	require.NoError(t, err)

	require.Len(t, reg.Workers(), 2)
	require.NoError(t, reg.StartAll(ctx))
	// StartAll is idempotent.
	require.NoError(t, reg.StartAll(ctx))

	<-ran1
	<-ran2

	// StopAll is idempotent and releases all leases.
	reg.StopAll()
	reg.StopAll()

	// Starting or registering after StopAll must fail with ErrWorkerStopped.
	assert.ErrorIs(t, reg.StartAll(ctx), ErrWorkerStopped)
	_, err = reg.Register(SingletonConfig{TaskName: TaskSelfHostedMetrics}, func(context.Context, lease.Lease) error { return nil })
	assert.ErrorIs(t, err, ErrWorkerStopped)

	// Verify another replica can immediately acquire both released leases.
	mgrOther := newTestLeaseManager(t, conn, nil)
	for _, task := range []lease.TaskName{TaskStaleProxyCleanup, TaskPeerJobReaper} {
		_, ok, acqErr := mgrOther.Acquire(ctx, task, time.Second)
		require.NoError(t, acqErr)
		assert.True(t, ok, "lease %s must be immediately acquirable after StopAll", task)
	}
}

func TestKeyedTaskNameAndKeyedExecutor(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgrA := newTestLeaseManager(t, conn, nil)
	mgrB := newTestLeaseManager(t, conn, nil)

	nameShort, err := KeyedTaskName(KeyedNamespacePeerLoginExpiry, "acc-123")
	require.NoError(t, err)
	assert.Equal(t, lease.TaskName("peer_login_expiry:acc-123"), nameShort)

	// Long keys are hashed deterministically to stay under varchar(255).
	longKey := string(make([]byte, 300))
	nameLong1, err := KeyedTaskName(KeyedNamespacePeerLoginExpiry, longKey)
	require.NoError(t, err)
	nameLong2, err := KeyedTaskName(KeyedNamespacePeerLoginExpiry, longKey)
	require.NoError(t, err)
	assert.Equal(t, nameLong1, nameLong2)
	assert.LessOrEqual(t, len(nameLong1), 255)

	_, err = KeyedTaskName("", "acc-1")
	require.Error(t, err)
	_, err = KeyedTaskName("bad space", "acc-1")
	require.Error(t, err)
	_, err = KeyedTaskName("ns", "")
	require.Error(t, err)

	execA, err := NewKeyedExecutor(mgrA, nil)
	require.NoError(t, err)
	execB, err := NewKeyedExecutor(mgrB, nil)
	require.NoError(t, err)

	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	doneA := make(chan error, 1)

	go func() {
		ran, runErr := execA.RunOnce(ctx, KeyedNamespacePeerLoginExpiry, "acc-shared", 5*time.Second, func(workCtx context.Context, held lease.Lease) error {
			assert.Equal(t, lease.FencingToken(1), held.FencingToken)
			close(enteredA)
			select {
			case <-releaseA:
				return nil
			case <-workCtx.Done():
				return workCtx.Err()
			}
		})
		if runErr == nil && !ran {
			runErr = errors.New("expected execA to run")
		}
		doneA <- runErr
	}()

	<-enteredA

	// Same key on replica B is skipped (not acquired).
	ranSameKey, err := execB.RunOnce(ctx, KeyedNamespacePeerLoginExpiry, "acc-shared", 5*time.Second, func(context.Context, lease.Lease) error {
		t.Error("replica B must not execute callback for already-leased key")
		return nil
	})
	require.NoError(t, err)
	assert.False(t, ranSameKey)

	// Different key on replica B executes concurrently without waiting.
	ranOtherKey, err := execB.RunOnce(ctx, KeyedNamespacePeerLoginExpiry, "acc-other", 5*time.Second, func(context.Context, lease.Lease) error {
		return nil
	})
	require.NoError(t, err)
	assert.True(t, ranOtherKey)

	close(releaseA)
	require.NoError(t, <-doneA)

	// After execA completes and releases its keyed lease, replica B can run the same key.
	ranAfterRelease, err := execB.RunOnce(ctx, KeyedNamespacePeerLoginExpiry, "acc-shared", 5*time.Second, func(_ context.Context, held lease.Lease) error {
		assert.Equal(t, lease.FencingToken(2), held.FencingToken)
		return nil
	})
	require.NoError(t, err)
	assert.True(t, ranAfterRelease)
}

func TestLeasedSchedulerMutualExclusionAndCleanStop(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgrA := newTestLeaseManager(t, conn, nil)
	mgrB := newTestLeaseManager(t, conn, nil)

	schedA, err := NewLeasedScheduler(mgmtserver.NewDefaultScheduler(), mgrA, LeasedSchedulerConfig{
		Namespace:               KeyedNamespacePeerInactivityExpiry,
		TTL:                     2 * time.Second,
		RenewInterval:           200 * time.Millisecond,
		ContentionRetryInterval: 30 * time.Millisecond,
	})
	require.NoError(t, err)

	schedB, err := NewLeasedScheduler(mgmtserver.NewDefaultScheduler(), mgrB, LeasedSchedulerConfig{
		Namespace:               KeyedNamespacePeerInactivityExpiry,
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
	var executions atomic.Int32
	var mu sync.Mutex
	var owners []string

	makeJob := func(name string) func() (time.Duration, bool) {
		return func() (time.Duration, bool) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(60 * time.Millisecond)
			active.Add(-1)

			mu.Lock()
			owners = append(owners, name)
			mu.Unlock()
			executions.Add(1)
			return 0, false
		}
	}

	schedA.Schedule(ctx, 10*time.Millisecond, "acct-1", makeJob("A"))
	schedB.Schedule(ctx, 10*time.Millisecond, "acct-1", makeJob("B"))

	require.Eventually(t, func() bool {
		return executions.Load() == 2
	}, 3*time.Second, 15*time.Millisecond)

	assert.Equal(t, int32(1), maxActive.Load(), "same account key must never run concurrently across replicas")

	// Standalone DefaultScheduler remains completely independent (no lease DB).
	standalone := mgmtserver.NewDefaultScheduler()
	standaloneRan := make(chan struct{})
	standalone.Schedule(ctx, 5*time.Millisecond, "acct-standalone", func() (time.Duration, bool) {
		close(standaloneRan)
		return 0, false
	})
	<-standaloneRan
	standalone.CancelAll(ctx)

	// Stop is idempotent and waits for in-flight work.
	schedA.Stop(ctx)
	schedA.Stop(ctx)
	schedB.Stop(ctx)
}

func TestRegistryRejectsRegisterAfterStartAll(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgr := newTestLeaseManager(t, conn, nil)

	reg, err := NewRegistry(mgr, nil)
	require.NoError(t, err)

	_, err = reg.Register(SingletonConfig{TaskName: TaskStaleProxyCleanup}, func(workCtx context.Context, _ lease.Lease) error {
		<-workCtx.Done()
		return workCtx.Err()
	})
	require.NoError(t, err)
	require.NoError(t, reg.StartAll(ctx))
	t.Cleanup(reg.StopAll)

	_, err = reg.Register(SingletonConfig{TaskName: TaskPeerJobReaper}, func(context.Context, lease.Lease) error { return nil })
	assert.ErrorIs(t, err, ErrRegistryStarted)

	_, err = reg.RegisterPeriodic(SingletonConfig{TaskName: TaskSelfHostedMetrics}, time.Second, false, func(context.Context, lease.Lease) error { return nil })
	assert.ErrorIs(t, err, ErrRegistryStarted)
}

func TestRunFencedTxRejectsExpiredLeaseBeforeTakeoverAndWrongOwner(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	metricsA, err := NewMetrics(noop.NewMeterProvider().Meter("fencedA"))
	require.NoError(t, err)
	metricsB, err := NewMetrics(noop.NewMeterProvider().Meter("fencedB"))
	require.NoError(t, err)

	mgrA, err := lease.NewManager(conn, lease.NewInstanceID(), lease.WithClock(clock), lease.WithObserver(metricsA))
	require.NoError(t, err)
	mgrB, err := lease.NewManager(conn, lease.NewInstanceID(), lease.WithClock(clock), lease.WithObserver(metricsB))
	require.NoError(t, err)

	heldA, ok, err := mgrA.Acquire(ctx, TaskDomainValidationCleanup, 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)

	// Wrong manager owner must be rejected before running callback.
	called := false
	err = RunFencedTx(ctx, conn, mgrB, heldA, func(*db.Tx) error {
		called = true
		return nil
	})
	assert.ErrorIs(t, err, lease.ErrLeaseLost)
	assert.False(t, called)
	assert.Equal(t, int64(1), metricsB.Stats().FencedWritesRejected)

	// Expire A's lease without any standby acquiring it: RunFencedTx must reject.
	advance(11 * time.Second)
	err = RunFencedTx(ctx, conn, mgrA, heldA, func(*db.Tx) error {
		called = true
		return nil
	})
	assert.ErrorIs(t, err, lease.ErrLeaseLost)
	assert.False(t, called)
	assert.Equal(t, int64(1), metricsA.Stats().FencedWritesRejected)
}

func TestConcurrentStopAndStopAllWaitForTeardown(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgr := newTestLeaseManager(t, conn, nil)

	t.Run("SingletonWorker concurrent Stop callers wait for exit", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var exited atomic.Bool

		w, err := NewSingletonWorker(mgr, SingletonConfig{
			TaskName:      TaskExposeReaper,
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
		require.NoError(t, w.Start(ctx))
		<-started

		stop1Done := make(chan struct{})
		stop2Done := make(chan struct{})
		go func() { w.Stop(); close(stop1Done) }()
		go func() { w.Stop(); close(stop2Done) }()

		// Neither caller may return while worker teardown is still in flight.
		select {
		case <-stop1Done:
			t.Fatal("first Stop returned before worker exited")
		case <-stop2Done:
			t.Fatal("concurrent Stop returned before worker exited")
		case <-time.After(60 * time.Millisecond):
		}

		close(release)
		<-stop1Done
		<-stop2Done
		assert.True(t, exited.Load())
	})

	t.Run("Registry concurrent StopAll callers wait for all workers", func(t *testing.T) {
		reg, err := NewRegistry(mgr, nil)
		require.NoError(t, err)

		started := make(chan struct{})
		release := make(chan struct{})
		var exited atomic.Bool

		_, err = reg.Register(SingletonConfig{
			TaskName:      TaskAccessLogCleanup,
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
		require.NoError(t, reg.StartAll(ctx))
		<-started

		stop1Done := make(chan struct{})
		stop2Done := make(chan struct{})
		go func() { reg.StopAll(); close(stop1Done) }()
		go func() { reg.StopAll(); close(stop2Done) }()

		select {
		case <-stop1Done:
			t.Fatal("first StopAll returned before worker exited")
		case <-stop2Done:
			t.Fatal("concurrent StopAll returned before worker exited")
		case <-time.After(60 * time.Millisecond):
		}

		close(release)
		<-stop1Done
		<-stop2Done
		assert.True(t, exited.Load())
	})
}

func TestLeasedSchedulerScheduleRacingStopDoesNotLeak(t *testing.T) {
	ctx := context.Background()
	conn := openWorkerTestConn(t)
	mgr := newTestLeaseManager(t, conn, nil)

	inner := mgmtserver.NewDefaultScheduler()
	sched, err := NewLeasedScheduler(inner, mgr, LeasedSchedulerConfig{
		Namespace:               KeyedNamespacePeerLoginExpiry,
		TTL:                     2 * time.Second,
		RenewInterval:           200 * time.Millisecond,
		ContentionRetryInterval: 20 * time.Millisecond,
	})
	require.NoError(t, err)

	// Hammer Schedule concurrently with two concurrent Stop calls.
	var wg sync.WaitGroup
	var ranAfterStop atomic.Int32
	var stopped atomic.Bool

	for i := range 20 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "acct-race-" + string(rune('a'+idx))
			sched.Schedule(ctx, 5*time.Millisecond, id, func() (time.Duration, bool) {
				if stopped.Load() {
					ranAfterStop.Add(1)
				}
				return 5 * time.Millisecond, true
			})
		}(i)
	}

	var stopWg sync.WaitGroup
	for range 2 {
		stopWg.Add(1)
		go func() {
			defer stopWg.Done()
			sched.Stop(ctx)
		}()
	}

	wg.Wait()
	stopWg.Wait()
	stopped.Store(true)

	// No timer may remain running in inner after Stop completes.
	for i := range 20 {
		id := "acct-race-" + string(rune('a'+i))
		assert.False(t, inner.IsSchedulerRunning(id), "timer %s leaked after Stop", id)
	}
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, int32(0), ranAfterStop.Load(), "no scheduled callback may run after Stop returns")
}
