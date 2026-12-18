package jobs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/job"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

type stubLiveness struct {
	mu sync.RWMutex
	id string
}

func (l *stubLiveness) InstanceID() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.id
}

func (l *stubLiveness) Set(id string) {
	l.mu.Lock()
	l.id = id
	l.mu.Unlock()
}

type fakeSub struct {
	bus     *fakeJobBus
	subject string
	id      uint64
	active  atomic.Bool
}

func (s *fakeSub) Unsubscribe() error {
	if !s.active.Swap(false) {
		return nil
	}
	s.bus.removeSub(s.subject, s.id)
	return nil
}

type fakeJobBus struct {
	mu                sync.RWMutex
	nextID            uint64
	subs              map[string]map[uint64]func(data []byte, reply func([]byte) error)
	requestErr        error
	capturedPayloads  [][]byte
	reconnectHandlers map[uint64]func()
	nextHandlerID     uint64
}

func newFakeJobBus() *fakeJobBus {
	return &fakeJobBus{
		subs:              make(map[string]map[uint64]func([]byte, func([]byte) error)),
		reconnectHandlers: make(map[uint64]func()),
	}
}

func (b *fakeJobBus) setRequestErr(err error) {
	b.mu.Lock()
	b.requestErr = err
	b.mu.Unlock()
}

func (b *fakeJobBus) Request(ctx context.Context, subject string, data []byte) ([]byte, error) {
	b.mu.Lock()
	if b.requestErr != nil {
		err := b.requestErr
		b.mu.Unlock()
		return nil, err
	}
	b.capturedPayloads = append(b.capturedPayloads, append([]byte(nil), data...))
	var handler func([]byte, func([]byte) error)
	for _, h := range b.subs[subject] {
		handler = h
		break
	}
	b.mu.Unlock()

	if handler == nil {
		return nil, errors.New("nats: no responders available for request")
	}

	replyCh := make(chan []byte, 1)
	go handler(append([]byte(nil), data...), func(resp []byte) error {
		replyCh <- append([]byte(nil), resp...)
		return nil
	})

	select {
	case resp := <-replyCh:
		return resp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *fakeJobBus) Subscribe(subject string, handler func(data []byte, reply func([]byte) error)) (Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	id := b.nextID
	if b.subs[subject] == nil {
		b.subs[subject] = make(map[uint64]func([]byte, func([]byte) error))
	}
	b.subs[subject][id] = handler
	sub := &fakeSub{bus: b, subject: subject, id: id}
	sub.active.Store(true)
	return sub, nil
}

func (b *fakeJobBus) removeSub(subject string, id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if byID := b.subs[subject]; byID != nil {
		delete(byID, id)
		if len(byID) == 0 {
			delete(b.subs, subject)
		}
	}
}

func (b *fakeJobBus) RegisterReconnectHandler(fn func()) func() {
	b.mu.Lock()
	b.nextHandlerID++
	id := b.nextHandlerID
	b.reconnectHandlers[id] = fn
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.reconnectHandlers, id)
			b.mu.Unlock()
		})
	}
}

func setupJobTestDB(t *testing.T) *db.Conn {
	t.Helper()
	ctx := context.Background()
	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_jobs_test.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	gormDB := conn.DB(nil)
	require.NoError(t, gormDB.AutoMigrate(&nbpeer.Peer{}, &nbpeer.ManagementInstance{}, &nbpeer.Connection{}, &types.Job{}))
	require.NoError(t, RunSchemaMigration(ctx, gormDB))
	return conn
}

func seedPeerAndOwner(t *testing.T, conn *db.Conn, accountID, peerID, ownerID string, ownerLastSeen time.Time) {
	t.Helper()
	gormDB := conn.DB(nil)

	require.NoError(t, gormDB.Create(&nbpeer.Peer{
		ID:        peerID,
		AccountID: accountID,
		Key:       "key-" + peerID,
		Name:      "peer-" + peerID,
	}).Error)

	if ownerID != "" {
		require.NoError(t, gormDB.Exec(
			`INSERT INTO management_instances (id, hostname, started_at, last_seen) VALUES (?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen`,
			ownerID, "host-"+ownerID, ownerLastSeen.UTC(), ownerLastSeen.UTC(),
		).Error)
		instCopy := ownerID
		require.NoError(t, gormDB.Create(&nbpeer.Connection{
			PeerID:           peerID,
			AccountID:        accountID,
			InstanceID:       &instCopy,
			SessionStartedAt: time.Now().UnixNano(),
		}).Error)
	}
}

func newTestBundleJob(t *testing.T, accountID, peerID string) *types.Job {
	t.Helper()
	uploadURL := "https://storage.internal/upload?token=supersecretpresignedtoken"
	params, err := json.Marshal(api.BundleParameters{
		BundleFor:     true,
		BundleForTime: 1,
		LogFileCount:  5,
		Anonymize:     true,
		UploadUrl:     &uploadURL,
	})
	require.NoError(t, err)
	return &types.Job{
		ID:          uuid.New().String(),
		TriggeredBy: "user-1",
		AccountID:   accountID,
		PeerID:      peerID,
		Status:      types.JobStatusPending,
		Workload: types.Workload{
			Type:       types.JobTypeBundle,
			Parameters: params,
			Result:     []byte("{}"),
		},
	}
}

func TestInstanceSubjectAndCommandValidation(t *testing.T) {
	_, err := InstanceSubject("")
	require.ErrorIs(t, err, ErrEmptyInstanceID)

	safeRe := regexp.MustCompile(`^gannet\.mgmt\.jobs\.v1\.instance\.[A-Za-z0-9_-]+$`)
	for _, rawID := range []LivenessInstanceID{"inst-1", "inst with spaces", "inst.*.>", "inst\r\nevil"} {
		subj, subjErr := InstanceSubject(rawID)
		require.NoError(t, subjErr)
		assert.Regexp(t, safeRe, subj)
		assert.NotContains(t, subj, string(rawID))
	}

	cmd := DispatchCommand{
		JobID:            "job-1",
		AccountID:        "acc-1",
		PeerID:           "peer-1",
		OriginInstanceID: "ha-origin",
		TargetInstanceID: "liveness-owner",
	}
	encoded, err := cmd.Encode()
	require.NoError(t, err)

	decoded, err := DecodeDispatchCommand(encoded)
	require.NoError(t, err)
	assert.Equal(t, DispatchProtocolVersion, decoded.Version)
	assert.Equal(t, JobID("job-1"), decoded.JobID)

	_, err = DecodeDispatchCommand([]byte(`{"v":2,"job_id":"j","account_id":"a","peer_id":"p","origin_instance_id":"o","target_instance_id":"t"}`))
	require.ErrorIs(t, err, ErrInvalidCommand)
}

func TestRunSchemaMigrationDeduplicatesLegacyPendingJobs(t *testing.T) {
	ctx := context.Background()
	conn, err := db.OpenSqliteFile(ctx, t.TempDir(), "ha_jobs_dedup.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	gormDB := conn.DB(nil)
	require.NoError(t, gormDB.AutoMigrate(&types.Job{}))

	// Insert two legacy pending jobs for the same peer before the partial unique index exists.
	require.NoError(t, gormDB.Create(&types.Job{ID: "job-a", AccountID: "acc-1", PeerID: "peer-1", Status: types.JobStatusPending}).Error)
	require.NoError(t, gormDB.Create(&types.Job{ID: "job-b", AccountID: "acc-1", PeerID: "peer-1", Status: types.JobStatusPending}).Error)

	require.NoError(t, RunSchemaMigration(ctx, gormDB))

	var pendingCount int64
	require.NoError(t, gormDB.Model(&types.Job{}).Where("peer_id = ? AND status = ?", "peer-1", types.JobStatusPending).Count(&pendingCount).Error)
	assert.Equal(t, int64(1), pendingCount, "migration must leave at most one pending job per peer")
}

func TestDurableJobPreconditionsConcurrentRaceAndReaper(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)

	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	curTime := now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	jobStore, err := NewStore(conn, WithClock(clock))
	require.NoError(t, err)

	// 1. Peer with no owner is rejected before creating a job row.
	seedPeerAndOwner(t, conn, "acc-1", "peer-offline", "", now)
	offlineJob := newTestBundleJob(t, "acc-1", "peer-offline")
	_, err = jobStore.CreateDurablePendingJob(ctx, offlineJob, 2*time.Minute)
	require.ErrorIs(t, err, ErrPeerNotConnected)

	var count int64
	require.NoError(t, conn.DB(nil).Model(&types.Job{}).Where("peer_id = ?", "peer-offline").Count(&count).Error)
	assert.Equal(t, int64(0), count, "no job row may be created when peer has no owner")

	// 2. Peer with stale owner (last_seen older than InstanceStaleAfter) is also rejected.
	seedPeerAndOwner(t, conn, "acc-1", "peer-stale", "inst-dead", now.Add(-nbpeer.InstanceStaleAfter-time.Minute))
	staleJob := newTestBundleJob(t, "acc-1", "peer-stale")
	_, err = jobStore.CreateDurablePendingJob(ctx, staleJob, 2*time.Minute)
	require.ErrorIs(t, err, ErrPeerNotConnected)

	// 3. Peer with live owner: concurrent creation race -> exactly 1 wins, 1 gets ErrPeerHasPendingJob.
	seedPeerAndOwner(t, conn, "acc-1", "peer-live", "inst-owner", now)

	start := make(chan struct{})
	var wins, pendingErrs atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			j := newTestBundleJob(t, "acc-1", "peer-live")
			owner, createErr := jobStore.CreateDurablePendingJob(ctx, j, 30*time.Second)
			switch {
			case createErr == nil:
				assert.Equal(t, LivenessInstanceID("inst-owner"), owner)
				assert.NotNil(t, j.ResponseDeadline)
				wins.Add(1)
			case errors.Is(createErr, ErrPeerHasPendingJob):
				pendingErrs.Add(1)
			default:
				t.Errorf("unexpected error: %v", createErr)
			}
		}()
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), wins.Load(), "exactly one concurrent job creation must win")
	assert.Equal(t, int32(7), pendingErrs.Load(), "remaining concurrent attempts must receive ErrPeerHasPendingJob")

	// 4. Reaper does NOT expire job before deadline, DOES expire after deadline, releasing constraint.
	reaper, err := NewReaper(jobStore, ReaperConfig{Interval: time.Hour})
	require.NoError(t, err)

	assert.Equal(t, int64(0), reaper.ReapOnce(ctx), "unexpired job must not be reaped")

	// Advance clock past 30s response deadline and keep owner heartbeat fresh.
	advanceClock(31 * time.Second)
	require.NoError(t, conn.DB(nil).Exec("UPDATE management_instances SET last_seen = ? WHERE id = ?", clock().UTC(), "inst-owner").Error)

	assert.Equal(t, int64(1), reaper.ReapOnce(ctx), "expired pending job must be reaped")
	assert.Equal(t, int64(0), reaper.ReapOnce(ctx), "reaping must be idempotent")

	// Constraint is now released: a new job for peer-live can be created!
	nextJob := newTestBundleJob(t, "acc-1", "peer-live")
	owner, err := jobStore.CreateDurablePendingJob(ctx, nextJob, 30*time.Second)
	require.NoError(t, err)
	assert.Equal(t, LivenessInstanceID("inst-owner"), owner)
}

func TestCrossReplicaJobRoutingResponseAndLivenessRotation(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	now := time.Now().UTC()
	seedPeerAndOwner(t, conn, "acc-1", "peer-remote", "liveness-replica-b", now)

	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	bus := newFakeJobBus()

	// Replica A (origin, receives HTTP API CreatePeerJob, does NOT own peer-remote).
	jmA := job.NewJobManager(nil, nil, nil)
	liveA := &stubLiveness{id: "liveness-replica-a"}
	routerA, err := NewRouter(jobStore, bus, jmA, liveA, RouterConfig{
		InstanceID: lease.InstanceID("ha-replica-a"),
	})
	require.NoError(t, err)
	jmA.SetHAHandler(routerA)
	require.NoError(t, routerA.Start(ctx))
	t.Cleanup(routerA.Stop)

	// Replica B (owner, holds peer-remote's local job stream).
	jmB := job.NewJobManager(nil, nil, nil)
	liveB := &stubLiveness{id: "liveness-replica-b"}
	routerB, err := NewRouter(jobStore, bus, jmB, liveB, RouterConfig{
		InstanceID: lease.InstanceID("ha-replica-b"),
	})
	require.NoError(t, err)
	jmB.SetHAHandler(routerB)
	require.NoError(t, routerB.Start(ctx))
	t.Cleanup(routerB.Stop)

	// Open peer-remote's local job stream on Replica B (using DeliverLocalJob target).
	// Note: CreateJobChannel calls jm.Store.MarkAllPendingJobsAsFailed; use a channel directly or seed store.
	// Let's verify local delivery through a thin deliverer wrapper or real job.Manager channel.
	peerCh := job.NewChannel()
	// Verify with a real local channel registered via DeliverLocalJob test helper:
	// Re-create routerB with a deliverer backed by peerCh so we don't need mock Store for CreateJobChannel.
	routerB.Stop()
	var localDeliveries sync.Map
	localDeliveries.Store("peer-remote", peerCh)
	delivererB := &testLocalDeliverer{channels: &localDeliveries}
	routerB, err = NewRouter(jobStore, bus, delivererB, liveB, RouterConfig{
		InstanceID: lease.InstanceID("ha-replica-b"),
	})
	require.NoError(t, err)
	require.NoError(t, routerB.Start(ctx))
	t.Cleanup(routerB.Stop)

	// Create job on Replica A -> routes over NATS to Replica B -> delivered to peerCh!
	j := newTestBundleJob(t, "acc-1", "peer-remote")
	err = jmA.CreateAndRouteHAJob(ctx, "acc-1", "peer-remote", j)
	require.NoError(t, err)

	// Verify NATS dispatch payload carried NO presigned upload URL or secret parameters.
	bus.mu.RLock()
	require.Len(t, bus.capturedPayloads, 1)
	assert.NotContains(t, string(bus.capturedPayloads[0]), "supersecretpresignedtoken", "NATS job command must not carry secret upload URLs")
	bus.mu.RUnlock()

	// Verify peer-remote received the full protobuf JobRequest on Replica B's stream.
	ev, err := peerCh.Event(ctx)
	require.NoError(t, err)
	assert.Equal(t, j.ID, string(ev.Request.ID))
	assert.Equal(t, "https://storage.internal/upload?token=supersecretpresignedtoken", ev.Request.GetBundle().GetUploadUrl())

	// Second concurrent job creation on Replica A while first is still pending MUST fail with BadRequest.
	j2 := newTestBundleJob(t, "acc-1", "peer-remote")
	err = jmA.CreateAndRouteHAJob(ctx, "acc-1", "peer-remote", j2)
	require.Error(t, err)
	errStatus, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.BadRequest, errStatus.Type())

	// Peer responds on Replica B -> routerB.HandleResponse completes job durably in DB!
	var completed types.Job
	require.NoError(t, completed.ApplyResponse(&proto.JobResponse{
		ID:     []byte(j.ID),
		Status: proto.JobStatus_succeeded,
		WorkloadResults: &proto.JobResponse_Bundle{
			Bundle: &proto.BundleResult{UploadKey: "bundle-key-123"},
		},
	}))
	require.NoError(t, routerB.HandleResponse(ctx, "peer-remote", &completed))

	var stored types.Job
	require.NoError(t, conn.DB(nil).First(&stored, "id = ?", j.ID).Error)
	assert.Equal(t, types.JobStatusSucceeded, stored.Status)
	assert.NotNil(t, stored.CompletedAt)

	// Simulate peer-liveness re-registration rotating Replica B's instance ID.
	liveB.Set("liveness-replica-b-epoch-2")
	routerB.OnInstanceIDChanged("liveness-replica-b-epoch-2")
	require.NoError(t, conn.DB(nil).Exec(
		`INSERT INTO management_instances (id, hostname, started_at, last_seen) VALUES (?, ?, ?, ?)`,
		"liveness-replica-b-epoch-2", "host-b", time.Now().UTC(), time.Now().UTC(),
	).Error)
	require.NoError(t, conn.DB(nil).Exec(
		`UPDATE peer_connections SET instance_id = ? WHERE peer_id = ?`,
		"liveness-replica-b-epoch-2", "peer-remote",
	).Error)

	// Job created on Replica A routes cleanly to the rotated epoch subject!
	j3 := newTestBundleJob(t, "acc-1", "peer-remote")
	require.NoError(t, jmA.CreateAndRouteHAJob(ctx, "acc-1", "peer-remote", j3))
	ev3, err := peerCh.Event(ctx)
	require.NoError(t, err)
	assert.Equal(t, j3.ID, string(ev3.Request.ID))
}

func TestRoutingFailureReleasesPendingJobConstraint(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	seedPeerAndOwner(t, conn, "acc-1", "peer-1", "liveness-remote", time.Now().UTC())

	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	bus := newFakeJobBus()
	bus.setRequestErr(errors.New("dial nats://svc:natssecret@nats:4222: disconnected"))

	deliverer := &testLocalDeliverer{channels: &sync.Map{}}
	router, err := NewRouter(jobStore, bus, deliverer, &stubLiveness{id: "liveness-local"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-origin"),
	})
	require.NoError(t, err)
	require.NoError(t, router.Start(ctx))
	t.Cleanup(router.Stop)

	j1 := newTestBundleJob(t, "acc-1", "peer-1")
	err = router.CreateAndRouteJob(ctx, "acc-1", "peer-1", j1, time.Minute)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "natssecret", "NATS credentials must be redacted from dispatch errors")

	// Durable job row must have been marked failed so the peer is not stuck.
	var stored types.Job
	require.NoError(t, conn.DB(nil).First(&stored, "id = ?", j1.ID).Error)
	assert.Equal(t, types.JobStatusFailed, stored.Status)

	// Next job succeeds once NATS recovers and owner subscribes.
	bus.setRequestErr(nil)
	ch := job.NewChannel()
	remoteChannels := &sync.Map{}
	remoteChannels.Store("peer-1", ch)
	remoteRouter, err := NewRouter(jobStore, bus, &testLocalDeliverer{channels: remoteChannels}, &stubLiveness{id: "liveness-remote"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-remote"),
	})
	require.NoError(t, err)
	require.NoError(t, remoteRouter.Start(ctx))
	t.Cleanup(remoteRouter.Stop)

	j2 := newTestBundleJob(t, "acc-1", "peer-1")
	require.NoError(t, router.CreateAndRouteJob(ctx, "acc-1", "peer-1", j2, time.Minute))
	ev, err := ch.Event(ctx)
	require.NoError(t, err)
	assert.Equal(t, j2.ID, string(ev.Request.ID))
}

func TestCrossReplicaJobRoutingOverRealNATSClient(t *testing.T) {
	ctx := context.Background()
	srv := startMiniReqReplyNATS(t)
	t.Cleanup(srv.stop)

	conn := setupJobTestDB(t)
	seedPeerAndOwner(t, conn, "acc-1", "peer-nats", "liveness-owner", time.Now().UTC())
	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	cOrigin, err := hanats.Connect(hanats.Config{Endpoints: "nats://" + srv.addr, Name: "jobs-origin"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cOrigin.Close() })
	cOwner, err := hanats.Connect(hanats.Config{Endpoints: "nats://" + srv.addr, Name: "jobs-owner"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cOwner.Close() })

	require.Eventually(t, func() bool {
		return cOrigin.Status().Connected && cOwner.Status().Connected
	}, 2*time.Second, 20*time.Millisecond)

	peerCh := job.NewChannel()
	ownerChannels := &sync.Map{}
	ownerChannels.Store("peer-nats", peerCh)

	ownerRouter, err := NewRouter(jobStore, NewNATSBus(cOwner), &testLocalDeliverer{channels: ownerChannels}, &stubLiveness{id: "liveness-owner"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-owner"),
	})
	require.NoError(t, err)
	require.NoError(t, ownerRouter.Start(ctx))
	t.Cleanup(ownerRouter.Stop)

	originRouter, err := NewRouter(jobStore, NewNATSBus(cOrigin), &testLocalDeliverer{channels: &sync.Map{}}, &stubLiveness{id: "liveness-origin"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-origin"),
	})
	require.NoError(t, err)
	require.NoError(t, originRouter.Start(ctx))
	t.Cleanup(originRouter.Stop)

	// Flush owner subscription before issuing request from origin.
	require.NoError(t, cOwner.Conn().Flush())

	j := newTestBundleJob(t, "acc-1", "peer-nats")
	require.NoError(t, originRouter.CreateAndRouteJob(ctx, "acc-1", "peer-nats", j, time.Minute))

	ev, err := peerCh.Event(ctx)
	require.NoError(t, err)
	assert.Equal(t, j.ID, string(ev.Request.ID))
	assert.Equal(t, int64(1), originRouter.Stats().JobsRouted)
	assert.Equal(t, int64(1), ownerRouter.Stats().JobsReceived)
}

func TestPeriodicReaperBackgroundLoopAndIdempotentStop(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	now := time.Now().UTC()
	seedPeerAndOwner(t, conn, "acc-1", "peer-reap", "inst-1", now)

	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	// Insert an already-expired pending job.
	past := now.Add(-time.Second)
	j := newTestBundleJob(t, "acc-1", "peer-reap")
	j.ResponseDeadline = &past
	require.NoError(t, conn.DB(nil).Create(j).Error)

	reaper, err := NewReaper(jobStore, ReaperConfig{Interval: 25 * time.Millisecond})
	require.NoError(t, err)
	require.NoError(t, reaper.Start(ctx))
	t.Cleanup(reaper.Stop)

	require.Eventually(t, func() bool {
		return reaper.Stats().JobsReaped == 1 && reaper.Stats().Runs >= 2
	}, 2*time.Second, 15*time.Millisecond)

	reaper.Stop()
	reaper.Stop()
}

func TestIsPendingJobUniqueViolationStrictConstraintMatch(t *testing.T) {
	assert.True(t, isPendingJobUniqueViolation(&pgconn.PgError{
		Code:           "23505",
		ConstraintName: idxOnePendingJobPerPeer,
	}), "partial unique pending-job index violation must map to pending-job conflict")

	assert.False(t, isPendingJobUniqueViolation(&pgconn.PgError{
		Code:           "23505",
		ConstraintName: "jobs_pkey",
	}), "jobs_pkey duplicate ID must NOT be misclassified as ErrPeerHasPendingJob")

	assert.False(t, isPendingJobUniqueViolation(&pgconn.PgError{
		Code:           "23505",
		ConstraintName: "idx_jobs_other_constraint",
	}), "unrelated jobs constraint must NOT be misclassified")

	assert.False(t, isPendingJobUniqueViolation(&pgconn.PgError{
		Code:           "23503",
		ConstraintName: idxOnePendingJobPerPeer,
	}), "non-23505 SQLSTATE must NOT match")
}

func TestCompletePendingJobEnforcesOwnershipAndPendingStatus(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	seedPeerAndOwner(t, conn, "acc-1", "peer-1", "inst-1", time.Now().UTC())

	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	j := newTestBundleJob(t, "acc-1", "peer-1")
	_, err = jobStore.CreateDurablePendingJob(ctx, j, time.Minute)
	require.NoError(t, err)

	var resp types.Job
	require.NoError(t, resp.ApplyResponse(&proto.JobResponse{
		ID:     []byte(j.ID),
		Status: proto.JobStatus_succeeded,
		WorkloadResults: &proto.JobResponse_Bundle{
			Bundle: &proto.BundleResult{UploadKey: "key-ok"},
		},
	}))

	// Wrong peer ID must be rejected without modifying the pending job.
	err = jobStore.CompletePendingJob(ctx, "peer-wrong", &resp)
	require.ErrorIs(t, err, ErrJobNotPending)

	// Matching peer completes the job.
	require.NoError(t, jobStore.CompletePendingJob(ctx, "peer-1", &resp))

	// Completing an already-completed job returns ErrJobNotPending.
	err = jobStore.CompletePendingJob(ctx, "peer-1", &resp)
	require.ErrorIs(t, err, ErrJobNotPending)
}

func TestMissingLocalJobChannelReturnsBadRequestAndFailsJob(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	seedPeerAndOwner(t, conn, "acc-1", "peer-no-job-ch", "liveness-owner", time.Now().UTC())

	jobStore, err := NewStore(conn)
	require.NoError(t, err)
	bus := newFakeJobBus()

	// Owner replica has NO open local job channel for peer-no-job-ch.
	ownerRouter, err := NewRouter(jobStore, bus, &testLocalDeliverer{channels: &sync.Map{}}, &stubLiveness{id: "liveness-owner"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-owner"),
	})
	require.NoError(t, err)
	require.NoError(t, ownerRouter.Start(ctx))
	t.Cleanup(ownerRouter.Stop)

	originRouter, err := NewRouter(jobStore, bus, &testLocalDeliverer{channels: &sync.Map{}}, &stubLiveness{id: "liveness-origin"}, RouterConfig{
		InstanceID: lease.InstanceID("ha-origin"),
	})
	require.NoError(t, err)
	require.NoError(t, originRouter.Start(ctx))
	t.Cleanup(originRouter.Stop)

	// Remote dispatch to owner with no local job channel returns BadRequest and marks job failed.
	jRemote := newTestBundleJob(t, "acc-1", "peer-no-job-ch")
	err = originRouter.CreateAndRouteJob(ctx, "acc-1", "peer-no-job-ch", jRemote, time.Minute)
	require.Error(t, err)
	errSt, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.BadRequest, errSt.Type(), "missing remote local job channel must map to BadRequest")

	var stored types.Job
	require.NoError(t, conn.DB(nil).First(&stored, "id = ?", jRemote.ID).Error)
	assert.Equal(t, types.JobStatusFailed, stored.Status)

	// Local dispatch on owner with no local job channel also returns BadRequest and marks job failed.
	jLocal := newTestBundleJob(t, "acc-1", "peer-no-job-ch")
	err = ownerRouter.CreateAndRouteJob(ctx, "acc-1", "peer-no-job-ch", jLocal, time.Minute)
	require.Error(t, err)
	errSt, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.BadRequest, errSt.Type(), "missing local job channel must map to BadRequest")
}

func TestAmbiguousDispatchTimeoutLeavesDurableJobPendingForReaper(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	seedPeerAndOwner(t, conn, "acc-1", "peer-timeout", "liveness-remote", time.Now().UTC())

	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	bus := newFakeJobBus()
	bus.setRequestErr(context.DeadlineExceeded)

	router, err := NewRouter(jobStore, bus, &testLocalDeliverer{channels: &sync.Map{}}, &stubLiveness{id: "liveness-local"}, RouterConfig{
		InstanceID:      lease.InstanceID("ha-origin"),
		DispatchTimeout: 50 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, router.Start(ctx))
	t.Cleanup(router.Stop)

	j := newTestBundleJob(t, "acc-1", "peer-timeout")
	err = router.CreateAndRouteJob(ctx, "acc-1", "peer-timeout", j, time.Minute)
	require.Error(t, err)

	// Because the NATS reply timed out ambiguously, the durable job stays pending
	// until either the peer replies or the response_deadline reaper expires it.
	var stored types.Job
	require.NoError(t, conn.DB(nil).First(&stored, "id = ?", j.ID).Error)
	assert.Equal(t, types.JobStatusPending, stored.Status, "ambiguous timeout must not prematurely fail pending job")
}

func TestReaperConcurrentStartStopRace(t *testing.T) {
	conn := setupJobTestDB(t)
	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	for range 20 {
		reaper, err := NewReaper(jobStore, ReaperConfig{Interval: 5 * time.Millisecond})
		require.NoError(t, err)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = reaper.Start(context.Background())
		}()
		go func() {
			defer wg.Done()
			reaper.Stop()
		}()
		wg.Wait()
		reaper.Stop()
	}
}

func TestRouterConcurrentInstanceRotationAndReconnect(t *testing.T) {
	ctx := context.Background()
	conn := setupJobTestDB(t)
	jobStore, err := NewStore(conn)
	require.NoError(t, err)

	bus := newFakeJobBus()
	liveness := &stubLiveness{id: "epoch-0"}
	router, err := NewRouter(jobStore, bus, &testLocalDeliverer{channels: &sync.Map{}}, liveness, RouterConfig{
		InstanceID: lease.InstanceID("ha-race"),
	})
	require.NoError(t, err)
	require.NoError(t, router.Start(ctx))
	t.Cleanup(router.Stop)

	// Concurrently rotate peer-liveness epochs and trigger NATS reconnect handlers.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 1; i <= 25; i++ {
			id := fmt.Sprintf("epoch-%d", i)
			liveness.Set(id)
			router.OnInstanceIDChanged(id)
		}
	}()
	go func() {
		defer wg.Done()
		for range 25 {
			bus.mu.RLock()
			handlers := make([]func(), 0, len(bus.reconnectHandlers))
			for _, fn := range bus.reconnectHandlers {
				handlers = append(handlers, fn)
			}
			bus.mu.RUnlock()
			for _, fn := range handlers {
				fn()
			}
		}
	}()
	wg.Wait()

	// Exactly ONE subscription must remain active, bound to the latest epoch-25 subject.
	expectedSubj, err := InstanceSubject("epoch-25")
	require.NoError(t, err)

	bus.mu.RLock()
	totalSubs := 0
	for _, byID := range bus.subs {
		totalSubs += len(byID)
	}
	hasExpected := len(bus.subs[expectedSubj]) == 1
	bus.mu.RUnlock()

	assert.Equal(t, 1, totalSubs, "concurrent rotations and reconnects must not leak NATS subscriptions")
	assert.True(t, hasExpected, "active subscription must match the latest peer-liveness epoch")

	router.Stop()
	bus.mu.RLock()
	remaining := 0
	for _, byID := range bus.subs {
		remaining += len(byID)
	}
	bus.mu.RUnlock()
	assert.Equal(t, 0, remaining, "Stop must unsubscribe all job subscriptions")
}

type testLocalDeliverer struct {
	channels *sync.Map
}

func (d *testLocalDeliverer) DeliverLocalJob(ctx context.Context, _, peerID string, req *proto.JobRequest, enqueueTimeout time.Duration) error {
	val, ok := d.channels.Load(peerID)
	if !ok {
		return fmt.Errorf("%w: %s", job.ErrNoLocalJobChannel, peerID)
	}
	ch := val.(*job.Channel)
	return ch.AddEvent(ctx, enqueueTimeout, &job.Event{PeerID: peerID, Request: req})
}

// miniReqReplyNATS supports PUB with optional reply-to subject for real nats.go RequestWithContext tests.
type miniReqReplySub struct {
	conn    net.Conn
	writeMu *sync.Mutex
	sid     string
	pattern string
}

type miniReqReplyNATS struct {
	addr     string
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]*sync.Mutex
	subs     map[string]miniReqReplySub
	closed   bool
	wg       sync.WaitGroup
}

func startMiniReqReplyNATS(t *testing.T) *miniReqReplyNATS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	m := &miniReqReplyNATS{
		addr:     ln.Addr().String(),
		listener: ln,
		conns:    make(map[net.Conn]*sync.Mutex),
		subs:     make(map[string]miniReqReplySub),
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			writeMu := &sync.Mutex{}
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				_ = conn.Close()
				return
			}
			m.conns[conn] = writeMu
			m.mu.Unlock()
			m.wg.Add(1)
			go m.serve(conn, writeMu)
		}
	}()
	return m
}

func (m *miniReqReplyNATS) writeConn(conn net.Conn, writeMu *sync.Mutex, data []byte) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	_, err := conn.Write(data)
	return err
}

func (m *miniReqReplyNATS) serve(conn net.Conn, writeMu *sync.Mutex) {
	defer m.wg.Done()
	connKey := conn.RemoteAddr().String()
	defer func() {
		m.mu.Lock()
		delete(m.conns, conn)
		for k := range m.subs {
			if strings.HasPrefix(k, connKey+"|") {
				delete(m.subs, k)
			}
		}
		m.mu.Unlock()
		_ = conn.Close()
	}()
	info := fmt.Sprintf("INFO {\"server_id\":\"mini-jobs\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
		m.listener.Addr().(*net.TCPAddr).Port)
	if err := m.writeConn(conn, writeMu, []byte(info)); err != nil {
		return
	}
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "PING"):
			if err := m.writeConn(conn, writeMu, []byte("PONG\r\n")); err != nil {
				return
			}
		case strings.HasPrefix(trimmed, "SUB "):
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 {
				pattern := fields[1]
				sid := fields[len(fields)-1]
				m.mu.Lock()
				m.subs[connKey+"|"+sid] = miniReqReplySub{conn: conn, writeMu: writeMu, sid: sid, pattern: pattern}
				m.mu.Unlock()
			}
		case strings.HasPrefix(trimmed, "UNSUB "):
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				sid := fields[1]
				m.mu.Lock()
				delete(m.subs, connKey+"|"+sid)
				m.mu.Unlock()
			}
		case strings.HasPrefix(trimmed, "PUB "):
			fields := strings.Fields(trimmed)
			if len(fields) < 3 {
				return
			}
			subj := fields[1]
			replyTo := ""
			if len(fields) == 4 {
				replyTo = fields[2]
			}
			size, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil || size < 0 {
				return
			}
			buf := make([]byte, size+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			m.deliver(subj, replyTo, buf[:size])
		}
	}
}

func (m *miniReqReplyNATS) deliver(subj, replyTo string, payload []byte) {
	m.mu.Lock()
	var targets []miniReqReplySub
	for _, sub := range m.subs {
		if matchSubPattern(sub.pattern, subj) {
			targets = append(targets, sub)
		}
	}
	m.mu.Unlock()

	for _, target := range targets {
		var frame string
		if replyTo != "" {
			frame = fmt.Sprintf("MSG %s %s %s %d\r\n", subj, target.sid, replyTo, len(payload))
		} else {
			frame = fmt.Sprintf("MSG %s %s %d\r\n", subj, target.sid, len(payload))
		}
		msg := make([]byte, 0, len(frame)+len(payload)+2)
		msg = append(msg, frame...)
		msg = append(msg, payload...)
		msg = append(msg, '\r', '\n')
		_ = m.writeConn(target.conn, target.writeMu, msg)
	}
}

func matchSubPattern(pattern, subject string) bool {
	if pattern == subject {
		return true
	}
	pParts := strings.Split(pattern, ".")
	sParts := strings.Split(subject, ".")
	for i, pt := range pParts {
		if pt == ">" {
			return i < len(sParts)
		}
		if i >= len(sParts) {
			return false
		}
		if pt != "*" && pt != sParts[i] {
			return false
		}
	}
	return len(pParts) == len(sParts)
}

func (m *miniReqReplyNATS) stop() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	_ = m.listener.Close()
	for c := range m.conns {
		_ = c.Close()
	}
	m.mu.Unlock()
	m.wg.Wait()
}
