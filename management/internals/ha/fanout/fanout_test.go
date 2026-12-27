package fanout

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/ha/lease"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
)

type fakeSub struct {
	bus     *fakeBus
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

type fakeBus struct {
	mu                sync.RWMutex
	nextID            uint64
	subs              map[string]map[uint64]func([]byte)
	publishErr        error
	publishedSubjects []string
	reconnectHandlers map[uint64]func()
	nextHandlerID     uint64
}

func newFakeBus() *fakeBus {
	return &fakeBus{
		subs:              make(map[string]map[uint64]func([]byte)),
		reconnectHandlers: make(map[uint64]func()),
	}
}

func (b *fakeBus) setPublishErr(err error) {
	b.mu.Lock()
	b.publishErr = err
	b.mu.Unlock()
}

func (b *fakeBus) Publish(subject string, data []byte) error {
	b.mu.Lock()
	if b.publishErr != nil {
		err := b.publishErr
		b.mu.Unlock()
		return err
	}
	b.publishedSubjects = append(b.publishedSubjects, subject)
	var handlers []func([]byte)
	for pattern, byID := range b.subs {
		if matchNATSSubject(pattern, subject) {
			for _, fn := range byID {
				handlers = append(handlers, fn)
			}
		}
	}
	b.mu.Unlock()

	cp := append([]byte(nil), data...)
	for _, fn := range handlers {
		fn(cp)
	}
	return nil
}

func (b *fakeBus) Subscribe(subject string, handler func(data []byte)) (Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	id := b.nextID
	if b.subs[subject] == nil {
		b.subs[subject] = make(map[uint64]func([]byte))
	}
	b.subs[subject][id] = handler
	sub := &fakeSub{bus: b, subject: subject, id: id}
	sub.active.Store(true)
	return sub, nil
}

func (b *fakeBus) removeSub(subject string, id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if byID := b.subs[subject]; byID != nil {
		delete(byID, id)
		if len(byID) == 0 {
			delete(b.subs, subject)
		}
	}
}

func (b *fakeBus) RegisterReconnectHandler(fn func()) func() {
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

func matchNATSSubject(pattern, subject string) bool {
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

type rebuildCall struct {
	accountID string
	peerIDs   []string
}

type fakeRebuilder struct {
	mu           sync.Mutex
	rebuilds     []rebuildCall
	deleted      []rebuildCall
	disconnected []rebuildCall
	onRebuild    func(ctx context.Context, accountID string, peerIDs []string) error
	onDelete     func(ctx context.Context, accountID string, peerIDs []string) error
	onDisconnect func(ctx context.Context, accountID string, peerIDs []string)
}

func (r *fakeRebuilder) ReconcileLocalPeers(ctx context.Context, accountID string, peerIDs []string) error {
	cp := append([]string(nil), peerIDs...)
	slices.Sort(cp)
	r.mu.Lock()
	r.rebuilds = append(r.rebuilds, rebuildCall{accountID: accountID, peerIDs: cp})
	hook := r.onRebuild
	r.mu.Unlock()
	if hook != nil {
		return hook(ctx, accountID, cp)
	}
	return nil
}

func (r *fakeRebuilder) OnPeersDeleted(ctx context.Context, accountID string, peerIDs []string, _ []string) error {
	cp := append([]string(nil), peerIDs...)
	slices.Sort(cp)
	r.mu.Lock()
	r.deleted = append(r.deleted, rebuildCall{accountID: accountID, peerIDs: cp})
	hook := r.onDelete
	r.mu.Unlock()
	if hook != nil {
		return hook(ctx, accountID, cp)
	}
	return nil
}

func (r *fakeRebuilder) DisconnectPeers(ctx context.Context, accountID string, peerIDs []string) {
	cp := append([]string(nil), peerIDs...)
	slices.Sort(cp)
	r.mu.Lock()
	r.disconnected = append(r.disconnected, rebuildCall{accountID: accountID, peerIDs: cp})
	hook := r.onDisconnect
	r.mu.Unlock()
	if hook != nil {
		hook(ctx, accountID, cp)
	}
}

func (r *fakeRebuilder) rebuildCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.rebuilds)
}

func (r *fakeRebuilder) snapshotDeleted() []rebuildCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]rebuildCall(nil), r.deleted...)
}

func (r *fakeRebuilder) snapshotDisconnected() []rebuildCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]rebuildCall(nil), r.disconnected...)
}

func TestAccountSubjectHashingAndValidation(t *testing.T) {
	_, err := AccountSubject("")
	require.ErrorIs(t, err, ErrEmptyAccountID)

	safeRe := regexp.MustCompile(`^gannet\.mgmt\.hints\.v1\.[A-Za-z0-9_-]+$`)
	untrustedIDs := []AccountID{
		"acc-123",
		"acc with spaces",
		"acc.*.>",
		"acc.dot.sep\r\nPUB evil 0\r\n",
		"account/unicode/äöå",
	}
	seen := make(map[string]AccountID)
	for _, id := range untrustedIDs {
		subj, subjErr := AccountSubject(id)
		require.NoError(t, subjErr)
		assert.Regexp(t, safeRe, subj, "subject must contain only safe base64url token")
		assert.NotContains(t, subj, string(id), "raw account ID must not appear in NATS subject")
		assert.True(t, matchNATSSubject(HintWildcardSubject, subj))
		if prev, dup := seen[subj]; dup {
			t.Fatalf("unexpected collision between %q and %q", prev, id)
		}
		seen[subj] = id
	}
}

func TestHintEncodeDecodeValidation(t *testing.T) {
	h := Hint{
		Kind:             HintKindPeersUpdated,
		AccountID:        "acc-1",
		PeerIDs:          []PeerID{"peer-1", "peer-2"},
		OriginInstanceID: "inst-a",
		Resource:         "peer",
		Operation:        "update",
	}
	raw, err := h.Encode()
	require.NoError(t, err)

	decoded, err := DecodeHint(raw)
	require.NoError(t, err)
	assert.Equal(t, HintProtocolVersion, decoded.Version)
	assert.Equal(t, HintKindPeersUpdated, decoded.Kind)
	assert.Equal(t, AccountID("acc-1"), decoded.AccountID)
	assert.Equal(t, []PeerID{"peer-1", "peer-2"}, decoded.PeerIDs)
	assert.Equal(t, lease.InstanceID("inst-a"), decoded.OriginInstanceID)
	assert.Positive(t, decoded.SentAtUnixMilli)

	// Invalid payloads must fail decoding.
	_, err = DecodeHint([]byte(`not json`))
	require.ErrorIs(t, err, ErrInvalidHint)

	_, err = DecodeHint([]byte(`{"v":99,"k":"account_updated","a":"acc-1","o":"inst-a"}`))
	require.ErrorIs(t, err, ErrInvalidHint)

	_, err = DecodeHint([]byte(`{"v":1,"k":"peers_updated","a":"acc-1","o":"inst-a"}`))
	require.ErrorIs(t, err, ErrInvalidHint)

	_, err = DecodeHint([]byte(`{"v":1,"k":"peers_updated","a":"acc-1","p":[""],"o":"inst-a"}`))
	require.ErrorIs(t, err, ErrInvalidHint)

	_, err = DecodeHint([]byte(`{"v":1,"k":"unknown","a":"acc-1","o":"inst-a"}`))
	require.ErrorIs(t, err, ErrInvalidHint)
}

func TestCoordinatorSelfEchoCacheInvalidationAndCoalescing(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilderA := &fakeRebuilder{}
	rebuilderB := &fakeRebuilder{}

	coordA, err := NewCoordinator(bus, rebuilderA, Config{
		InstanceID:        "replica-a",
		ReconcileInterval: time.Hour,
		DisableJitter:     true,
	})
	require.NoError(t, err)
	coordB, err := NewCoordinator(bus, rebuilderB, Config{
		InstanceID:        "replica-b",
		ReconcileInterval: time.Hour,
		DisableJitter:     true,
	})
	require.NoError(t, err)

	var sequence []string
	var seqMu sync.Mutex
	recordStep := func(step string) {
		seqMu.Lock()
		sequence = append(sequence, step)
		seqMu.Unlock()
	}

	coordB.RegisterCacheInvalidator(func(_ context.Context, acc AccountID) {
		recordStep("invalidate:" + string(acc))
	})

	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var firstOnce sync.Once
	rebuilderB.onRebuild = func(_ context.Context, accountID string, _ []string) error {
		recordStep("rebuild:" + accountID)
		firstOnce.Do(func() {
			close(firstEntered)
			<-gate
		})
		return nil
	}

	require.NoError(t, coordA.Start(ctx))
	t.Cleanup(coordA.Stop)
	require.NoError(t, coordB.Start(ctx))
	t.Cleanup(coordB.Stop)

	coordA.RegisterLocalPeer("acc-1", "peer-a")
	coordB.RegisterLocalPeer("acc-1", "peer-b")

	// First hint from replica A triggers rebuild on replica B (which blocks at gate)
	// and is ignored as self-echo on replica A.
	coordA.PublishPeersUpdated(ctx, "acc-1", []PeerID{"peer-b"}, "policy", "update")

	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("replica B did not start first rebuild")
	}

	// While first rebuild is in flight, blast 20 more hints for peer-b.
	// They MUST coalesce into a single pending dirty marker (1 follow-up rebuild).
	for range 20 {
		coordA.PublishPeersUpdated(ctx, "acc-1", []PeerID{"peer-b"}, "policy", "update")
	}
	close(gate)

	require.Eventually(t, func() bool {
		return rebuilderB.rebuildCount() == 2
	}, 2*time.Second, 10*time.Millisecond, "burst hints should coalesce into one follow-up rebuild")

	// Wait briefly to confirm no extra rebuilds fire.
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, 2, rebuilderB.rebuildCount(), "coalescing must prevent rebuild per hint")
	assert.Equal(t, 0, rebuilderA.rebuildCount(), "replica A must ignore self-originated hints")

	statsA := coordA.Stats()
	statsB := coordB.Stats()
	assert.Equal(t, int64(21), statsA.HintsPublished)
	assert.Equal(t, int64(21), statsA.HintsSelfIgnored)
	assert.Equal(t, int64(21), statsB.HintsReceived)
	assert.GreaterOrEqual(t, statsB.CoalescedRebuilds, int64(19))

	seqMu.Lock()
	require.GreaterOrEqual(t, len(sequence), 2)
	assert.Equal(t, "invalidate:acc-1", sequence[0], "cache invalidation must happen before rebuild")
	assert.Equal(t, "rebuild:acc-1", sequence[1])
	seqMu.Unlock()
}

func TestCoordinatorRemoteDeleteAndDisconnectHints(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilderA := &fakeRebuilder{}
	rebuilderB := &fakeRebuilder{}

	coordA, err := NewCoordinator(bus, rebuilderA, Config{InstanceID: "replica-a", ReconcileInterval: time.Hour})
	require.NoError(t, err)
	coordB, err := NewCoordinator(bus, rebuilderB, Config{InstanceID: "replica-b", ReconcileInterval: time.Hour})
	require.NoError(t, err)

	require.NoError(t, coordA.Start(ctx))
	t.Cleanup(coordA.Stop)
	require.NoError(t, coordB.Start(ctx))
	t.Cleanup(coordB.Stop)

	coordB.RegisterLocalPeer("acc-1", "peer-del")
	coordB.RegisterLocalPeer("acc-1", "peer-disc")

	coordA.PublishPeersDeleted(ctx, "acc-1", []PeerID{"peer-del", "peer-not-on-b"})
	coordA.PublishPeersDisconnected(ctx, "acc-1", []PeerID{"peer-disc", "peer-other"})

	require.Eventually(t, func() bool {
		return len(rebuilderB.snapshotDeleted()) == 1 && !coordB.HasLocalPeer("peer-del")
	}, 2*time.Second, 10*time.Millisecond, "peer deletion hint must run asynchronously on worker pool")

	assert.Equal(t, []rebuildCall{{accountID: "acc-1", peerIDs: []string{"peer-del"}}}, rebuilderB.snapshotDeleted())
	assert.Equal(t, []rebuildCall{{accountID: "acc-1", peerIDs: []string{"peer-disc"}}}, rebuilderB.snapshotDisconnected())
	assert.False(t, coordB.HasLocalPeer("peer-del"))
	assert.False(t, coordB.HasLocalPeer("peer-disc"))
}

func TestCoordinatorRemoteDeleteAsyncAndErrorFallbackDisconnects(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilderA := &fakeRebuilder{}
	rebuilderB := &fakeRebuilder{}

	deleteGate := make(chan struct{})
	deleteStarted := make(chan struct{})
	rebuilderB.onDelete = func(dCtx context.Context, _ string, _ []string) error {
		_, hasDeadline := dCtx.Deadline()
		assert.True(t, hasDeadline, "async delete must run with bounded timeout context")
		close(deleteStarted)
		<-deleteGate
		return errors.New("database temporarily unavailable")
	}

	coordA, err := NewCoordinator(bus, rebuilderA, Config{InstanceID: "replica-a", ReconcileInterval: time.Hour})
	require.NoError(t, err)
	coordB, err := NewCoordinator(bus, rebuilderB, Config{
		InstanceID:              "replica-b",
		ReconcileInterval:       time.Hour,
		ReconcileAccountTimeout: 2 * time.Second,
	})
	require.NoError(t, err)

	require.NoError(t, coordA.Start(ctx))
	t.Cleanup(coordA.Stop)
	require.NoError(t, coordB.Start(ctx))
	t.Cleanup(coordB.Stop)

	coordB.RegisterLocalPeer("acc-1", "peer-del-err")

	// PublishPeersDeleted calls fakeBus.Publish synchronously; because handleHintPayload
	// dispatches deletions asynchronously, PublishPeersDeleted must return immediately
	// even while OnPeersDeleted is blocked at deleteGate.
	published := make(chan struct{})
	go func() {
		coordA.PublishPeersDeleted(ctx, "acc-1", []PeerID{"peer-del-err"})
		close(published)
	}()

	select {
	case <-published:
	case <-time.After(time.Second):
		t.Fatal("NATS hint callback blocked on OnPeersDeleted")
	}

	select {
	case <-deleteStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start OnPeersDeleted")
	}
	close(deleteGate)

	// OnPeersDeleted returned an error -> worker must fall back to DisconnectPeers
	// before unregistering the peer so deleted peers never remain connected.
	require.Eventually(t, func() bool {
		return len(rebuilderB.snapshotDisconnected()) == 1 && !coordB.HasLocalPeer("peer-del-err")
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []rebuildCall{{accountID: "acc-1", peerIDs: []string{"peer-del-err"}}}, rebuilderB.snapshotDisconnected())
}

func TestCoordinatorMultiAccountParallelRebuildWorkers(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilder := &fakeRebuilder{}

	const numAccounts = 4
	var active atomic.Int32
	var maxConcurrent atomic.Int32
	allEntered := make(chan struct{})
	release := make(chan struct{})
	var allOnce sync.Once

	rebuilder.onRebuild = func(_ context.Context, _ string, _ []string) error {
		cur := active.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur == numAccounts {
			allOnce.Do(func() { close(allEntered) })
		}
		<-release
		active.Add(-1)
		return nil
	}

	coord, err := NewCoordinator(bus, rebuilder, Config{
		InstanceID:        "replica-parallel",
		ReconcileInterval: time.Hour,
		WorkerCount:       numAccounts,
	})
	require.NoError(t, err)
	require.NoError(t, coord.Start(ctx))
	t.Cleanup(coord.Stop)

	for i := range numAccounts {
		acc := AccountID(fmt.Sprintf("acc-%d", i))
		pid := PeerID(fmt.Sprintf("peer-%d", i))
		coord.RegisterLocalPeer(acc, pid)
	}
	for i := range numAccounts {
		coord.MarkAccountDirty(AccountID(fmt.Sprintf("acc-%d", i)))
	}

	select {
	case <-allEntered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatalf("expected all %d workers to run in parallel across distinct accounts, max concurrent=%d",
			numAccounts, maxConcurrent.Load())
	}
	close(release)
	assert.Equal(t, int32(numAccounts), maxConcurrent.Load())
}

func TestCoordinatorReconcileCoordinatesWithInFlightRebuild(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilder := &fakeRebuilder{}

	var concurrentForAcc atomic.Int32
	var overlapDetected atomic.Bool
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once

	rebuilder.onRebuild = func(_ context.Context, _ string, _ []string) error {
		if concurrentForAcc.Add(1) > 1 {
			overlapDetected.Store(true)
		}
		defer concurrentForAcc.Add(-1)
		firstOnce.Do(func() {
			close(firstEntered)
			<-releaseFirst
		})
		return nil
	}

	coord, err := NewCoordinator(bus, rebuilder, Config{
		InstanceID:        "replica-coord",
		ReconcileInterval: time.Hour,
		WorkerCount:       4,
	})
	require.NoError(t, err)
	require.NoError(t, coord.Start(ctx))
	t.Cleanup(coord.Stop)

	coord.RegisterLocalPeer("acc-1", "peer-1")
	coord.MarkAccountDirty("acc-1")

	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("hint worker did not start rebuild")
	}

	// Trigger ReconcileOnce while acc-1 is already in-flight. It must not overlap;
	// instead it marks acc-1 dirty for a follow-up rebuild once the active rebuild completes.
	coord.ReconcileOnce(ctx, ReconcileReasonManual)
	assert.False(t, overlapDetected.Load(), "ReconcileOnce must not overlap with an in-flight rebuild for the same account")

	close(releaseFirst)
	require.Eventually(t, func() bool {
		return rebuilder.rebuildCount() == 2
	}, 2*time.Second, 10*time.Millisecond, "deferred reconcile must run as follow-up rebuild after in-flight finishes")
	assert.False(t, overlapDetected.Load())
}

func TestCoordinatorConcurrentStartStopRace(t *testing.T) {
	for range 20 {
		bus := newFakeBus()
		rebuilder := &fakeRebuilder{
			onRebuild: func(ctx context.Context, _ string, _ []string) error {
				select {
				case <-time.After(5 * time.Millisecond):
				case <-ctx.Done():
				}
				return nil
			},
		}
		coord, err := NewCoordinator(bus, rebuilder, Config{
			InstanceID:        "replica-race",
			ReconcileInterval: 10 * time.Millisecond,
			WorkerCount:       2,
		})
		require.NoError(t, err)
		coord.RegisterLocalPeer("acc-1", "peer-1")

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = coord.Start(context.Background())
		}()
		go func() {
			defer wg.Done()
			coord.Stop()
		}()
		wg.Wait()
		coord.Stop()
	}
}

func TestCoordinatorPublishFailureMarksLocalPeersDirty(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilder := &fakeRebuilder{}

	coord, err := NewCoordinator(bus, rebuilder, Config{InstanceID: "replica-a", ReconcileInterval: time.Hour})
	require.NoError(t, err)
	require.NoError(t, coord.Start(ctx))
	t.Cleanup(coord.Stop)

	coord.RegisterLocalPeer("acc-1", "peer-local")
	bus.setPublishErr(errors.New("nats disconnected"))

	coord.PublishAccountUpdated(ctx, "acc-1", "policy", "update")

	require.Eventually(t, func() bool {
		return rebuilder.rebuildCount() == 1
	}, 2*time.Second, 10*time.Millisecond, "publish failure must mark local peers dirty and trigger local rebuild")

	stats := coord.Stats()
	assert.Equal(t, int64(1), stats.HintsPublishErrors)
	assert.Equal(t, int64(0), stats.HintsPublished)
}

func TestCoordinatorSlowStreamOverflowResyncAndDisconnect(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	updateMgr := update_channel.NewPeersUpdateManager(nil)

	rebuilder := &fakeRebuilder{
		onDisconnect: func(dCtx context.Context, _ string, peerIDs []string) {
			updateMgr.CloseChannels(dCtx, peerIDs)
		},
	}

	coord, err := NewCoordinator(bus, rebuilder, Config{
		InstanceID:                  "replica-a",
		ReconcileInterval:           time.Hour,
		MaxOverflowBeforeDisconnect: 2,
	})
	require.NoError(t, err)

	// Wire overflow callback just like BaseServer does in HA mode.
	updateMgr.SetOnOverflow(coord.HandleStreamOverflow)

	// Block rebuild so first overflow stays pending while second overflow hits.
	rebuildStarted := make(chan struct{})
	releaseRebuild := make(chan struct{})
	var rebuildOnce sync.Once
	rebuilder.onRebuild = func(_ context.Context, _ string, _ []string) error {
		rebuildOnce.Do(func() {
			close(rebuildStarted)
			<-releaseRebuild
		})
		return nil
	}

	require.NoError(t, coord.Start(ctx))
	t.Cleanup(coord.Stop)

	ch := updateMgr.CreateChannel(ctx, "peer-slow")
	coord.RegisterLocalPeer("acc-1", "peer-slow")

	// Fill the 100-slot update channel completely.
	for range cap(ch) {
		updateMgr.SendUpdate(ctx, "peer-slow", &network_map.UpdateMessage{})
	}
	assert.Equal(t, int64(0), coord.Stats().StreamOverflows)

	// 1st overflow: marks peer dirty for resync, does NOT disconnect yet.
	updateMgr.SendUpdate(ctx, "peer-slow", &network_map.UpdateMessage{})
	select {
	case <-rebuildStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("1st overflow must trigger coalesced resync")
	}
	assert.True(t, updateMgr.HasChannel("peer-slow"), "1st overflow must not disconnect yet")
	assert.Equal(t, int64(1), coord.Stats().StreamOverflows)
	assert.Equal(t, int64(0), coord.Stats().SlowStreamDisconnects)

	// 2nd consecutive overflow while stream is still full: disconnects stuck peer.
	updateMgr.SendUpdate(ctx, "peer-slow", &network_map.UpdateMessage{})
	close(releaseRebuild)

	assert.False(t, updateMgr.HasChannel("peer-slow"), "repeated overflow must close slow peer channel so peer reconnects")
	assert.Equal(t, int64(2), coord.Stats().StreamOverflows)
	assert.Equal(t, int64(1), coord.Stats().SlowStreamDisconnects)
}

func TestCoordinatorReconciliationStartupPeriodicAndRealNATSReconnect(t *testing.T) {
	ctx := context.Background()
	addr := reserveTCPAddr(t)
	srv1 := startMiniNATS(t, addr)

	client, err := hanats.Connect(hanats.Config{
		Endpoints:      "nats://" + addr,
		Name:           "test-fanout-reconcile",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 300 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	require.Eventually(t, func() bool {
		return client.Status().Connected
	}, 2*time.Second, 20*time.Millisecond)

	rebuilder := &fakeRebuilder{}
	coord, err := NewCoordinator(NewNATSBus(client), rebuilder, Config{
		InstanceID:        "replica-reconcile",
		ReconcileInterval: 80 * time.Millisecond,
		DisableJitter:     true,
	})
	require.NoError(t, err)

	// Register a local peer before Start to observe startup reconciliation.
	coord.RegisterLocalPeer("acc-1", "peer-1")
	require.NoError(t, coord.Start(ctx))
	t.Cleanup(coord.Stop)

	// Startup reconcile ran synchronously inside Start.
	assert.GreaterOrEqual(t, coord.Stats().ReconcileRuns, int64(1))
	assert.GreaterOrEqual(t, rebuilder.rebuildCount(), 1)

	// Periodic reconcile advances runs automatically.
	runsAfterStartup := coord.Stats().ReconcileRuns
	require.Eventually(t, func() bool {
		return coord.Stats().ReconcileRuns >= runsAfterStartup+2
	}, 2*time.Second, 20*time.Millisecond, "periodic reconcile must run on reconcileInterval")

	// Restart NATS server and verify reconnect triggers reconciliation and restores hints.
	srv1.stop()
	require.Eventually(t, func() bool {
		return !client.Status().Connected
	}, 2*time.Second, 20*time.Millisecond)

	runsBeforeReconnect := coord.Stats().ReconcileRuns
	srv2 := startMiniNATS(t, addr)
	t.Cleanup(srv2.stop)

	require.Eventually(t, func() bool {
		return client.Status().Connected && coord.Stats().ReconcileRuns > runsBeforeReconnect
	}, 3*time.Second, 20*time.Millisecond, "NATS reconnect must trigger reconciliation")

	// Verify hint delivery works again over real NATS after reconnect.
	senderClient, err := hanats.Connect(hanats.Config{
		Endpoints:      "nats://" + addr,
		Name:           "test-fanout-sender",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 300 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = senderClient.Close() })
	require.Eventually(t, func() bool { return senderClient.Status().Connected }, 2*time.Second, 20*time.Millisecond)

	sender, err := NewCoordinator(NewNATSBus(senderClient), &fakeRebuilder{}, Config{
		InstanceID:        "replica-sender",
		ReconcileInterval: time.Hour,
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		sender.PublishPeersUpdated(ctx, "acc-1", []PeerID{"peer-1"}, "route", "update")
		return coord.Stats().HintsReceived >= 1
	}, 3*time.Second, 30*time.Millisecond, "hints must flow across real NATS after reconnect")

	// Idempotent stop must cleanly exit without race or hang.
	coord.Stop()
	coord.Stop()
}

func reserveTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

type miniNATSSub struct {
	conn    net.Conn
	writeMu *sync.Mutex
	sid     string
	pattern string
}

type miniNATS struct {
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]*sync.Mutex
	subs     map[string]miniNATSSub // connKey|sid -> sub
	closed   bool
	wg       sync.WaitGroup
}

func startMiniNATS(t *testing.T, addr string) *miniNATS {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	m := &miniNATS{
		listener: ln,
		conns:    make(map[net.Conn]*sync.Mutex),
		subs:     make(map[string]miniNATSSub),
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

func (m *miniNATS) writeConn(conn net.Conn, writeMu *sync.Mutex, data []byte) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	_, err := conn.Write(data)
	return err
}

func (m *miniNATS) serve(conn net.Conn, writeMu *sync.Mutex) {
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
	info := fmt.Sprintf("INFO {\"server_id\":\"mini-fanout\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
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
				m.subs[connKey+"|"+sid] = miniNATSSub{conn: conn, writeMu: writeMu, sid: sid, pattern: pattern}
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
			size, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil || size < 0 {
				return
			}
			buf := make([]byte, size+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			m.deliver(subj, buf[:size])
		}
	}
}

func (m *miniNATS) deliver(subj string, payload []byte) {
	m.mu.Lock()
	var targets []miniNATSSub
	for _, sub := range m.subs {
		if matchNATSSubject(sub.pattern, subj) {
			targets = append(targets, sub)
		}
	}
	m.mu.Unlock()

	for _, target := range targets {
		frame := fmt.Sprintf("MSG %s %s %d\r\n", subj, target.sid, len(payload))
		msg := make([]byte, 0, len(frame)+len(payload)+2)
		msg = append(msg, frame...)
		msg = append(msg, payload...)
		msg = append(msg, '\r', '\n')
		_ = m.writeConn(target.conn, target.writeMu, msg)
	}
}

func (m *miniNATS) stop() {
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

func TestCoordinatorFlowConfigAndCacheInvalidationFanout(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()

	rebuilderA := &fakeRebuilder{}
	rebuilderB := &fakeRebuilder{}

	coordA, err := NewCoordinator(bus, rebuilderA, Config{
		InstanceID:        lease.InstanceID("replica-a"),
		ReconcileInterval: time.Hour,
		DisableJitter:     true,
	})
	require.NoError(t, err)
	coordB, err := NewCoordinator(bus, rebuilderB, Config{
		InstanceID:        lease.InstanceID("replica-b"),
		ReconcileInterval: time.Hour,
		DisableJitter:     true,
	})
	require.NoError(t, err)

	var aFlowCalls atomic.Int32
	bFlowCh := make(chan AccountID, 4)
	bCacheCh := make(chan AccountID, 8)

	coordA.RegisterFlowConfigUpdater(func(_ context.Context, _ AccountID) {
		aFlowCalls.Add(1)
	})
	coordB.RegisterFlowConfigUpdater(func(_ context.Context, accountID AccountID) {
		bFlowCh <- accountID
	})
	coordB.RegisterCacheInvalidator(func(_ context.Context, accountID AccountID) {
		bCacheCh <- accountID
	})

	coordB.RegisterLocalPeer("acc-flow", "peer-b1")

	require.NoError(t, coordA.Start(ctx))
	t.Cleanup(coordA.Stop)
	require.NoError(t, coordB.Start(ctx))
	t.Cleanup(coordB.Stop)

	// Drain startup reconcile invalidation if any.
	for len(bCacheCh) > 0 {
		<-bCacheCh
	}
	rebuildsBefore := rebuilderB.rebuildCount()

	// FlowConfig update from A triggers FlowConfigUpdater and cache invalidation on B,
	// while A ignores its own hint.
	coordA.PublishFlowConfigUpdated(ctx, "acc-flow")
	select {
	case got := <-bFlowCh:
		assert.Equal(t, AccountID("acc-flow"), got)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for FlowConfigUpdater on remote replica")
	}
	select {
	case got := <-bCacheCh:
		assert.Equal(t, AccountID("acc-flow"), got)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cache invalidator on FlowConfig update")
	}
	assert.Equal(t, int32(0), aFlowCalls.Load(), "origin replica must ignore its own FlowConfig hint")

	// Cache invalidation hint from A invalidates B's caches without triggering network map rebuilds.
	coordA.PublishCacheInvalidated(ctx, "acc-es", "event_streaming", "update")
	select {
	case got := <-bCacheCh:
		assert.Equal(t, AccountID("acc-es"), got)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cache invalidator on cache_invalidated hint")
	}
	assert.Equal(t, rebuildsBefore, rebuilderB.rebuildCount(), "cache_invalidated hint must not trigger peer map rebuilds")
}

func TestHintEncodeDecodeFlowConfigAndCacheInvalidated(t *testing.T) {
	for _, kind := range []HintKind{HintKindFlowConfigUpdated, HintKindCacheInvalidated} {
		raw, err := (Hint{
			Version:          HintProtocolVersion,
			Kind:             kind,
			AccountID:        "acc-1",
			OriginInstanceID: lease.InstanceID("inst-1"),
		}).Encode()
		require.NoError(t, err)

		decoded, err := DecodeHint(raw)
		require.NoError(t, err)
		assert.Equal(t, kind, decoded.Kind)
		assert.Equal(t, AccountID("acc-1"), decoded.AccountID)
	}
}
