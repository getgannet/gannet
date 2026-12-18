package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/signal/proto"
	signaldispatcher "github.com/netbirdio/netbird/signal/dispatcher"
)

type testStream struct {
	proto.SignalExchange_ConnectStreamServer
	ctx        context.Context
	headerSent chan metadata.MD
	received   chan *proto.EncryptedMessage
}

func newTestStream(ctx context.Context, peerID string) *testStream {
	return &testStream{
		ctx:        metadata.NewIncomingContext(ctx, metadata.Pairs(proto.HeaderId, peerID)),
		headerSent: make(chan metadata.MD, 1),
		received:   make(chan *proto.EncryptedMessage, 8),
	}
}

func (s *testStream) Context() context.Context { return s.ctx }

func (s *testStream) SendHeader(md metadata.MD) error {
	select {
	case s.headerSent <- md:
	default:
	}
	return nil
}

func (s *testStream) Send(msg *proto.EncryptedMessage) error {
	s.received <- msg
	return nil
}

type sharedFakeSub struct {
	bus     *sharedFakeBus
	subject string
	id      uint64
	active  atomic.Bool
}

func (s *sharedFakeSub) Unsubscribe() error {
	if !s.active.Swap(false) {
		return nil
	}
	s.bus.removeSub(s.subject, s.id)
	return nil
}

type sharedFakeBus struct {
	mu             sync.RWMutex
	nextID         uint64
	subs           map[string]map[uint64]func([]byte)
	publishedCount atomic.Int64
	onSubscribe    func(subject string)
}

func newSharedFakeBus() *sharedFakeBus {
	return &sharedFakeBus{
		subs: make(map[string]map[uint64]func([]byte)),
	}
}

func (b *sharedFakeBus) Publish(subject string, data []byte) error {
	b.mu.RLock()
	var handlers []func([]byte)
	for _, fn := range b.subs[subject] {
		handlers = append(handlers, fn)
	}
	b.mu.RUnlock()

	b.publishedCount.Add(1)
	cp := append([]byte(nil), data...)
	for _, fn := range handlers {
		fn(cp)
	}
	return nil
}

func (b *sharedFakeBus) Subscribe(subject string, handler func(data []byte)) (signaldispatcher.Subscription, error) {
	b.mu.RLock()
	hook := b.onSubscribe
	b.mu.RUnlock()
	if hook != nil {
		hook(subject)
	}

	b.mu.Lock()
	b.nextID++
	id := b.nextID
	if b.subs[subject] == nil {
		b.subs[subject] = make(map[uint64]func([]byte))
	}
	b.subs[subject][id] = handler
	b.mu.Unlock()

	sub := &sharedFakeSub{bus: b, subject: subject, id: id}
	sub.active.Store(true)
	return sub, nil
}

func (b *sharedFakeBus) removeSub(subject string, id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := b.subs[subject]; m != nil {
		delete(m, id)
		if len(m) == 0 {
			delete(b.subs, subject)
		}
	}
}

func (b *sharedFakeBus) RegisterReconnectHandler(func()) func() {
	return func() {}
}

func (b *sharedFakeBus) totalSubscriptions() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := 0
	for _, m := range b.subs {
		total += len(m)
	}
	return total
}

func TestCrossInstanceSignalRoutingViaNATSDispatcher(t *testing.T) {
	bus := newSharedFakeBus()

	meter1 := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("signal-1")
	meter2 := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("signal-2")

	disp1, err := signaldispatcher.NewNATSDispatcher(context.Background(), meter1, bus, signaldispatcher.WithPeerQueueSize(16))
	require.NoError(t, err)
	disp2, err := signaldispatcher.NewNATSDispatcher(context.Background(), meter2, bus, signaldispatcher.WithPeerQueueSize(16))
	require.NoError(t, err)

	srv1, err := NewServerWithOptions(context.Background(), meter1, WithMessageDispatcher(disp1))
	require.NoError(t, err)
	t.Cleanup(srv1.Stop)

	srv2, err := NewServerWithOptions(context.Background(), meter2, WithMessageDispatcher(disp2))
	require.NoError(t, err)
	t.Cleanup(srv2.Stop)

	peerA := testPeerKey(t)
	peerB := testPeerKey(t)

	ctxA, cancelA := context.WithCancel(context.Background())
	t.Cleanup(cancelA)
	streamA := newTestStream(ctxA, peerA)

	ctxB, cancelB := context.WithCancel(context.Background())
	t.Cleanup(cancelB)
	streamB := newTestStream(ctxB, peerB)

	doneA := make(chan error, 1)
	go func() { doneA <- srv1.ConnectStream(streamA) }()
	doneB := make(chan error, 1)
	go func() { doneB <- srv2.ConnectStream(streamB) }()

	// Wait until both streams finish registration and send the registered header.
	select {
	case <-streamA.headerSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Peer A registration on Instance 1")
	}
	select {
	case <-streamB.headerSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Peer B registration on Instance 2")
	}
	assert.Equal(t, 2, bus.totalSubscriptions())

	// Peer A sends to Peer B via Instance 1 -> must arrive on Peer B's stream on Instance 2.
	_, err = srv1.Send(context.Background(), &proto.EncryptedMessage{
		Key:       peerA,
		RemoteKey: peerB,
		Body:      []byte("a-to-b"),
	})
	require.NoError(t, err)

	select {
	case got := <-streamB.received:
		assert.Equal(t, peerA, got.Key)
		assert.Equal(t, peerB, got.RemoteKey)
		assert.Equal(t, []byte("a-to-b"), got.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("Peer B on Instance 2 did not receive message from Peer A on Instance 1")
	}

	// Peer B sends back to Peer A via Instance 2 -> must arrive on Peer A's stream on Instance 1.
	_, err = srv2.Send(context.Background(), &proto.EncryptedMessage{
		Key:       peerB,
		RemoteKey: peerA,
		Body:      []byte("b-to-a"),
	})
	require.NoError(t, err)

	select {
	case got := <-streamA.received:
		assert.Equal(t, peerB, got.Key)
		assert.Equal(t, peerA, got.RemoteKey)
		assert.Equal(t, []byte("b-to-a"), got.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("Peer A on Instance 1 did not receive message from Peer B on Instance 2")
	}

	// Local delivery on Instance 1 must bypass NATS completely.
	publishedBeforeLocal := bus.publishedCount.Load()
	_, err = srv1.Send(context.Background(), &proto.EncryptedMessage{
		Key:       peerA,
		RemoteKey: peerA,
		Body:      []byte("local-probe"),
	})
	require.NoError(t, err)
	select {
	case got := <-streamA.received:
		assert.Equal(t, []byte("local-probe"), got.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("Peer A did not receive local self-probe")
	}
	assert.Equal(t, publishedBeforeLocal, bus.publishedCount.Load(), "local peer delivery must not publish to NATS")

	// Cancel both streams and verify clean deregistration and unsubscribe.
	cancelA()
	cancelB()
	require.NoError(t, <-doneA)
	require.NoError(t, <-doneB)
	require.Eventually(t, func() bool {
		return bus.totalSubscriptions() == 0
	}, 2*time.Second, 10*time.Millisecond)
}

func TestServerDrainRejectsNewStreamsAndDisconnectsActivePeers(t *testing.T) {
	bus := newSharedFakeBus()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("signal-drain")
	disp, err := signaldispatcher.NewNATSDispatcher(context.Background(), meter, bus)
	require.NoError(t, err)

	srv, err := NewServerWithOptions(context.Background(), meter, WithMessageDispatcher(disp))
	require.NoError(t, err)
	t.Cleanup(srv.Stop)

	peerA := testPeerKey(t)
	ctxA, cancelA := context.WithCancel(context.Background())
	t.Cleanup(cancelA)
	streamA := newTestStream(ctxA, peerA)

	doneA := make(chan error, 1)
	go func() { doneA <- srv.ConnectStream(streamA) }()
	select {
	case <-streamA.headerSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Peer A registration")
	}

	// Start draining: new stream registrations must be rejected with Unavailable.
	srv.StartDraining()
	assert.True(t, srv.IsDraining())

	peerB := testPeerKey(t)
	streamB := newTestStream(context.Background(), peerB)
	err = srv.ConnectStream(streamB)
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))

	// Disconnect active peers: Peer A's ConnectStream must exit with Unavailable and deregister.
	srv.DisconnectPeers()
	select {
	case streamErr := <-doneA:
		require.Error(t, streamErr)
		assert.Equal(t, codes.Unavailable, status.Code(streamErr))
	case <-time.After(2 * time.Second):
		t.Fatal("active peer stream did not exit during drain")
	}

	assert.False(t, srv.registry.IsPeerRegistered(peerA))
	// DisconnectPeers must tear down NATS subscriptions on its own, without needing srv.Stop().
	require.Eventually(t, func() bool {
		return bus.totalSubscriptions() == 0
	}, 2*time.Second, 10*time.Millisecond, "DisconnectPeers must tear down peer NATS subscriptions before Stop")

	srv.Stop()
}

func TestSupersededStreamCannotStripNewerSubscription(t *testing.T) {
	bus := newSharedFakeBus()
	peerA := testPeerKey(t)
	sender := testPeerKey(t)

	firstSubEntered := make(chan struct{})
	releaseFirstSub := make(chan struct{})
	var subCalls atomic.Int32
	bus.onSubscribe = func(_ string) {
		if subCalls.Add(1) == 1 {
			close(firstSubEntered)
			<-releaseFirstSub
		}
	}

	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader())).Meter("signal-rereg")
	disp, err := signaldispatcher.NewNATSDispatcher(context.Background(), meter, bus)
	require.NoError(t, err)
	srv, err := NewServerWithOptions(context.Background(), meter, WithMessageDispatcher(disp))
	require.NoError(t, err)
	t.Cleanup(srv.Stop)

	ctx1, cancel1 := context.WithCancel(context.Background())
	t.Cleanup(cancel1)
	stream1 := newTestStream(ctx1, peerA)
	done1 := make(chan error, 1)
	go func() { done1 <- srv.ConnectStream(stream1) }()

	// Wait until Stream 1 is paused inside bus.Subscribe after registering in s.registry.
	select {
	case <-firstSubEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Stream 1 to enter Subscribe")
	}

	// Ensure Stream 2 gets a strictly newer StreamID (UnixNano) and supersedes Stream 1.
	time.Sleep(time.Millisecond)
	ctx2, cancel2 := context.WithCancel(context.Background())
	t.Cleanup(cancel2)
	stream2 := newTestStream(ctx2, peerA)
	done2 := make(chan error, 1)
	go func() { done2 <- srv.ConnectStream(stream2) }()

	select {
	case <-stream2.headerSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Stream 2 registration")
	}

	// Release Stream 1's delayed Subscribe. Its listenCtx was already cancelled by
	// Stream 2's registry takeover, so Stream 1 must abort without stripping Stream 2's sub.
	close(releaseFirstSub)
	select {
	case err1 := <-done1:
		require.Error(t, err1)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for superseded Stream 1 to exit")
	}

	require.Eventually(t, func() bool {
		return bus.totalSubscriptions() == 1
	}, 2*time.Second, 10*time.Millisecond, "Stream 2 must keep its active NATS subscription")

	// Publish directly via dispatcher (simulating a remote Signal replica) and verify Stream 2 receives it.
	_, err = disp.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       sender,
		RemoteKey: peerA,
		Body:      []byte("for-stream-2"),
	})
	require.NoError(t, err)

	select {
	case got := <-stream2.received:
		assert.Equal(t, []byte("for-stream-2"), got.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("Stream 2 did not receive cross-instance message after Stream 1 exited")
	}

	cancel2()
	require.NoError(t, <-done2)
}
