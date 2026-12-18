package dispatcher

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	gproto "google.golang.org/protobuf/proto"

	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/metrics/metricstest"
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
	subscribeErr      error
	onSubscribe       func(subject string)
	publishedCount    atomic.Int64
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
	defer b.mu.Unlock()
	b.publishErr = err
}

func (b *fakeBus) setSubscribeErr(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subscribeErr = err
}

func (b *fakeBus) Publish(subject string, data []byte) error {
	b.mu.RLock()
	pubErr := b.publishErr
	if pubErr != nil {
		b.mu.RUnlock()
		return pubErr
	}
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

func (b *fakeBus) setOnSubscribe(fn func(subject string)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onSubscribe = fn
}

func (b *fakeBus) Subscribe(subject string, handler func(data []byte)) (Subscription, error) {
	b.mu.RLock()
	hook := b.onSubscribe
	b.mu.RUnlock()
	if hook != nil {
		hook(subject)
	}

	b.mu.Lock()
	if b.subscribeErr != nil {
		err := b.subscribeErr
		b.mu.Unlock()
		return nil, err
	}
	b.nextID++
	id := b.nextID
	if b.subs[subject] == nil {
		b.subs[subject] = make(map[uint64]func([]byte))
	}
	b.subs[subject][id] = handler
	b.mu.Unlock()

	sub := &fakeSub{bus: b, subject: subject, id: id}
	sub.active.Store(true)
	return sub, nil
}

func (b *fakeBus) removeSub(subject string, id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := b.subs[subject]; m != nil {
		delete(m, id)
		if len(m) == 0 {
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

	return func() {
		b.mu.Lock()
		delete(b.reconnectHandlers, id)
		b.mu.Unlock()
	}
}

func (b *fakeBus) triggerReconnect() {
	b.mu.RLock()
	handlers := make([]func(), 0, len(b.reconnectHandlers))
	for _, fn := range b.reconnectHandlers {
		handlers = append(handlers, fn)
	}
	b.mu.RUnlock()

	for _, fn := range handlers {
		fn()
	}
}

func (b *fakeBus) dropAllSubscriptionsAndReconnect() {
	b.mu.Lock()
	clear(b.subs)
	handlers := make([]func(), 0, len(b.reconnectHandlers))
	for _, fn := range b.reconnectHandlers {
		handlers = append(handlers, fn)
	}
	b.mu.Unlock()

	for _, fn := range handlers {
		fn()
	}
}

func (b *fakeBus) subscriptionCount(subject string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs[subject])
}

func (b *fakeBus) totalSubscriptions() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := 0
	for _, m := range b.subs {
		total += len(m)
	}
	return total
}

type mockCloser struct {
	calls atomic.Int32
}

func (m *mockCloser) Close() error {
	m.calls.Add(1)
	return nil
}

func TestNATSDispatcher_PublishSubscribeAndCancel(t *testing.T) {
	bus := newFakeBus()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")

	d, err := NewNATSDispatcher(context.Background(), meter, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	sender := testPeerKey(t)
	receiver := testPeerKey(t)
	subj, err := PeerSubject(receiver)
	require.NoError(t, err)

	peerCtx, peerCancel := context.WithCancel(context.Background())
	received := make(chan *proto.EncryptedMessage, 4)

	err = d.ListenForMessages(peerCtx, receiver, func(_ context.Context, msg *proto.EncryptedMessage) {
		received <- msg
	})
	require.NoError(t, err)
	assert.Equal(t, 1, bus.subscriptionCount(subj))

	msg := &proto.EncryptedMessage{Key: sender, RemoteKey: receiver, Body: []byte("hello-ha")}
	resp, err := d.SendMessage(context.Background(), msg)
	require.NoError(t, err)
	require.NotNil(t, resp)

	select {
	case got := <-received:
		assert.Equal(t, sender, got.Key)
		assert.Equal(t, receiver, got.RemoteKey)
		assert.Equal(t, []byte("hello-ha"), got.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dispatched message")
	}

	// Cancel peer context and verify subscription is removed cleanly.
	peerCancel()
	require.Eventually(t, func() bool {
		return bus.subscriptionCount(subj) == 0
	}, 2*time.Second, 10*time.Millisecond)

	// Sending after subscriber leaves succeeds from NATS Core's point of view
	// (at-most-once delivery; missing subscriber is not reported to sender).
	resp, err = d.SendMessage(context.Background(), msg)
	require.NoError(t, err)
	require.NotNil(t, resp)
}

func TestNATSDispatcher_BoundedQueueDropsAndRecordsMetric(t *testing.T) {
	bus := newFakeBus()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")

	const queueLimit = 3
	d, err := NewNATSDispatcher(context.Background(), meter, bus, WithPeerQueueSize(queueLimit))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })
	assert.Equal(t, queueLimit, d.PeerQueueSize())

	sender := testPeerKey(t)
	receiver := testPeerKey(t)

	inHandler := make(chan struct{})
	releaseHandler := make(chan struct{})
	var deliveredMu sync.Mutex
	var delivered []string

	err = d.ListenForMessages(context.Background(), receiver, func(_ context.Context, msg *proto.EncryptedMessage) {
		deliveredMu.Lock()
		first := len(delivered) == 0
		delivered = append(delivered, string(msg.Body))
		deliveredMu.Unlock()
		if first {
			close(inHandler)
			<-releaseHandler
		}
	})
	require.NoError(t, err)

	// First message enters handler and blocks it.
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{Key: sender, RemoteKey: receiver, Body: []byte("m0")})
	require.NoError(t, err)
	<-inHandler

	// Next queueLimit messages fill the bounded buffer; 4 more overflow and must drop.
	const overflowCount = 4
	for i := 1; i <= queueLimit+overflowCount; i++ {
		resp, sendErr := d.SendMessage(context.Background(), &proto.EncryptedMessage{
			Key:       sender,
			RemoteKey: receiver,
			Body:      []byte(fmt.Sprintf("m%d", i)),
		})
		// Full remote queue must NOT be reported as a sender error.
		require.NoError(t, sendErr)
		require.NotNil(t, resp)
	}

	rm := metricstest.Collect(t, reader)
	assert.Equal(t, map[string]int64{"": overflowCount}, metricstest.SumByAttribute(t, rm, "dispatcher_messages_dropped_total", ""))

	// Unblock handler and verify m0..m3 were delivered in order.
	close(releaseHandler)
	require.Eventually(t, func() bool {
		deliveredMu.Lock()
		defer deliveredMu.Unlock()
		return len(delivered) == 1+queueLimit
	}, 2*time.Second, 10*time.Millisecond)

	deliveredMu.Lock()
	assert.Equal(t, []string{"m0", "m1", "m2", "m3"}, delivered)
	deliveredMu.Unlock()
}

func TestNATSDispatcher_PublishTransportErrorRedactedAndReturned(t *testing.T) {
	bus := newFakeBus()
	bus.setPublishErr(errors.New("dial nats://svc:topsecret@nats-1:4222: connection reset"))

	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")

	d, err := NewNATSDispatcher(context.Background(), meter, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	resp, err := d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       testPeerKey(t),
		RemoteKey: testPeerKey(t),
		Body:      []byte("payload"),
	})
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.NotContains(t, err.Error(), "topsecret", "publish error must redact NATS credentials")

	rm := metricstest.Collect(t, reader)
	assert.Equal(t, map[string]int64{"": 1}, metricstest.SumByAttribute(t, rm, "dispatcher_publish_failures_total", ""))
}

func TestNATSDispatcher_SubscribeErrorRedactedAndCleansUp(t *testing.T) {
	bus := newFakeBus()
	bus.setSubscribeErr(errors.New("subscribe nats://svc:subsecret@nats-1:4222: permission denied"))

	d, err := NewNATSDispatcher(context.Background(), nil, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	err = d.ListenForMessages(context.Background(), testPeerKey(t), func(context.Context, *proto.EncryptedMessage) {})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "subsecret", "subscribe error must redact NATS credentials")
	assert.Equal(t, 0, bus.totalSubscriptions())
}

func TestNATSDispatcher_ReconnectResubscribesConnectedPeers(t *testing.T) {
	bus := newFakeBus()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")

	d, err := NewNATSDispatcher(context.Background(), meter, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	peer1 := testPeerKey(t)
	peer2 := testPeerKey(t)
	sender := testPeerKey(t)

	got1 := make(chan *proto.EncryptedMessage, 2)
	got2 := make(chan *proto.EncryptedMessage, 2)

	require.NoError(t, d.ListenForMessages(context.Background(), peer1, func(_ context.Context, msg *proto.EncryptedMessage) {
		got1 <- msg
	}))
	require.NoError(t, d.ListenForMessages(context.Background(), peer2, func(_ context.Context, msg *proto.EncryptedMessage) {
		got2 <- msg
	}))
	require.Equal(t, 2, bus.totalSubscriptions())

	// Simulate NATS losing subscriptions on disconnect and then reconnecting.
	bus.dropAllSubscriptionsAndReconnect()

	assert.Equal(t, 2, bus.totalSubscriptions(), "all connected peers must be resubscribed after reconnect")

	rm := metricstest.Collect(t, reader)
	assert.Equal(t, map[string]int64{"": 2}, metricstest.SumByAttribute(t, rm, "dispatcher_reconnect_resubscribes_total", ""))

	// Verify both peers receive messages after reconnect.
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{Key: sender, RemoteKey: peer1, Body: []byte("after-1")})
	require.NoError(t, err)
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{Key: sender, RemoteKey: peer2, Body: []byte("after-2")})
	require.NoError(t, err)

	select {
	case msg := <-got1:
		assert.Equal(t, []byte("after-1"), msg.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("peer1 did not receive message after reconnect")
	}
	select {
	case msg := <-got2:
		assert.Equal(t, []byte("after-2"), msg.Body)
	case <-time.After(2 * time.Second):
		t.Fatal("peer2 did not receive message after reconnect")
	}
}

func TestNATSDispatcher_RejectsInvalidPeerKeyBeforeBus(t *testing.T) {
	bus := newFakeBus()
	d, err := NewNATSDispatcher(context.Background(), nil, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       testPeerKey(t),
		RemoteKey: "not.a.valid.key.*",
	})
	require.ErrorIs(t, err, ErrInvalidPeerKey)
	assert.Equal(t, int64(0), bus.publishedCount.Load())

	err = d.ListenForMessages(context.Background(), "bad.peer.>", func(context.Context, *proto.EncryptedMessage) {})
	require.ErrorIs(t, err, ErrInvalidPeerKey)
	assert.Equal(t, 0, bus.totalSubscriptions())
}

func TestNATSDispatcher_CloseIdempotentAndConcurrentStress(t *testing.T) {
	bus := newFakeBus()
	owned := &mockCloser{}
	d, err := NewNATSDispatcher(context.Background(), nil, bus, WithPeerQueueSize(4), WithOwnedCloser(owned))
	require.NoError(t, err)

	peers := make([]string, 8)
	for i := range peers {
		peers[i] = testPeerKey(t)
	}
	sender := testPeerKey(t)

	var wg sync.WaitGroup
	// Concurrent listeners registering, cancelling, and re-registering.
	for i := range peers {
		wg.Add(1)
		go func(peerKey string) {
			defer wg.Done()
			for range 5 {
				ctx, cancel := context.WithCancel(context.Background())
				_ = d.ListenForMessages(ctx, peerKey, func(context.Context, *proto.EncryptedMessage) {})
				time.Sleep(time.Millisecond)
				cancel()
			}
		}(peers[i])
	}

	// Concurrent publishers.
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 20 {
				_, _ = d.SendMessage(context.Background(), &proto.EncryptedMessage{
					Key:       sender,
					RemoteKey: peers[(idx+j)%len(peers)],
					Body:      []byte("stress"),
				})
			}
		}(i)
	}

	// Concurrent reconnect triggers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 3 {
			time.Sleep(2 * time.Millisecond)
			bus.dropAllSubscriptionsAndReconnect()
		}
	}()

	time.Sleep(5 * time.Millisecond)

	// Concurrent Close calls.
	var closeWG sync.WaitGroup
	for range 4 {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			assert.NoError(t, d.Close())
		}()
	}
	closeWG.Wait()
	wg.Wait()

	assert.Equal(t, int32(1), owned.calls.Load(), "owned closer must be closed exactly once")
	assert.Equal(t, 0, bus.totalSubscriptions(), "all subscriptions must be cleaned up after Close")

	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{Key: sender, RemoteKey: peers[0]})
	assert.ErrorIs(t, err, ErrClosed)
	err = d.ListenForMessages(context.Background(), peers[0], func(context.Context, *proto.EncryptedMessage) {})
	assert.ErrorIs(t, err, ErrClosed)
}

type blockingCloser struct {
	entered chan struct{}
	release chan struct{}
	err     error
	calls   atomic.Int32
}

func (c *blockingCloser) Close() error {
	c.calls.Add(1)
	close(c.entered)
	<-c.release
	return c.err
}

func TestNATSDispatcher_ConcurrentCloseWaitsAndSharesError(t *testing.T) {
	bus := newFakeBus()
	wantErr := errors.New("close failed")
	closer := &blockingCloser{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		err:     wantErr,
	}

	d, err := NewNATSDispatcher(context.Background(), nil, bus, WithOwnedCloser(closer))
	require.NoError(t, err)

	const callers = 4
	results := make(chan error, callers)
	for range callers {
		go func() {
			results <- d.Close()
		}()
	}

	// Wait until the single teardown reaches ownedCloser.Close.
	select {
	case <-closer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ownedCloser.Close")
	}

	// No concurrent Close caller may return before teardown finishes.
	select {
	case err := <-results:
		t.Fatalf("concurrent Close returned early with err=%v before teardown completed", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(closer.release)
	for range callers {
		select {
		case gotErr := <-results:
			assert.ErrorIs(t, gotErr, wantErr, "every concurrent Close caller must receive the same teardown error")
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for concurrent Close caller")
		}
	}
	assert.Equal(t, int32(1), closer.calls.Load())
}

func TestNATSDispatcher_CloseWaitsForInFlightResubscribe(t *testing.T) {
	bus := newFakeBus()
	owned := &mockCloser{}
	d, err := NewNATSDispatcher(context.Background(), nil, bus, WithOwnedCloser(owned))
	require.NoError(t, err)

	peerKey := testPeerKey(t)
	require.NoError(t, d.ListenForMessages(context.Background(), peerKey, func(context.Context, *proto.EncryptedMessage) {}))

	inResubscribe := make(chan struct{})
	releaseResubscribe := make(chan struct{})
	bus.setOnSubscribe(func(_ string) {
		close(inResubscribe)
		<-releaseResubscribe
	})

	resubDone := make(chan struct{})
	go func() {
		defer close(resubDone)
		bus.triggerReconnect()
	}()

	select {
	case <-inResubscribe:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resubscribeAll to enter Subscribe")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- d.Close()
	}()

	// Close must wait for resubscribeAll to finish before closing ownedCloser or returning.
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned early (err=%v) while resubscribeAll was still in flight", err)
	case <-time.After(50 * time.Millisecond):
	}
	assert.Equal(t, int32(0), owned.calls.Load(), "ownedCloser must not close while resubscribeAll is still using the bus")

	close(releaseResubscribe)
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Close after resubscribeAll unblocked")
	}
	<-resubDone

	assert.Equal(t, int32(1), owned.calls.Load())
	assert.Equal(t, 0, bus.totalSubscriptions(), "resubscribeAll must clean up any subscription created during Close")
}

func TestNATSDispatcher_ListenForMessagesParentCtxCancelledReturnsNonNilErr(t *testing.T) {
	parentCtx, parentCancel := context.WithCancel(context.Background())
	bus := newFakeBus()
	d, err := NewNATSDispatcher(parentCtx, nil, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	parentCancel()

	err = d.ListenForMessages(context.Background(), testPeerKey(t), func(context.Context, *proto.EncryptedMessage) {})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, bus.totalSubscriptions())
}

func TestNATSDispatcher_ReconnectUnsubscribesBeforeResubscribing(t *testing.T) {
	bus := newFakeBus()
	d, err := NewNATSDispatcher(context.Background(), nil, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	peerKey := testPeerKey(t)
	subj, err := PeerSubject(peerKey)
	require.NoError(t, err)
	require.NoError(t, d.ListenForMessages(context.Background(), peerKey, func(context.Context, *proto.EncryptedMessage) {}))
	require.Equal(t, 1, bus.subscriptionCount(subj))

	// When resubscribeAll creates the new subscription, the old subscription must already be unsubscribed.
	var countDuringResub atomic.Int32
	countDuringResub.Store(-1)
	bus.setOnSubscribe(func(s string) {
		countDuringResub.Store(int32(bus.subscriptionCount(s)))
	})

	bus.triggerReconnect()
	assert.Equal(t, int32(0), countDuringResub.Load(), "old subscription must be unsubscribed before new subscription is created")
	assert.Equal(t, 1, bus.subscriptionCount(subj))
}

func TestNATSDispatcher_DropsMismatchedDestinationPayload(t *testing.T) {
	bus := newFakeBus()
	d, err := NewNATSDispatcher(context.Background(), nil, bus)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	peerA := testPeerKey(t)
	peerB := testPeerKey(t)
	sender := testPeerKey(t)
	subjA, err := PeerSubject(peerA)
	require.NoError(t, err)

	received := make(chan *proto.EncryptedMessage, 2)
	require.NoError(t, d.ListenForMessages(context.Background(), peerA, func(_ context.Context, msg *proto.EncryptedMessage) {
		received <- msg
	}))

	// Publish a spoofed payload addressed to peerB onto peerA's subject.
	spoofedBytes, err := gproto.Marshal(&proto.EncryptedMessage{
		Key:       sender,
		RemoteKey: peerB,
		Body:      []byte("spoofed"),
	})
	require.NoError(t, err)
	require.NoError(t, bus.Publish(subjA, spoofedBytes))

	// Follow with a valid payload addressed to peerA.
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       sender,
		RemoteKey: peerA,
		Body:      []byte("legit"),
	})
	require.NoError(t, err)

	select {
	case got := <-received:
		assert.Equal(t, peerA, got.RemoteKey)
		assert.Equal(t, []byte("legit"), got.Body, "spoofed mismatched payload must be dropped before delivery")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legitimate message")
	}
}

func TestClientBus_NoFallbackWhenNATSDisconnected(t *testing.T) {
	// Reserve an unused port so NATS starts in connecting/disconnected state.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	natsClient, err := hanats.Connect(hanats.Config{
		Endpoints:      "nats://svc:secret@" + addr,
		Name:           "test-signal-disconnected",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 100 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = natsClient.Close() })

	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	d, err := NewNATSDispatcher(context.Background(), meter, NewClientBus(natsClient))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	peerA := testPeerKey(t)
	peerB := testPeerKey(t)

	// Register a peer listener while NATS is initially unreachable.
	received := make(chan *proto.EncryptedMessage, 2)
	require.NoError(t, d.ListenForMessages(context.Background(), peerB, func(_ context.Context, msg *proto.EncryptedMessage) {
		received <- msg
	}))

	// While NATS is unavailable, SendMessage must fail with a transport error
	// instead of silently falling back to single-node local dispatch.
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       peerA,
		RemoteKey: peerB,
		Body:      []byte("cross-node-offline"),
	})
	require.ErrorIs(t, err, ErrNATSNotConnected)

	// Once a NATS server starts on addr, the deferred initial connect fires
	// reconnect handlers, resubscribes peerB, and delivers published messages.
	mini := startMiniNATS(t, addr)
	t.Cleanup(mini.stop)

	require.Eventually(t, func() bool {
		if !natsClient.Status().Connected {
			return false
		}
		rm := metricstest.Collect(t, reader)
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "dispatcher_reconnect_resubscribes_total" {
					return true
				}
			}
		}
		return false
	}, 3*time.Second, 20*time.Millisecond, "deferred initial connect must resubscribe connected peers")

	require.Eventually(t, func() bool {
		if _, pubErr := d.SendMessage(context.Background(), &proto.EncryptedMessage{
			Key:       peerA,
			RemoteKey: peerB,
			Body:      []byte("cross-node-online"),
		}); pubErr != nil {
			return false
		}
		select {
		case got := <-received:
			assert.Equal(t, peerA, got.Key)
			assert.Equal(t, peerB, got.RemoteKey)
			assert.Equal(t, []byte("cross-node-online"), got.Body)
			return true
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}, 3*time.Second, 20*time.Millisecond, "peer subscribed while NATS was down must receive messages once NATS comes online")
}

type miniNATSSub struct {
	conn    net.Conn
	writeMu *sync.Mutex
	sid     string
}

type miniNATS struct {
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]*sync.Mutex
	subs     map[string]map[string]miniNATSSub // subject -> connKey:sid -> sub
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
		subs:     make(map[string]map[string]miniNATSSub),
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
		for subj, byKey := range m.subs {
			for k := range byKey {
				if strings.HasPrefix(k, connKey+"|") {
					delete(byKey, k)
				}
			}
			if len(byKey) == 0 {
				delete(m.subs, subj)
			}
		}
		m.mu.Unlock()
		_ = conn.Close()
	}()
	info := fmt.Sprintf("INFO {\"server_id\":\"mini\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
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
				subj := fields[1]
				sid := fields[len(fields)-1]
				m.mu.Lock()
				if m.subs[subj] == nil {
					m.subs[subj] = make(map[string]miniNATSSub)
				}
				m.subs[subj][connKey+"|"+sid] = miniNATSSub{conn: conn, writeMu: writeMu, sid: sid}
				m.mu.Unlock()
			}
		case strings.HasPrefix(trimmed, "UNSUB "):
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				sid := fields[1]
				m.mu.Lock()
				for subj, byKey := range m.subs {
					delete(byKey, connKey+"|"+sid)
					if len(byKey) == 0 {
						delete(m.subs, subj)
					}
				}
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
			buf := make([]byte, size+2) // payload + \r\n
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			payload := buf[:size]
			m.deliver(subj, payload)
		}
	}
}

func (m *miniNATS) deliver(subj string, payload []byte) {
	m.mu.Lock()
	targets := make([]miniNATSSub, 0, len(m.subs[subj]))
	for _, sub := range m.subs[subj] {
		targets = append(targets, sub)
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
