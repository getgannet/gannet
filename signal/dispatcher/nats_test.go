package dispatcher

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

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

func (b *fakeBus) Subscribe(subject string, handler func(data []byte)) (Subscription, error) {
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

	d, err := NewNATSDispatcher(context.Background(), nil, NewClientBus(natsClient))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })

	// While NATS is unavailable, SendMessage must fail with a transport error
	// instead of silently falling back to single-node local dispatch.
	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       testPeerKey(t),
		RemoteKey: testPeerKey(t),
		Body:      []byte("cross-node"),
	})
	require.ErrorIs(t, err, ErrNATSNotConnected)

	// Once a NATS server starts on addr, the client connects and SendMessage succeeds.
	mini := startMiniNATS(t, addr)
	t.Cleanup(mini.stop)

	require.Eventually(t, func() bool {
		return natsClient.Status().Connected
	}, 3*time.Second, 20*time.Millisecond)

	_, err = d.SendMessage(context.Background(), &proto.EncryptedMessage{
		Key:       testPeerKey(t),
		RemoteKey: testPeerKey(t),
		Body:      []byte("cross-node"),
	})
	require.NoError(t, err)
}

type miniNATS struct {
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	wg       sync.WaitGroup
}

func startMiniNATS(t *testing.T, addr string) *miniNATS {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	m := &miniNATS{listener: ln, conns: make(map[net.Conn]struct{})}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				_ = conn.Close()
				return
			}
			m.conns[conn] = struct{}{}
			m.mu.Unlock()
			m.wg.Add(1)
			go m.serve(conn)
		}
	}()
	return m
}

func (m *miniNATS) serve(conn net.Conn) {
	defer m.wg.Done()
	defer func() {
		m.mu.Lock()
		delete(m.conns, conn)
		m.mu.Unlock()
		_ = conn.Close()
	}()
	info := fmt.Sprintf("INFO {\"server_id\":\"mini\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
		m.listener.Addr().(*net.TCPAddr).Port)
	if _, err := conn.Write([]byte(info)); err != nil {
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
			if _, err := conn.Write([]byte("PONG\r\n")); err != nil {
				return
			}
		case strings.HasPrefix(trimmed, "PUB "):
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
		}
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
