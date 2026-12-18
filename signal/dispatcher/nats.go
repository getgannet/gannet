package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	natsgo "github.com/nats-io/nats.go"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	gproto "google.golang.org/protobuf/proto"

	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/ha/redact"
	"github.com/netbirdio/netbird/shared/signal/proto"
)

var (
	// ErrClosed is returned when an operation is attempted on a closed NATSDispatcher.
	ErrClosed = errors.New("signal NATS dispatcher is closed")
	// ErrNATSNotConnected is returned when publishing while the NATS client is not connected.
	ErrNATSNotConnected = errors.New("nats transport is not connected")
)

// Subscription represents an active NATS Core subscription.
type Subscription interface {
	Unsubscribe() error
}

// Bus abstracts the NATS Core operations required by NATSDispatcher.
type Bus interface {
	Publish(subject string, data []byte) error
	Subscribe(subject string, handler func(data []byte)) (Subscription, error)
	RegisterReconnectHandler(fn func()) func()
}

type clientBus struct {
	client *hanats.Client
}

// NewClientBus adapts a managed shared/ha/nats Client to the Bus interface.
func NewClientBus(client *hanats.Client) Bus {
	return &clientBus{client: client}
}

func (b *clientBus) Publish(subject string, data []byte) error {
	if b.client == nil {
		return ErrClosed
	}
	status := b.client.Status()
	if status.State == hanats.StateClosed {
		return hanats.ErrClientClosed
	}
	if !status.Connected {
		return fmt.Errorf("%w (state=%s)", ErrNATSNotConnected, status.State)
	}
	return b.client.Publish(subject, data)
}

func (b *clientBus) Subscribe(subject string, handler func(data []byte)) (Subscription, error) {
	if b.client == nil {
		return nil, ErrClosed
	}
	return b.client.Subscribe(subject, func(m *natsgo.Msg) {
		if m != nil {
			handler(m.Data)
		}
	})
}

func (b *clientBus) RegisterReconnectHandler(fn func()) func() {
	if b.client == nil {
		return func() {}
	}
	return b.client.RegisterReconnectHandler(fn)
}

type natsOptions struct {
	peerQueueSize int
	metricsPrefix string
	ownedCloser   io.Closer
}

// Option configures a NATSDispatcher.
type Option func(*natsOptions)

// WithPeerQueueSize sets the bounded inbound queue capacity per connected peer.
// Non-positive values log a warning and fall back to DefaultPeerQueueSize.
func WithPeerQueueSize(size int) Option {
	return func(o *natsOptions) {
		o.peerQueueSize = size
	}
}

// WithMetricsPrefix sets an optional prefix for dispatcher OpenTelemetry metric names.
func WithMetricsPrefix(prefix string) Option {
	return func(o *natsOptions) {
		o.metricsPrefix = prefix
	}
}

// WithOwnedCloser registers a resource (such as an owned NATS client) to be
// closed when NATSDispatcher.Close runs.
func WithOwnedCloser(closer io.Closer) Option {
	return func(o *natsOptions) {
		o.ownedCloser = closer
	}
}

type dispatcherMetrics struct {
	messagesDropped       metric.Int64Counter
	reconnectResubscribes metric.Int64Counter
	messagesPublished     metric.Int64Counter
	publishFailures       metric.Int64Counter
}

func newDispatcherMetrics(meter metric.Meter, prefix string) (*dispatcherMetrics, error) {
	if meter == nil {
		meter = otel.Meter("")
	}

	messagesDropped, err := meter.Int64Counter(prefix+"dispatcher_messages_dropped_total",
		metric.WithDescription("Total number of inbound Signal dispatcher messages dropped due to a full per-peer queue"),
	)
	if err != nil {
		return nil, err
	}

	reconnectResubscribes, err := meter.Int64Counter(prefix+"dispatcher_reconnect_resubscribes_total",
		metric.WithDescription("Total number of connected peer subscriptions rebuilt after a NATS reconnect"),
	)
	if err != nil {
		return nil, err
	}

	messagesPublished, err := meter.Int64Counter(prefix+"dispatcher_messages_published_total",
		metric.WithDescription("Total number of Signal messages published to NATS Core"),
	)
	if err != nil {
		return nil, err
	}

	publishFailures, err := meter.Int64Counter(prefix+"dispatcher_publish_failures_total",
		metric.WithDescription("Total number of Signal message publish failures on NATS Core"),
	)
	if err != nil {
		return nil, err
	}

	return &dispatcherMetrics{
		messagesDropped:       messagesDropped,
		reconnectResubscribes: reconnectResubscribes,
		messagesPublished:     messagesPublished,
		publishFailures:       publishFailures,
	}, nil
}

type peerSubscription struct {
	id      PeerKey
	subject string
	queue   chan *proto.EncryptedMessage
	ctx     context.Context
	cancel  context.CancelFunc

	subMu  sync.Mutex
	sub    Subscription
	closed bool
}

func (ps *peerSubscription) enqueue(msg *proto.EncryptedMessage) (dropped bool) {
	select {
	case <-ps.ctx.Done():
		return false
	default:
	}

	select {
	case ps.queue <- msg:
		return false
	case <-ps.ctx.Done():
		return false
	default:
		return true
	}
}

func (ps *peerSubscription) setSub(sub Subscription) bool {
	ps.subMu.Lock()
	if ps.closed || ps.ctx.Err() != nil {
		ps.subMu.Unlock()
		return false
	}
	ps.sub = sub
	ps.subMu.Unlock()
	return true
}

// detachAndUnsubscribe clears and unsubscribes the current subscription without
// permanently closing ps, so a reconnect can install a fresh subscription with no
// duplicate-delivery overlap.
func (ps *peerSubscription) detachAndUnsubscribe() {
	ps.subMu.Lock()
	if ps.closed {
		ps.subMu.Unlock()
		return
	}
	oldSub := ps.sub
	ps.sub = nil
	ps.subMu.Unlock()

	if oldSub != nil {
		if err := oldSub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe previous NATS peer subscription: %v", redact.Error(err))
		}
	}
}

func (ps *peerSubscription) unsubscribe() {
	ps.subMu.Lock()
	ps.closed = true
	sub := ps.sub
	ps.sub = nil
	ps.subMu.Unlock()

	if sub != nil {
		if err := sub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe NATS peer subscription: %v", redact.Error(err))
		}
	}
}

// NATSDispatcher carries Signal messages between Signal replicas over NATS Core.
// Delivery is at most once; each connected peer receives inbound messages through
// a bounded queue that drops new messages when saturated.
type NATSDispatcher struct {
	bus           Bus
	peerQueueSize int
	metrics       *dispatcherMetrics
	ownedCloser   io.Closer

	ctx    context.Context
	cancel context.CancelFunc

	mu                  sync.RWMutex
	peers               map[PeerKey]*peerSubscription
	closed              bool
	unregisterReconnect func()
	wg                  sync.WaitGroup
	closeOnce           sync.Once
	closeErr            error
}

// NewNATSDispatcher creates a NATS Core Signal dispatcher backed by bus.
func NewNATSDispatcher(ctx context.Context, meter metric.Meter, bus Bus, opts ...Option) (*NATSDispatcher, error) {
	if bus == nil {
		return nil, errors.New("NATS bus must not be nil")
	}

	cfg := natsOptions{
		peerQueueSize: DefaultPeerQueueSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	queueSize := cfg.peerQueueSize
	if queueSize <= 0 {
		log.Warnf("non-positive Signal peer queue size %d, falling back to default %d", queueSize, DefaultPeerQueueSize)
		queueSize = DefaultPeerQueueSize
	}

	m, err := newDispatcherMetrics(meter, cfg.metricsPrefix)
	if err != nil {
		return nil, fmt.Errorf("create dispatcher metrics: %w", err)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	dCtx, dCancel := context.WithCancel(ctx)

	d := &NATSDispatcher{
		bus:           bus,
		peerQueueSize: queueSize,
		metrics:       m,
		ownedCloser:   cfg.ownedCloser,
		ctx:           dCtx,
		cancel:        dCancel,
		peers:         make(map[PeerKey]*peerSubscription),
	}

	d.unregisterReconnect = bus.RegisterReconnectHandler(d.resubscribeAll)
	return d, nil
}

// PeerQueueSize returns the configured bounded per-peer inbound queue size.
func (d *NATSDispatcher) PeerQueueSize() int {
	return d.peerQueueSize
}

// SendMessage validates the destination peer key and publishes msg to its NATS Core subject.
// Transport or publish failures are returned to the caller. Once NATS accepts the publish,
// a missing remote subscriber or full remote peer queue is not reported to the sender.
func (d *NATSDispatcher) SendMessage(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if msg == nil {
		return nil, errors.New("encrypted message must not be nil")
	}

	subject, err := PeerSubject(msg.GetRemoteKey())
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		return nil, ErrClosed
	}

	payload, err := gproto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal signal message: %w", err)
	}

	metricCtx := ctx
	if metricCtx == nil {
		metricCtx = context.Background()
	}

	if err := d.bus.Publish(subject, payload); err != nil {
		d.metrics.publishFailures.Add(metricCtx, 1)
		return nil, redact.Error(err)
	}

	d.metrics.messagesPublished.Add(metricCtx, 1)
	return &proto.EncryptedMessage{}, nil
}

// ListenForMessages subscribes to the peer's NATS Core subject and delivers inbound
// messages to messageHandler via a bounded per-peer queue until ctx or the dispatcher closes.
func (d *NATSDispatcher) ListenForMessages(ctx context.Context, id string, messageHandler func(context.Context, *proto.EncryptedMessage)) error {
	if messageHandler == nil {
		return errors.New("message handler must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	peerKey, _, err := ParsePeerKey(id)
	if err != nil {
		return err
	}
	subject, err := PeerSubject(id)
	if err != nil {
		return err
	}

	d.mu.RLock()
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		return ErrClosed
	}

	psCtx, psCancel := context.WithCancel(d.ctx)
	stopWatch := context.AfterFunc(ctx, psCancel)

	ps := &peerSubscription{
		id:      peerKey,
		subject: subject,
		queue:   make(chan *proto.EncryptedMessage, d.peerQueueSize),
		ctx:     psCtx,
		cancel:  psCancel,
	}

	sub, err := d.bus.Subscribe(subject, d.makeMessageCallback(ps))
	if err != nil {
		stopWatch()
		psCancel()
		return fmt.Errorf("subscribe peer subject: %w", redact.Error(err))
	}

	d.mu.Lock()
	closed = d.closed
	if closed || ctx.Err() != nil || psCtx.Err() != nil {
		d.mu.Unlock()
		stopWatch()
		psCancel()
		_ = sub.Unsubscribe()
		return listenAbortErr(ctx, psCtx)
	}
	if !ps.setSub(sub) {
		d.mu.Unlock()
		stopWatch()
		psCancel()
		_ = sub.Unsubscribe()
		return listenAbortErr(ctx, psCtx)
	}
	prev := d.peers[peerKey]
	d.peers[peerKey] = ps
	d.wg.Add(1)
	d.mu.Unlock()

	if prev != nil {
		prev.cancel()
		prev.unsubscribe()
	}

	go d.runPeerLoop(ps, messageHandler, stopWatch)
	return nil
}

func listenAbortErr(ctx, psCtx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := psCtx.Err(); err != nil {
		return err
	}
	return ErrClosed
}

func (d *NATSDispatcher) makeMessageCallback(ps *peerSubscription) func(data []byte) {
	return func(data []byte) {
		if ps.ctx.Err() != nil {
			return
		}
		var msg proto.EncryptedMessage
		if err := gproto.Unmarshal(data, &msg); err != nil {
			log.Debugf("drop malformed NATS signal payload: %v", err)
			return
		}
		if msg.GetRemoteKey() != string(ps.id) {
			log.Debug("drop NATS signal payload with mismatched destination peer key")
			return
		}
		if ps.enqueue(&msg) {
			d.metrics.messagesDropped.Add(context.Background(), 1)
			log.Tracef("dropped NATS signal message for peer [%s]: inbound queue full (limit=%d)", ps.id, d.peerQueueSize)
		}
	}
}

func (d *NATSDispatcher) runPeerLoop(ps *peerSubscription, handler func(context.Context, *proto.EncryptedMessage), stopWatch func() bool) {
	defer func() {
		stopWatch()
		ps.cancel()
		ps.unsubscribe()
		d.removePeer(ps)
		d.wg.Done()
	}()

	for {
		select {
		case <-ps.ctx.Done():
			return
		case msg := <-ps.queue:
			if msg == nil {
				continue
			}
			if ps.ctx.Err() != nil {
				return
			}
			handler(ps.ctx, msg)
		}
	}
}

func (d *NATSDispatcher) removePeer(ps *peerSubscription) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.peers[ps.id] == ps {
		delete(d.peers, ps.id)
	}
}

func (d *NATSDispatcher) resubscribeAll() {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	d.wg.Add(1)
	peers := make([]*peerSubscription, 0, len(d.peers))
	for _, ps := range d.peers {
		peers = append(peers, ps)
	}
	d.mu.RUnlock()
	defer d.wg.Done()

	for _, ps := range peers {
		if d.ctx.Err() != nil {
			return
		}
		if ps.ctx.Err() != nil {
			continue
		}
		ps.detachAndUnsubscribe()
		if d.ctx.Err() != nil || ps.ctx.Err() != nil {
			continue
		}
		newSub, err := d.bus.Subscribe(ps.subject, d.makeMessageCallback(ps))
		if err != nil {
			log.Warnf("resubscribe signal peer on NATS reconnect: %v", redact.Error(err))
			continue
		}
		if !ps.setSub(newSub) {
			_ = newSub.Unsubscribe()
			continue
		}
		d.metrics.reconnectResubscribes.Add(context.Background(), 1)
	}
}

// Close unsubscribes all active peers, waits for peer delivery loops and any
// in-flight reconnect resubscriptions to exit, removes the reconnect handler,
// and closes any owned NATS client. Concurrent Close callers all wait until
// teardown completes and receive the same result.
func (d *NATSDispatcher) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		unreg := d.unregisterReconnect
		d.unregisterReconnect = nil
		peers := make([]*peerSubscription, 0, len(d.peers))
		for _, ps := range d.peers {
			peers = append(peers, ps)
		}
		clear(d.peers)
		d.mu.Unlock()

		if unreg != nil {
			unreg()
		}
		d.cancel()

		for _, ps := range peers {
			ps.cancel()
			ps.unsubscribe()
		}
		d.wg.Wait()

		if d.ownedCloser != nil {
			d.closeErr = d.ownedCloser.Close()
		}
	})
	return d.closeErr
}
