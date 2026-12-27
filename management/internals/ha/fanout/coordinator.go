package fanout

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	natsgo "github.com/nats-io/nats.go"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/ha/redact"
)

const (
	// DefaultReconcileInterval is the default periodic peer reconciliation interval.
	DefaultReconcileInterval = 30 * time.Second
	// DefaultWorkerCount bounds concurrent account rebuilds on a replica.
	DefaultWorkerCount = 4
	// DefaultMaxOverflowBeforeDisconnect is the number of consecutive channel overflows
	// before a stuck peer stream is closed so the peer reconnects for a fresh map.
	DefaultMaxOverflowBeforeDisconnect = 2
	// DefaultReconcileAccountTimeout bounds a single account rebuild pass.
	DefaultReconcileAccountTimeout = 30 * time.Second
)

// ErrNATSNotConnected is returned when publishing while NATS is disconnected.
var ErrNATSNotConnected = errors.New("NATS client is not connected")

// ErrCoordinatorClosed is returned when operations are attempted on a stopped coordinator.
var ErrCoordinatorClosed = errors.New("HA fanout coordinator is stopped")

// Subscription represents an active NATS Core subscription.
type Subscription interface {
	Unsubscribe() error
}

// Bus abstracts NATS Core publish/subscribe and reconnect notifications for testability.
type Bus interface {
	Publish(subject string, data []byte) error
	Subscribe(subject string, handler func(data []byte)) (Subscription, error)
	RegisterReconnectHandler(fn func()) func()
}

type natsClientBus struct {
	client *hanats.Client
}

// NewNATSBus adapts a managed shared/ha/nats.Client to the fanout Bus interface.
func NewNATSBus(client *hanats.Client) Bus {
	return &natsClientBus{client: client}
}

func (b *natsClientBus) Publish(subject string, data []byte) error {
	if b.client == nil {
		return hanats.ErrClientClosed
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

func (b *natsClientBus) Subscribe(subject string, handler func(data []byte)) (Subscription, error) {
	if b.client == nil {
		return nil, hanats.ErrClientClosed
	}
	return b.client.Subscribe(subject, func(m *natsgo.Msg) {
		if m != nil {
			handler(m.Data)
		}
	})
}

func (b *natsClientBus) RegisterReconnectHandler(fn func()) func() {
	if b.client == nil {
		return func() {}
	}
	return b.client.RegisterReconnectHandler(fn)
}

// PeerRebuilder reloads authoritative state from PostgreSQL and delivers fresh network
// maps to locally connected peers, disconnecting deleted peers.
type PeerRebuilder interface {
	ReconcileLocalPeers(ctx context.Context, accountID string, peerIDs []string) error
	OnPeersDeleted(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error
	DisconnectPeers(ctx context.Context, accountID string, peerIDs []string)
}

// CacheInvalidator invalidates process-local caches for an account before rebuilding.
type CacheInvalidator func(ctx context.Context, accountID AccountID)

// FlowConfigUpdater pushes updated FlowConfig messages to locally connected peers of accountID.
type FlowConfigUpdater func(ctx context.Context, accountID AccountID)

// ReconcileReason describes why a reconciliation pass ran.
type ReconcileReason string

const (
	ReconcileReasonStartup   ReconcileReason = "startup"
	ReconcileReasonPeriodic  ReconcileReason = "periodic"
	ReconcileReasonReconnect ReconcileReason = "nats_reconnect"
	ReconcileReasonManual    ReconcileReason = "manual"
)

// Stats holds atomic counters exposed by the HA fanout and reconciliation coordinator.
type Stats struct {
	HintsPublished        int64
	HintsPublishErrors    int64
	HintsReceived         int64
	HintsInvalid          int64
	HintsSelfIgnored      int64
	CoalescedRebuilds     int64
	RebuildsExecuted      int64
	RebuildsErrors        int64
	StreamOverflows       int64
	SlowStreamDisconnects int64
	ReconcileRuns         int64
	ReconcileErrors       int64
	ReconcilePeers        int64
}

// Config configures a Coordinator.
type Config struct {
	InstanceID                  lease.InstanceID
	ReconcileInterval           time.Duration
	WorkerCount                 int
	MaxOverflowBeforeDisconnect int
	ReconcileAccountTimeout     time.Duration
	DisableJitter               bool
	Meter                       metric.Meter
}

type coordinatorMetrics struct {
	hintsPublished        metric.Int64Counter
	hintsPublishErrors    metric.Int64Counter
	hintsReceived         metric.Int64Counter
	hintsInvalid          metric.Int64Counter
	hintsSelfIgnored      metric.Int64Counter
	coalescedRebuilds     metric.Int64Counter
	rebuildsExecuted      metric.Int64Counter
	rebuildsErrors        metric.Int64Counter
	streamOverflows       metric.Int64Counter
	slowStreamDisconnects metric.Int64Counter
	reconcileRuns         metric.Int64Counter
	reconcileErrors       metric.Int64Counter
	reconcilePeers        metric.Int64Counter
}

func newCoordinatorMetrics(meter metric.Meter) (*coordinatorMetrics, error) {
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("gannet.ha.fanout")
	}
	m := &coordinatorMetrics{}
	var err error
	if m.hintsPublished, err = meter.Int64Counter("gannet_ha_hints_published_total"); err != nil {
		return nil, err
	}
	if m.hintsPublishErrors, err = meter.Int64Counter("gannet_ha_hints_publish_errors_total"); err != nil {
		return nil, err
	}
	if m.hintsReceived, err = meter.Int64Counter("gannet_ha_hints_received_total"); err != nil {
		return nil, err
	}
	if m.hintsInvalid, err = meter.Int64Counter("gannet_ha_hints_invalid_total"); err != nil {
		return nil, err
	}
	if m.hintsSelfIgnored, err = meter.Int64Counter("gannet_ha_hints_self_ignored_total"); err != nil {
		return nil, err
	}
	if m.coalescedRebuilds, err = meter.Int64Counter("gannet_ha_coalesced_rebuilds_total"); err != nil {
		return nil, err
	}
	if m.rebuildsExecuted, err = meter.Int64Counter("gannet_ha_rebuilds_executed_total"); err != nil {
		return nil, err
	}
	if m.rebuildsErrors, err = meter.Int64Counter("gannet_ha_rebuilds_errors_total"); err != nil {
		return nil, err
	}
	if m.streamOverflows, err = meter.Int64Counter("gannet_ha_stream_overflows_total"); err != nil {
		return nil, err
	}
	if m.slowStreamDisconnects, err = meter.Int64Counter("gannet_ha_slow_stream_disconnects_total"); err != nil {
		return nil, err
	}
	if m.reconcileRuns, err = meter.Int64Counter("gannet_ha_reconcile_runs_total"); err != nil {
		return nil, err
	}
	if m.reconcileErrors, err = meter.Int64Counter("gannet_ha_reconcile_errors_total"); err != nil {
		return nil, err
	}
	if m.reconcilePeers, err = meter.Int64Counter("gannet_ha_reconcile_peers_total"); err != nil {
		return nil, err
	}
	return m, nil
}

// Coordinator manages cross-instance Management change hints, bounded coalescing
// peer rebuilds, slow-stream overflow recovery, and startup/periodic/reconnect
// reconciliation from PostgreSQL.
type Coordinator struct {
	bus       Bus
	rebuilder PeerRebuilder
	cfg       Config
	metrics   *coordinatorMetrics

	mu                 sync.Mutex
	localPeers         map[PeerID]AccountID
	accountPeers       map[AccountID]map[PeerID]struct{}
	dirtyPeers         map[AccountID]map[PeerID]struct{}
	pendingDeletes     map[AccountID]map[PeerID]struct{}
	pendingFlowConfig  map[AccountID]struct{}
	inFlight           map[AccountID]struct{}
	overflowStreaks    map[PeerID]int
	invalidators       []CacheInvalidator
	flowConfigUpdaters []FlowConfigUpdater

	subMu          sync.Mutex
	sub            Subscription
	unregReconnect func()
	started        bool
	stopped        bool
	cancel         context.CancelFunc
	runCtx         context.Context

	workNotify      chan struct{}
	reconcileNotify chan ReconcileReason
	wg              sync.WaitGroup

	hintsPublished        atomic.Int64
	hintsPublishErrors    atomic.Int64
	hintsReceived         atomic.Int64
	hintsInvalid          atomic.Int64
	hintsSelfIgnored      atomic.Int64
	coalescedRebuilds     atomic.Int64
	rebuildsExecuted      atomic.Int64
	rebuildsErrors        atomic.Int64
	streamOverflows       atomic.Int64
	slowStreamDisconnects atomic.Int64
	reconcileRuns         atomic.Int64
	reconcileErrors       atomic.Int64
	reconcilePeers        atomic.Int64
}

// NewCoordinator creates a Coordinator bound to bus and rebuilder.
func NewCoordinator(bus Bus, rebuilder PeerRebuilder, cfg Config) (*Coordinator, error) {
	if bus == nil {
		return nil, errors.New("NATS bus is required for HA fanout coordinator")
	}
	if rebuilder == nil {
		return nil, errors.New("peer rebuilder is required for HA fanout coordinator")
	}
	if cfg.InstanceID == "" {
		return nil, errors.New("HA instance ID is required for fanout coordinator")
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = DefaultReconcileInterval
	}
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = DefaultWorkerCount
	}
	if cfg.MaxOverflowBeforeDisconnect <= 0 {
		cfg.MaxOverflowBeforeDisconnect = DefaultMaxOverflowBeforeDisconnect
	}
	if cfg.ReconcileAccountTimeout <= 0 {
		cfg.ReconcileAccountTimeout = DefaultReconcileAccountTimeout
	}

	metrics, err := newCoordinatorMetrics(cfg.Meter)
	if err != nil {
		return nil, fmt.Errorf("create HA fanout metrics: %w", err)
	}

	return &Coordinator{
		bus:               bus,
		rebuilder:         rebuilder,
		cfg:               cfg,
		metrics:           metrics,
		localPeers:        make(map[PeerID]AccountID),
		accountPeers:      make(map[AccountID]map[PeerID]struct{}),
		dirtyPeers:        make(map[AccountID]map[PeerID]struct{}),
		pendingDeletes:    make(map[AccountID]map[PeerID]struct{}),
		pendingFlowConfig: make(map[AccountID]struct{}),
		inFlight:          make(map[AccountID]struct{}),
		overflowStreaks:   make(map[PeerID]int),
		workNotify:        make(chan struct{}, 1),
		reconcileNotify:   make(chan ReconcileReason, 1),
	}, nil
}

// RegisterCacheInvalidator registers a callback executed before rebuilding an account
// on incoming hints or reconciliation.
func (c *Coordinator) RegisterCacheInvalidator(fn CacheInvalidator) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.invalidators = append(c.invalidators, fn)
	c.mu.Unlock()
}

// RegisterFlowConfigUpdater registers a callback executed on the worker pool when a
// remote replica publishes a FlowConfig update hint for an account.
func (c *Coordinator) RegisterFlowConfigUpdater(fn FlowConfigUpdater) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.flowConfigUpdaters = append(c.flowConfigUpdaters, fn)
	c.mu.Unlock()
}

// Start subscribes to Management change hints, wires NATS reconnect reconciliation,
// runs an initial startup reconciliation, and launches bounded rebuild and reconcile
// workers. Start is idempotent and fails if called after Stop.
func (c *Coordinator) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return ErrCoordinatorClosed
	}
	if c.started {
		c.mu.Unlock()
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	c.started = true
	c.cancel = cancel
	c.runCtx = runCtx
	// Guard startup work under wg so a concurrent Stop() cannot return or clear
	// maps while Start() is still subscribing, reconciling, or adding workers.
	c.wg.Add(1)
	c.mu.Unlock()
	defer c.wg.Done()

	// Register reconnect handler BEFORE initial subscribe so a deferred initial
	// connect cannot slip through the window between the two calls.
	unreg := c.bus.RegisterReconnectHandler(func() {
		if err := c.ensureSubscription(); err != nil {
			log.Warnf("resubscribe HA hints on NATS reconnect: %v", redact.Error(err))
		}
		c.TriggerReconcile(ReconcileReasonReconnect)
	})

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		unreg()
		return ErrCoordinatorClosed
	}
	c.unregReconnect = unreg
	c.mu.Unlock()

	if err := c.ensureSubscription(); err != nil {
		log.WithContext(ctx).Warnf("initial HA hint subscription deferred until NATS reconnect: %v", redact.Error(err))
	}

	// Run startup reconciliation synchronously before serving traffic.
	c.ReconcileOnce(runCtx, ReconcileReasonStartup)

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return ErrCoordinatorClosed
	}
	c.wg.Add(c.cfg.WorkerCount + 1)
	c.mu.Unlock()

	for range c.cfg.WorkerCount {
		go c.rebuildWorker(runCtx)
	}
	go c.reconcileLoop(runCtx)

	return nil
}

// Stop unregisters NATS hooks, unsubscribes hints, cancels background workers, waits
// for all workers to exit, and clears in-memory tracking maps. Stop is idempotent.
func (c *Coordinator) Stop() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	c.stopped = true
	cancel := c.cancel
	unreg := c.unregReconnect
	c.cancel = nil
	c.unregReconnect = nil
	c.mu.Unlock()

	if unreg != nil {
		unreg()
	}

	c.subMu.Lock()
	sub := c.sub
	c.sub = nil
	c.subMu.Unlock()
	if sub != nil {
		if err := sub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe HA hints on stop: %v", redact.Error(err))
		}
	}

	if cancel != nil {
		cancel()
	}
	c.wg.Wait()

	c.mu.Lock()
	clear(c.localPeers)
	clear(c.accountPeers)
	clear(c.dirtyPeers)
	clear(c.pendingDeletes)
	clear(c.pendingFlowConfig)
	clear(c.inFlight)
	clear(c.overflowStreaks)
	c.mu.Unlock()
}

// Stats returns a snapshot of coordinator counters.
func (c *Coordinator) Stats() Stats {
	return Stats{
		HintsPublished:        c.hintsPublished.Load(),
		HintsPublishErrors:    c.hintsPublishErrors.Load(),
		HintsReceived:         c.hintsReceived.Load(),
		HintsInvalid:          c.hintsInvalid.Load(),
		HintsSelfIgnored:      c.hintsSelfIgnored.Load(),
		CoalescedRebuilds:     c.coalescedRebuilds.Load(),
		RebuildsExecuted:      c.rebuildsExecuted.Load(),
		RebuildsErrors:        c.rebuildsErrors.Load(),
		StreamOverflows:       c.streamOverflows.Load(),
		SlowStreamDisconnects: c.slowStreamDisconnects.Load(),
		ReconcileRuns:         c.reconcileRuns.Load(),
		ReconcileErrors:       c.reconcileErrors.Load(),
		ReconcilePeers:        c.reconcilePeers.Load(),
	}
}

// RegisterLocalPeer records that peerID is connected locally to this replica under accountID.
func (c *Coordinator) RegisterLocalPeer(accountID AccountID, peerID PeerID) {
	if accountID == "" || peerID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	if prevAcc, exists := c.localPeers[peerID]; exists && prevAcc != accountID {
		c.removePeerFromAccountLocked(prevAcc, peerID)
	}
	c.localPeers[peerID] = accountID
	if c.accountPeers[accountID] == nil {
		c.accountPeers[accountID] = make(map[PeerID]struct{})
	}
	c.accountPeers[accountID][peerID] = struct{}{}
	delete(c.overflowStreaks, peerID)
}

// UnregisterLocalPeer removes peerID from local tracking and clears pending dirty/overflow state.
func (c *Coordinator) UnregisterLocalPeer(peerID PeerID) {
	if peerID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	accountID, ok := c.localPeers[peerID]
	if !ok {
		return
	}
	delete(c.localPeers, peerID)
	c.removePeerFromAccountLocked(accountID, peerID)
	if dirty, ok := c.dirtyPeers[accountID]; ok {
		delete(dirty, peerID)
		if len(dirty) == 0 {
			delete(c.dirtyPeers, accountID)
		}
	}
	if pendingDel, ok := c.pendingDeletes[accountID]; ok {
		delete(pendingDel, peerID)
		if len(pendingDel) == 0 {
			delete(c.pendingDeletes, accountID)
		}
	}
	delete(c.overflowStreaks, peerID)
}

func (c *Coordinator) removePeerFromAccountLocked(accountID AccountID, peerID PeerID) {
	peers := c.accountPeers[accountID]
	if peers == nil {
		return
	}
	delete(peers, peerID)
	if len(peers) == 0 {
		delete(c.accountPeers, accountID)
	}
}

// HasLocalPeer returns true when peerID is registered as connected locally on this replica.
func (c *Coordinator) HasLocalPeer(peerID PeerID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.localPeers[peerID]
	return ok
}

// PublishAccountUpdated publishes an account-level invalidation hint.
func (c *Coordinator) PublishAccountUpdated(ctx context.Context, accountID AccountID, resource, operation string) {
	c.publishHint(ctx, Hint{
		Version:          HintProtocolVersion,
		Kind:             HintKindAccountUpdated,
		AccountID:        accountID,
		OriginInstanceID: c.cfg.InstanceID,
		Resource:         resource,
		Operation:        operation,
	})
}

// PublishPeersUpdated publishes a peer-scoped invalidation hint. Lists larger than
// MaxPeersPerHint are promoted to an account-level hint to keep payloads bounded.
func (c *Coordinator) PublishPeersUpdated(ctx context.Context, accountID AccountID, peerIDs []PeerID, resource, operation string) {
	if len(peerIDs) == 0 {
		return
	}
	if len(peerIDs) > MaxPeersPerHint {
		c.PublishAccountUpdated(ctx, accountID, resource, operation)
		return
	}
	c.publishHint(ctx, Hint{
		Version:          HintProtocolVersion,
		Kind:             HintKindPeersUpdated,
		AccountID:        accountID,
		PeerIDs:          peerIDs,
		OriginInstanceID: c.cfg.InstanceID,
		Resource:         resource,
		Operation:        operation,
	})
}

// PublishPeersDeleted publishes a peer-deletion hint (chunked if exceeding MaxPeersPerHint).
func (c *Coordinator) PublishPeersDeleted(ctx context.Context, accountID AccountID, peerIDs []PeerID) {
	c.publishPeerChunks(ctx, HintKindPeersDeleted, accountID, peerIDs)
}

// PublishPeersDisconnected publishes a peer-disconnect hint (chunked if exceeding MaxPeersPerHint).
func (c *Coordinator) PublishPeersDisconnected(ctx context.Context, accountID AccountID, peerIDs []PeerID) {
	c.publishPeerChunks(ctx, HintKindPeersDisconnected, accountID, peerIDs)
}

// PublishFlowConfigUpdated publishes a FlowConfig update hint so all other replicas push
// updated FlowConfig payloads to their locally connected peers for accountID.
func (c *Coordinator) PublishFlowConfigUpdated(ctx context.Context, accountID AccountID) {
	c.publishHint(ctx, Hint{
		Version:          HintProtocolVersion,
		Kind:             HintKindFlowConfigUpdated,
		AccountID:        accountID,
		OriginInstanceID: c.cfg.InstanceID,
		Resource:         "flow_config",
		Operation:        "update",
	})
}

// PublishCacheInvalidated publishes an account-scoped cache invalidation hint so other
// replicas evict process-local caches without triggering full peer network map rebuilds.
func (c *Coordinator) PublishCacheInvalidated(ctx context.Context, accountID AccountID, resource, operation string) {
	c.publishHint(ctx, Hint{
		Version:          HintProtocolVersion,
		Kind:             HintKindCacheInvalidated,
		AccountID:        accountID,
		OriginInstanceID: c.cfg.InstanceID,
		Resource:         resource,
		Operation:        operation,
	})
}

func (c *Coordinator) publishPeerChunks(ctx context.Context, kind HintKind, accountID AccountID, peerIDs []PeerID) {
	for start := 0; start < len(peerIDs); start += MaxPeersPerHint {
		end := min(start+MaxPeersPerHint, len(peerIDs))
		c.publishHint(ctx, Hint{
			Version:          HintProtocolVersion,
			Kind:             kind,
			AccountID:        accountID,
			PeerIDs:          peerIDs[start:end],
			OriginInstanceID: c.cfg.InstanceID,
		})
	}
}

func (c *Coordinator) publishHint(ctx context.Context, hint Hint) {
	subject, err := AccountSubject(hint.AccountID)
	if err != nil {
		c.recordPublishError(ctx, hint, err)
		return
	}
	payload, err := hint.Encode()
	if err != nil {
		c.recordPublishError(ctx, hint, err)
		return
	}

	if err := c.bus.Publish(subject, payload); err != nil {
		c.recordPublishError(ctx, hint, err)
		return
	}
	c.hintsPublished.Add(1)
	c.metrics.hintsPublished.Add(ctx, 1)
}

func (c *Coordinator) recordPublishError(ctx context.Context, hint Hint, err error) {
	c.hintsPublishErrors.Add(1)
	c.metrics.hintsPublishErrors.Add(ctx, 1)
	log.WithContext(ctx).Warnf("publish HA change hint (kind=%s) failed, marking local peers dirty for reconciliation: %v",
		hint.Kind, redact.Error(err))

	// Never fail the already-committed PostgreSQL write; mark affected local peers dirty
	// so this replica converges cleanly while remote replicas converge on reconcile.
	switch hint.Kind {
	case HintKindFlowConfigUpdated, HintKindCacheInvalidated:
		return
	case HintKindAccountUpdated:
		c.MarkAccountDirty(hint.AccountID)
	default:
		if len(hint.PeerIDs) == 0 {
			c.MarkAccountDirty(hint.AccountID)
		} else {
			c.MarkPeersDirty(hint.AccountID, hint.PeerIDs)
		}
	}
}

// HandleStreamOverflow handles a full peer update channel deterministically.
// On initial overflow, the peer is marked dirty for a single coalesced fresh rebuild.
// If the stream continues overflowing without draining, its channel is closed so the
// peer reconnects through the load balancer and receives a fresh full network map.
func (c *Coordinator) HandleStreamOverflow(ctx context.Context, rawPeerID string) {
	peerID := PeerID(rawPeerID)
	c.streamOverflows.Add(1)
	c.metrics.streamOverflows.Add(ctx, 1)

	var disconnectAccount AccountID
	shouldDisconnect := false

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	accountID, ok := c.localPeers[peerID]
	if !ok {
		c.mu.Unlock()
		return
	}

	c.overflowStreaks[peerID]++
	if c.overflowStreaks[peerID] >= c.cfg.MaxOverflowBeforeDisconnect {
		shouldDisconnect = true
		disconnectAccount = accountID
		delete(c.overflowStreaks, peerID)
		if dirty, exists := c.dirtyPeers[accountID]; exists {
			delete(dirty, peerID)
			if len(dirty) == 0 {
				delete(c.dirtyPeers, accountID)
			}
		}
	} else {
		c.markPeerDirtyLocked(accountID, peerID)
	}
	c.mu.Unlock()

	if shouldDisconnect {
		c.slowStreamDisconnects.Add(1)
		c.metrics.slowStreamDisconnects.Add(ctx, 1)
		log.WithContext(ctx).Warnf("disconnecting slow peer %s after repeated update channel overflows to force resync", peerID)
		c.rebuilder.DisconnectPeers(ctx, string(disconnectAccount), []string{string(peerID)})
		return
	}

	c.signalWorker()
}

// MarkAccountDirty marks all locally connected peers of accountID dirty for coalesced rebuild.
func (c *Coordinator) MarkAccountDirty(accountID AccountID) {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	peers := c.accountPeers[accountID]
	if len(peers) == 0 {
		c.mu.Unlock()
		return
	}
	for pid := range peers {
		c.markPeerDirtyLocked(accountID, pid)
	}
	c.mu.Unlock()
	c.signalWorker()
}

// MarkPeersDirty marks locally connected peers in peerIDs dirty for coalesced rebuild.
func (c *Coordinator) MarkPeersDirty(accountID AccountID, peerIDs []PeerID) {
	if len(peerIDs) == 0 {
		return
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	peers := c.accountPeers[accountID]
	if len(peers) == 0 {
		c.mu.Unlock()
		return
	}
	marked := false
	for _, pid := range peerIDs {
		if _, connected := peers[pid]; !connected {
			continue
		}
		c.markPeerDirtyLocked(accountID, pid)
		marked = true
	}
	c.mu.Unlock()
	if marked {
		c.signalWorker()
	}
}

func (c *Coordinator) markPeerDirtyLocked(accountID AccountID, peerID PeerID) {
	if c.dirtyPeers[accountID] == nil {
		c.dirtyPeers[accountID] = make(map[PeerID]struct{})
	}
	if _, alreadyDirty := c.dirtyPeers[accountID][peerID]; alreadyDirty {
		c.coalescedRebuilds.Add(1)
		c.metrics.coalescedRebuilds.Add(context.Background(), 1)
		return
	}
	c.dirtyPeers[accountID][peerID] = struct{}{}
}

func (c *Coordinator) signalWorker() {
	select {
	case c.workNotify <- struct{}{}:
	default:
	}
}

// TriggerReconcile coalesces a request to reconcile all locally owned connected peers.
func (c *Coordinator) TriggerReconcile(reason ReconcileReason) {
	select {
	case c.reconcileNotify <- reason:
	default:
	}
}

// ReconcileOnce reloads authoritative state from PostgreSQL for every locally owned
// connected peer, grouped by account with bounded concurrency and coordinated with
// in-flight hint rebuilds so an account is never rebuilt concurrently.
func (c *Coordinator) ReconcileOnce(ctx context.Context, reason ReconcileReason) {
	if ctx.Err() != nil {
		return
	}
	c.reconcileRuns.Add(1)
	c.metrics.reconcileRuns.Add(ctx, 1)

	snapshot := c.snapshotLocalAccounts()
	if len(snapshot) == 0 {
		return
	}

	sem := make(chan struct{}, c.cfg.WorkerCount)
	var wg sync.WaitGroup
reconcileAccounts:
	for accountID, peerIDs := range snapshot {
		if ctx.Err() != nil {
			break
		}

		activePeers, acquired := c.tryAcquireAccountForReconcile(accountID, peerIDs)
		if !acquired {
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			if c.finishAccountInFlight(accountID) {
				c.signalWorker()
			}
			break reconcileAccounts
		}

		c.reconcilePeers.Add(int64(len(activePeers)))
		c.metrics.reconcilePeers.Add(ctx, int64(len(activePeers)))

		wg.Add(1)
		go func(acc AccountID, peers []PeerID) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if c.finishAccountInFlight(acc) {
					c.signalWorker()
				}
			}()

			c.invalidateAccountCaches(ctx, acc)
			reconcileCtx, cancel := context.WithTimeout(ctx, c.cfg.ReconcileAccountTimeout)
			defer cancel()

			if err := c.rebuildAccountPeers(reconcileCtx, acc, peers); err != nil {
				c.reconcileErrors.Add(1)
				c.metrics.reconcileErrors.Add(ctx, 1)
				log.WithContext(ctx).Warnf("HA reconcile (%s) for account %s failed: %v", reason, acc, redact.Error(err))
			}
		}(accountID, activePeers)
	}
	wg.Wait()
}

func (c *Coordinator) tryAcquireAccountForReconcile(accountID AccountID, peerIDs []PeerID) ([]PeerID, bool) {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil, false
	}
	peers := c.accountPeers[accountID]
	if len(peers) == 0 {
		c.mu.Unlock()
		return nil, false
	}

	active := make([]PeerID, 0, len(peerIDs))
	for _, pid := range peerIDs {
		if _, connected := peers[pid]; connected {
			active = append(active, pid)
		}
	}
	if len(active) == 0 {
		c.mu.Unlock()
		return nil, false
	}

	if _, running := c.inFlight[accountID]; running {
		// Another worker is already rebuilding this account; mark local peers dirty
		// so the active worker performs a coalesced follow-up rebuild after finishing.
		for _, pid := range active {
			c.markPeerDirtyLocked(accountID, pid)
		}
		c.mu.Unlock()
		c.signalWorker()
		return nil, false
	}

	c.inFlight[accountID] = struct{}{}
	if dirty, ok := c.dirtyPeers[accountID]; ok {
		for _, pid := range active {
			delete(dirty, pid)
		}
		if len(dirty) == 0 {
			delete(c.dirtyPeers, accountID)
		}
	}
	c.mu.Unlock()
	return active, true
}

func (c *Coordinator) snapshotLocalAccounts() map[AccountID][]PeerID {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.accountPeers) == 0 {
		return nil
	}
	out := make(map[AccountID][]PeerID, len(c.accountPeers))
	for acc, peers := range c.accountPeers {
		list := make([]PeerID, 0, len(peers))
		for pid := range peers {
			list = append(list, pid)
		}
		out[acc] = list
	}
	return out
}

func (c *Coordinator) ensureSubscription() error {
	c.subMu.Lock()
	defer c.subMu.Unlock()

	c.mu.Lock()
	stopped := c.stopped
	c.mu.Unlock()
	if stopped {
		return nil
	}

	oldSub := c.sub
	c.sub = nil
	if oldSub != nil {
		if err := oldSub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe previous HA hint subscription: %v", redact.Error(err))
		}
	}

	sub, err := c.bus.Subscribe(HintWildcardSubject, c.handleHintPayload)
	if err != nil {
		return err
	}

	c.mu.Lock()
	stopped = c.stopped
	c.mu.Unlock()
	if stopped {
		_ = sub.Unsubscribe()
		return nil
	}
	c.sub = sub
	return nil
}

func (c *Coordinator) handleHintPayload(data []byte) {
	ctx := c.activeContext()
	if ctx.Err() != nil {
		return
	}

	hint, err := DecodeHint(data)
	if err != nil {
		c.hintsInvalid.Add(1)
		c.metrics.hintsInvalid.Add(ctx, 1)
		log.WithContext(ctx).Debugf("ignored invalid HA change hint: %v", err)
		return
	}

	if hint.OriginInstanceID == c.cfg.InstanceID {
		c.hintsSelfIgnored.Add(1)
		c.metrics.hintsSelfIgnored.Add(ctx, 1)
		return
	}

	c.hintsReceived.Add(1)
	c.metrics.hintsReceived.Add(ctx, 1)

	// Always invalidate process-local caches before rebuilding or handling state changes.
	c.invalidateAccountCaches(ctx, hint.AccountID)

	switch hint.Kind {
	case HintKindAccountUpdated:
		c.MarkAccountDirty(hint.AccountID)
	case HintKindPeersUpdated:
		c.MarkPeersDirty(hint.AccountID, hint.PeerIDs)
	case HintKindPeersDeleted:
		// Dispatch asynchronously onto the bounded worker pool so DB reads in
		// OnPeersDeleted never block the NATS subscription callback goroutine.
		c.enqueuePeersDeleted(hint.AccountID, hint.PeerIDs)
	case HintKindPeersDisconnected:
		localDisconnected := c.filterLocalPeers(hint.AccountID, hint.PeerIDs)
		if len(localDisconnected) > 0 {
			c.rebuilder.DisconnectPeers(ctx, string(hint.AccountID), localDisconnected)
			for _, pid := range localDisconnected {
				c.UnregisterLocalPeer(PeerID(pid))
			}
		}
	case HintKindFlowConfigUpdated:
		// Dispatch asynchronously onto the bounded worker pool so DB reads in
		// PushFlowConfig never block the NATS subscription callback goroutine.
		c.enqueueFlowConfigUpdate(hint.AccountID)
	case HintKindCacheInvalidated:
		// Account caches were already invalidated above; no peer map rebuild needed.
	}
}

func (c *Coordinator) enqueueFlowConfigUpdate(accountID AccountID) {
	if accountID == "" {
		return
	}
	c.mu.Lock()
	if c.stopped || len(c.flowConfigUpdaters) == 0 {
		c.mu.Unlock()
		return
	}
	c.pendingFlowConfig[accountID] = struct{}{}
	c.mu.Unlock()
	c.signalWorker()
}

func (c *Coordinator) enqueuePeersDeleted(accountID AccountID, peerIDs []PeerID) {
	if len(peerIDs) == 0 {
		return
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	peers := c.accountPeers[accountID]
	if len(peers) == 0 {
		c.mu.Unlock()
		return
	}
	enqueued := false
	for _, pid := range peerIDs {
		if _, connected := peers[pid]; !connected {
			continue
		}
		if c.pendingDeletes[accountID] == nil {
			c.pendingDeletes[accountID] = make(map[PeerID]struct{})
		}
		c.pendingDeletes[accountID][pid] = struct{}{}
		enqueued = true
	}
	c.mu.Unlock()
	if enqueued {
		c.signalWorker()
	}
}

func (c *Coordinator) activeContext() context.Context {
	c.mu.Lock()
	ctx := c.runCtx
	c.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (c *Coordinator) filterLocalPeers(accountID AccountID, peerIDs []PeerID) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	peers := c.accountPeers[accountID]
	if len(peers) == 0 {
		return nil
	}
	var matched []string
	for _, pid := range peerIDs {
		if _, ok := peers[pid]; ok {
			matched = append(matched, string(pid))
		}
	}
	return matched
}

func (c *Coordinator) invalidateAccountCaches(ctx context.Context, accountID AccountID) {
	c.mu.Lock()
	invalidators := make([]CacheInvalidator, len(c.invalidators))
	copy(invalidators, c.invalidators)
	c.mu.Unlock()

	for _, fn := range invalidators {
		fn(ctx, accountID)
	}
}

type workerTaskKind int

const (
	workerTaskRebuild workerTaskKind = iota
	workerTaskDelete
	workerTaskFlowConfig
)

type workerTask struct {
	kind      workerTaskKind
	accountID AccountID
	peerIDs   []PeerID
}

func (c *Coordinator) rebuildWorker(ctx context.Context) {
	defer c.wg.Done()
	for {
		task, ok, hasMore := c.popNextWork()
		if ok {
			// Immediately wake another idle worker when additional non-inFlight
			// accounts are queued so the worker pool runs in parallel across accounts.
			if hasMore {
				c.signalWorker()
			}

			opCtx, cancel := context.WithTimeout(ctx, c.cfg.ReconcileAccountTimeout)
			switch task.kind {
			case workerTaskDelete:
				c.applyPeerDeletes(opCtx, task.accountID, task.peerIDs)
			case workerTaskFlowConfig:
				c.applyFlowConfigUpdate(opCtx, task.accountID)
			case workerTaskRebuild:
				if err := c.rebuildAccountPeers(opCtx, task.accountID, task.peerIDs); err != nil {
					c.rebuildsErrors.Add(1)
					c.metrics.rebuildsErrors.Add(ctx, 1)
					log.WithContext(ctx).Warnf("HA coalesced peer rebuild for account %s failed: %v", task.accountID, redact.Error(err))
				}
			}
			cancel()

			if c.finishAccountInFlight(task.accountID) {
				c.signalWorker()
			}
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-c.workNotify:
		}
	}
}

func (c *Coordinator) applyPeerDeletes(ctx context.Context, accountID AccountID, peerIDs []PeerID) {
	if len(peerIDs) == 0 {
		return
	}
	rawIDs := make([]string, len(peerIDs))
	for i, pid := range peerIDs {
		rawIDs[i] = string(pid)
	}
	if err := c.rebuilder.OnPeersDeleted(ctx, string(accountID), rawIDs, nil); err != nil {
		log.WithContext(ctx).Warnf("apply remote peer deletion hint for account %s failed, disconnecting local channels: %v",
			accountID, redact.Error(err))
		// Fall back to disconnecting the channels directly so deleted peers never remain connected.
		c.rebuilder.DisconnectPeers(ctx, string(accountID), rawIDs)
	}
	for _, pid := range peerIDs {
		c.UnregisterLocalPeer(pid)
	}
}

func (c *Coordinator) applyFlowConfigUpdate(ctx context.Context, accountID AccountID) {
	c.mu.Lock()
	updaters := make([]FlowConfigUpdater, len(c.flowConfigUpdaters))
	copy(updaters, c.flowConfigUpdaters)
	c.mu.Unlock()

	for _, fn := range updaters {
		fn(ctx, accountID)
	}
}

func (c *Coordinator) popNextWork() (workerTask, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return workerTask{}, false, false
	}

	if acc, list, ok := c.popAccountPeersLocked(c.pendingDeletes); ok {
		return workerTask{kind: workerTaskDelete, accountID: acc, peerIDs: list}, true, c.hasReadyWorkLocked()
	}
	if acc, ok := c.popAccountSetLocked(c.pendingFlowConfig); ok {
		return workerTask{kind: workerTaskFlowConfig, accountID: acc}, true, c.hasReadyWorkLocked()
	}
	if acc, list, ok := c.popAccountPeersLocked(c.dirtyPeers); ok {
		return workerTask{kind: workerTaskRebuild, accountID: acc, peerIDs: list}, true, c.hasReadyWorkLocked()
	}
	return workerTask{}, false, false
}

func (c *Coordinator) popAccountSetLocked(queue map[AccountID]struct{}) (AccountID, bool) {
	for acc := range queue {
		if _, running := c.inFlight[acc]; running {
			continue
		}
		delete(queue, acc)
		c.inFlight[acc] = struct{}{}
		return acc, true
	}
	return "", false
}

func (c *Coordinator) popAccountPeersLocked(queue map[AccountID]map[PeerID]struct{}) (AccountID, []PeerID, bool) {
	for acc, peers := range queue {
		if _, running := c.inFlight[acc]; running {
			continue
		}
		delete(queue, acc)
		if len(peers) == 0 {
			continue
		}
		list := make([]PeerID, 0, len(peers))
		for pid := range peers {
			if _, connected := c.localPeers[pid]; connected {
				list = append(list, pid)
			}
		}
		if len(list) == 0 {
			continue
		}
		c.inFlight[acc] = struct{}{}
		return acc, list, true
	}
	return "", nil, false
}

func (c *Coordinator) hasReadyWorkLocked() bool {
	for acc := range c.pendingDeletes {
		if _, running := c.inFlight[acc]; !running {
			return true
		}
	}
	for acc := range c.pendingFlowConfig {
		if _, running := c.inFlight[acc]; !running {
			return true
		}
	}
	for acc := range c.dirtyPeers {
		if _, running := c.inFlight[acc]; !running {
			return true
		}
	}
	return false
}

func (c *Coordinator) finishAccountInFlight(accountID AccountID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inFlight, accountID)
	return c.hasReadyWorkLocked()
}

func (c *Coordinator) rebuildAccountPeers(ctx context.Context, accountID AccountID, peerIDs []PeerID) error {
	if len(peerIDs) == 0 {
		return nil
	}

	rawPeerIDs := make([]string, len(peerIDs))
	beforeOverflow := make(map[PeerID]int, len(peerIDs))
	c.mu.Lock()
	for i, pid := range peerIDs {
		rawPeerIDs[i] = string(pid)
		beforeOverflow[pid] = c.overflowStreaks[pid]
	}
	c.mu.Unlock()

	c.rebuildsExecuted.Add(1)
	c.metrics.rebuildsExecuted.Add(ctx, 1)

	if err := c.rebuilder.ReconcileLocalPeers(ctx, string(accountID), rawPeerIDs); err != nil {
		return err
	}

	// Clear overflow streak for any peer that delivered cleanly without overflowing again.
	c.mu.Lock()
	for pid, prev := range beforeOverflow {
		if cur, ok := c.overflowStreaks[pid]; ok && cur == prev {
			delete(c.overflowStreaks, pid)
		}
	}
	c.mu.Unlock()
	return nil
}

func (c *Coordinator) reconcileLoop(ctx context.Context) {
	defer c.wg.Done()
	timer := time.NewTimer(c.nextReconcileDelay())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case reason := <-c.reconcileNotify:
			c.ReconcileOnce(ctx, reason)
			c.resetTimer(timer, c.nextReconcileDelay())
		case <-timer.C:
			c.ReconcileOnce(ctx, ReconcileReasonPeriodic)
			timer.Reset(c.nextReconcileDelay())
		}
	}
}

func (c *Coordinator) resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func (c *Coordinator) nextReconcileDelay() time.Duration {
	base := c.cfg.ReconcileInterval
	if c.cfg.DisableJitter || base < 10*time.Millisecond {
		return base
	}
	// Apply +/-10% jitter to avoid synchronized reconciliation thundering herds across replicas.
	jitterRange := base / 10
	if jitterRange <= 0 {
		return base
	}
	offset := time.Duration(rand.Int64N(int64(2*jitterRange))) - jitterRange
	return base + offset
}

func toPeerIDs(raw []string) []PeerID {
	if len(raw) == 0 {
		return nil
	}
	out := make([]PeerID, 0, len(raw))
	for _, id := range raw {
		if id != "" {
			out = append(out, PeerID(id))
		}
	}
	return out
}
