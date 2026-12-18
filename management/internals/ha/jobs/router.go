package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	natsgo "github.com/nats-io/nats.go"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/types"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/ha/redact"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	// DefaultDispatchTimeout bounds cross-replica NATS request-reply job dispatch.
	DefaultDispatchTimeout = 5 * time.Second
	// DefaultLocalEnqueueTimeout bounds pushing a job into a local peer job channel.
	DefaultLocalEnqueueTimeout = 2 * time.Second
)

// ErrNATSNotConnected is returned when routing a remote job while NATS is disconnected.
var ErrNATSNotConnected = errors.New("NATS client is not connected")

// ErrRouterClosed is returned when operations are attempted on a stopped router.
var ErrRouterClosed = errors.New("HA job router is stopped")

// Subscription represents an active NATS Core subscription.
type Subscription interface {
	Unsubscribe() error
}

// Bus abstracts NATS Core request-reply and subscription operations for HA job routing.
type Bus interface {
	Request(ctx context.Context, subject string, data []byte) ([]byte, error)
	Subscribe(subject string, handler func(data []byte, reply func([]byte) error)) (Subscription, error)
	RegisterReconnectHandler(fn func()) func()
}

type natsClientBus struct {
	client *hanats.Client
}

// NewNATSBus adapts a managed shared/ha/nats.Client to the jobs Bus interface.
func NewNATSBus(client *hanats.Client) Bus {
	return &natsClientBus{client: client}
}

func (b *natsClientBus) Request(ctx context.Context, subject string, data []byte) ([]byte, error) {
	if b.client == nil {
		return nil, hanats.ErrClientClosed
	}
	st := b.client.Status()
	if st.State == hanats.StateClosed {
		return nil, hanats.ErrClientClosed
	}
	if !st.Connected {
		return nil, fmt.Errorf("%w (state=%s)", ErrNATSNotConnected, st.State)
	}
	msg, err := b.client.RequestWithContext(ctx, subject, data)
	if err != nil {
		return nil, redact.Error(err)
	}
	return msg.Data, nil
}

func (b *natsClientBus) Subscribe(subject string, handler func(data []byte, reply func([]byte) error)) (Subscription, error) {
	if b.client == nil {
		return nil, hanats.ErrClientClosed
	}
	return b.client.Subscribe(subject, func(m *natsgo.Msg) {
		if m == nil {
			return
		}
		replyFn := func(resp []byte) error {
			if m.Reply == "" {
				return nil
			}
			return redact.Error(m.Respond(resp))
		}
		handler(m.Data, replyFn)
	})
}

func (b *natsClientBus) RegisterReconnectHandler(fn func()) func() {
	if b.client == nil {
		return func() {}
	}
	return b.client.RegisterReconnectHandler(fn)
}

// LocalDeliverer enqueues a job onto a peer's local job stream on the owning replica.
type LocalDeliverer interface {
	DeliverLocalJob(ctx context.Context, accountID, peerID string, req *proto.JobRequest, enqueueTimeout time.Duration) error
}

// LivenessProvider returns this Management replica's current peer-liveness registration ID.
type LivenessProvider interface {
	InstanceID() string
}

// RouterConfig configures a Router.
type RouterConfig struct {
	InstanceID          lease.InstanceID
	DispatchTimeout     time.Duration
	LocalEnqueueTimeout time.Duration
	Meter               metric.Meter
}

// RouterStats holds atomic counters observed by the HA job router.
type RouterStats struct {
	JobsRouted      int64
	JobsRouteErrors int64
	JobsReceived    int64
}

type routerMetrics struct {
	jobsRouted      metric.Int64Counter
	jobsRouteErrors metric.Int64Counter
	jobsReceived    metric.Int64Counter
}

func newRouterMetrics(meter metric.Meter) (*routerMetrics, error) {
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("gannet.ha.jobs")
	}
	m := &routerMetrics{}
	var err error
	if m.jobsRouted, err = meter.Int64Counter("gannet_ha_jobs_routed_total"); err != nil {
		return nil, err
	}
	if m.jobsRouteErrors, err = meter.Int64Counter("gannet_ha_jobs_route_errors_total"); err != nil {
		return nil, err
	}
	if m.jobsReceived, err = meter.Int64Counter("gannet_ha_jobs_received_total"); err != nil {
		return nil, err
	}
	return m, nil
}

// Router implements job.HAHandler using PostgreSQL for authoritative ownership,
// pending-job uniqueness, and response deadlines, and NATS Core for cross-replica
// job dispatch to the owning Management replica's peer-liveness instance subject.
type Router struct {
	store     *Store
	bus       Bus
	deliverer LocalDeliverer
	liveness  LivenessProvider
	cfg       RouterConfig
	metrics   *routerMetrics

	mu              sync.Mutex
	subMu           sync.Mutex
	currentLiveness LivenessInstanceID
	sub             Subscription
	unregReconnect  func()
	started         bool
	stopped         bool
	runCtx          context.Context
	cancel          context.CancelFunc

	inFlightWg sync.WaitGroup

	jobsRouted      atomic.Int64
	jobsRouteErrors atomic.Int64
	jobsReceived    atomic.Int64
}

var _ job.HAHandler = (*Router)(nil)

// NewRouter creates a Router for HA peer job coordination.
func NewRouter(store *Store, bus Bus, deliverer LocalDeliverer, liveness LivenessProvider, cfg RouterConfig) (*Router, error) {
	if store == nil {
		return nil, errors.New("HA job store is required")
	}
	if bus == nil {
		return nil, errors.New("NATS bus is required for HA job router")
	}
	if deliverer == nil {
		return nil, errors.New("local job deliverer is required")
	}
	if liveness == nil {
		return nil, errors.New("peer liveness provider is required")
	}
	if cfg.InstanceID == "" {
		return nil, errors.New("HA instance ID is required for job router")
	}
	if cfg.DispatchTimeout <= 0 {
		cfg.DispatchTimeout = DefaultDispatchTimeout
	}
	if cfg.LocalEnqueueTimeout <= 0 {
		cfg.LocalEnqueueTimeout = DefaultLocalEnqueueTimeout
	}

	metrics, err := newRouterMetrics(cfg.Meter)
	if err != nil {
		return nil, fmt.Errorf("create HA job router metrics: %w", err)
	}

	return &Router{
		store:     store,
		bus:       bus,
		deliverer: deliverer,
		liveness:  liveness,
		cfg:       cfg,
		metrics:   metrics,
	}, nil
}

// Start subscribes to this replica's current peer-liveness instance subject and
// registers a NATS reconnect handler to keep the subscription active.
func (r *Router) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return ErrRouterClosed
	}
	if r.started {
		r.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.started = true
	r.runCtx = runCtx
	r.cancel = cancel
	r.mu.Unlock()

	// Register reconnect handler BEFORE the initial subscribe so a deferred initial
	// connect cannot slip through the window between subscribe and registration.
	unreg := r.bus.RegisterReconnectHandler(func() {
		if err := r.syncSubscription(); err != nil {
			log.Warnf("resubscribe HA job instance subject on NATS reconnect: %v", redact.Error(err))
		}
	})

	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		unreg()
		return ErrRouterClosed
	}
	r.unregReconnect = unreg
	r.mu.Unlock()

	if err := r.syncSubscription(); err != nil {
		log.WithContext(ctx).Warnf("initial HA job instance subscription deferred until NATS reconnect: %v", redact.Error(err))
	}
	return nil
}

// OnInstanceIDChanged updates the NATS job subscription when peer liveness registers
// or re-registers under a new epoch instance ID.
func (r *Router) OnInstanceIDChanged(newID string) {
	if newID == "" {
		return
	}
	r.mu.Lock()
	active := r.started && !r.stopped
	r.mu.Unlock()
	if !active {
		return
	}
	if err := r.syncSubscription(); err != nil {
		log.Warnf("update HA job subscription for new peer-liveness ID: %v", redact.Error(err))
	}
}

// Stop unregisters NATS hooks, unsubscribes the instance job subject, cancels active
// dispatch handlers, and waits for in-flight handlers to finish. Stop is idempotent.
func (r *Router) Stop() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	unreg := r.unregReconnect
	cancel := r.cancel
	r.unregReconnect = nil
	r.cancel = nil
	r.mu.Unlock()

	if unreg != nil {
		unreg()
	}

	r.subMu.Lock()
	sub := r.sub
	r.sub = nil
	r.currentLiveness = ""
	r.subMu.Unlock()
	if sub != nil {
		if err := sub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe HA job subject on stop: %v", redact.Error(err))
		}
	}

	if cancel != nil {
		cancel()
	}
	r.inFlightWg.Wait()
}

// Stats returns a snapshot of router counters.
func (r *Router) Stats() RouterStats {
	return RouterStats{
		JobsRouted:      r.jobsRouted.Load(),
		JobsRouteErrors: r.jobsRouteErrors.Load(),
		JobsReceived:    r.jobsReceived.Load(),
	}
}

// CreateAndRouteJob validates peer liveness ownership, persists the durable pending
// job with a response deadline in PostgreSQL, and dispatches it to the owning replica.
func (r *Router) CreateAndRouteJob(ctx context.Context, accountID, peerID string, j *types.Job, responseWait time.Duration) error {
	ownerID, err := r.store.CreateDurablePendingJob(ctx, j, responseWait)
	if err != nil {
		switch {
		case errors.Is(err, ErrPeerNotConnected):
			return status.Errorf(status.BadRequest, "peer not connected")
		case errors.Is(err, ErrPeerHasPendingJob):
			return status.Errorf(status.BadRequest, "peer already has pending job")
		default:
			return status.Errorf(status.Internal, "create durable peer job: %v", err)
		}
	}

	r.jobsRouted.Add(1)
	r.metrics.jobsRouted.Add(ctx, 1)

	// Peer ownership comes from peer_connections (Sync stream liveness); with
	// connection-level load-balancer affinity, Sync and Job share the same replica.
	// If the Job stream is not currently open on the owning replica, delivery fails
	// with ErrPeerNotConnected and maps to status.BadRequest.
	localLivenessID := LivenessInstanceID(r.liveness.InstanceID())
	var routeErr error
	if ownerID == localLivenessID && localLivenessID != "" {
		routeErr = r.deliverJobLocally(ctx, j)
	} else {
		routeErr = r.dispatchToRemoteOwner(ctx, AccountID(accountID), PeerID(peerID), JobID(j.ID), ownerID)
	}

	if routeErr != nil {
		r.jobsRouteErrors.Add(1)
		r.metrics.jobsRouteErrors.Add(ctx, 1)

		// On an ambiguous remote dispatch timeout, the owning replica may already have
		// delivered the job to the peer; leave the durable row pending so either the
		// peer response completes it or the response_deadline reaper expires it cleanly.
		if isAmbiguousDispatchTimeout(routeErr) {
			return status.Errorf(status.Internal, "dispatch peer job timed out: %s", redact.ErrorString(routeErr))
		}

		failCtx, failCancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.DispatchTimeout)
		failReason := fmt.Sprintf("Job dispatch failed: %s", redact.ErrorString(routeErr))
		if failErr := r.store.FailPendingJob(failCtx, AccountID(accountID), PeerID(peerID), JobID(j.ID), failReason); failErr != nil {
			log.WithContext(ctx).Errorf("mark failed HA job %s after dispatch error: %v", j.ID, failErr)
		}
		failCancel()

		if errors.Is(routeErr, ErrPeerNotConnected) || errors.Is(routeErr, job.ErrNoLocalJobChannel) {
			return status.Errorf(status.BadRequest, "peer not connected")
		}
		return status.Errorf(status.Internal, "dispatch peer job: %s", redact.ErrorString(routeErr))
	}

	return nil
}

func isAmbiguousDispatchTimeout(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, natsgo.ErrTimeout)
}

// HandleResponse completes a pending peer job in PostgreSQL after verifying that
// peerID owns the job and the job is still pending.
func (r *Router) HandleResponse(ctx context.Context, peerID string, j *types.Job) error {
	return r.store.CompletePendingJob(ctx, PeerID(peerID), j)
}

func (r *Router) deliverJobLocally(ctx context.Context, j *types.Job) error {
	streamReq, err := j.ToStreamJobRequest()
	if err != nil {
		return fmt.Errorf("build stream job request: %w", err)
	}
	return r.deliverer.DeliverLocalJob(ctx, j.AccountID, j.PeerID, streamReq, r.cfg.LocalEnqueueTimeout)
}

func (r *Router) dispatchToRemoteOwner(ctx context.Context, accountID AccountID, peerID PeerID, jobID JobID, ownerID LivenessInstanceID) error {
	subject, err := InstanceSubject(ownerID)
	if err != nil {
		return err
	}
	payload, err := DispatchCommand{
		Version:          DispatchProtocolVersion,
		JobID:            jobID,
		AccountID:        accountID,
		PeerID:           peerID,
		OriginInstanceID: r.cfg.InstanceID,
		TargetInstanceID: ownerID,
	}.Encode()
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.cfg.DispatchTimeout)
	defer cancel()

	rawAck, err := r.bus.Request(reqCtx, subject, payload)
	if err != nil {
		return fmt.Errorf("route job %s to owning replica: %w", jobID, redact.Error(err))
	}

	ack, err := DecodeDispatchAck(rawAck)
	if err != nil {
		return err
	}
	if !ack.Accepted {
		if ack.Code == AckCodePeerNotConnected {
			return ErrPeerNotConnected
		}
		if ack.Error != "" {
			return errors.New(ack.Error)
		}
		return errors.New("owning replica rejected job dispatch")
	}
	return nil
}

// syncSubscription serializes NATS subscription swaps under subMu and always
// subscribes to the latest peer-liveness instance ID so stale epochs or
// concurrent reconnects cannot leak or overwrite an active subscription.
func (r *Router) syncSubscription() error {
	r.subMu.Lock()
	defer r.subMu.Unlock()

	r.mu.Lock()
	stopped := r.stopped
	r.mu.Unlock()
	if stopped {
		return nil
	}

	id := LivenessInstanceID(r.liveness.InstanceID())
	oldSub := r.sub
	r.sub = nil
	r.currentLiveness = ""
	if oldSub != nil {
		if err := oldSub.Unsubscribe(); err != nil {
			log.Debugf("unsubscribe previous HA job subject: %v", redact.Error(err))
		}
	}
	if id == "" {
		return nil
	}

	subject, err := InstanceSubject(id)
	if err != nil {
		return err
	}

	sub, err := r.bus.Subscribe(subject, r.handleDispatchMessage)
	if err != nil {
		return err
	}

	r.mu.Lock()
	stopped = r.stopped
	r.mu.Unlock()
	if stopped {
		_ = sub.Unsubscribe()
		return nil
	}

	r.sub = sub
	r.currentLiveness = id
	return nil
}

func (r *Router) handleDispatchMessage(data []byte, reply func([]byte) error) {
	r.mu.Lock()
	if r.stopped || r.runCtx == nil {
		r.mu.Unlock()
		r.sendAck(reply, DispatchAck{Accepted: false, Error: "owning replica is shutting down"})
		return
	}
	baseCtx := r.runCtx
	r.inFlightWg.Add(1)
	r.mu.Unlock()
	defer r.inFlightWg.Done()

	r.jobsReceived.Add(1)
	r.metrics.jobsReceived.Add(baseCtx, 1)

	cmd, err := DecodeDispatchCommand(data)
	if err != nil {
		r.sendAck(reply, DispatchAck{Accepted: false, Error: err.Error()})
		return
	}

	currentID := LivenessInstanceID(r.liveness.InstanceID())
	if currentID == "" || cmd.TargetInstanceID != currentID {
		r.sendAck(reply, DispatchAck{Accepted: false, Error: "target instance mismatch"})
		return
	}

	opCtx, cancel := context.WithTimeout(baseCtx, r.cfg.DispatchTimeout)
	defer cancel()

	storedJob, err := r.store.GetPendingJobForDispatch(opCtx, cmd.AccountID, cmd.JobID, cmd.PeerID)
	if err != nil {
		r.sendAck(reply, DispatchAck{Accepted: false, Error: err.Error()})
		return
	}

	if err := r.deliverJobLocally(opCtx, storedJob); err != nil {
		ack := DispatchAck{Accepted: false, Error: err.Error()}
		if errors.Is(err, job.ErrNoLocalJobChannel) {
			ack.Code = AckCodePeerNotConnected
		}
		r.sendAck(reply, ack)
		return
	}

	r.sendAck(reply, DispatchAck{Accepted: true})
}

func (r *Router) sendAck(reply func([]byte) error, ack DispatchAck) {
	if reply == nil {
		return
	}
	encoded, err := ack.Encode()
	if err != nil {
		log.Warnf("encode HA job dispatch ack: %v", err)
		return
	}
	if err := reply(encoded); err != nil {
		log.Debugf("send HA job dispatch ack: %v", redact.Error(err))
	}
}
