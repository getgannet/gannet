package job

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// ErrNoLocalJobChannel is returned by DeliverLocalJob when the target peer does
// not currently have an open job gRPC stream on this Management replica.
var ErrNoLocalJobChannel = errors.New("peer has no local job channel")

type Event struct {
	PeerID   string
	Request  *proto.JobRequest
	Response *proto.JobResponse
}

// HAHandler coordinates durable peer job creation, cross-replica NATS routing,
// and authoritative response completion when active-active HA is enabled.
type HAHandler interface {
	CreateAndRouteJob(ctx context.Context, accountID, peerID string, job *types.Job, responseWait time.Duration) error
	HandleResponse(ctx context.Context, peerID string, job *types.Job) error
}

type Manager struct {
	mu           *sync.RWMutex
	jobChannels  map[string]*Channel // per-peer job streams
	pending      map[string]*Event   // jobID -> event (transport context in HA mode)
	responseWait time.Duration
	metrics      telemetry.AppMetrics
	Store        store.Store
	peersManager peers.Manager
	haHandler    HAHandler
}

func NewJobManager(metrics telemetry.AppMetrics, store store.Store, peersManager peers.Manager) *Manager {

	return &Manager{
		jobChannels:  make(map[string]*Channel),
		pending:      make(map[string]*Event),
		responseWait: 5 * time.Minute,
		metrics:      metrics,
		mu:           &sync.RWMutex{},
		Store:        store,
		peersManager: peersManager,
	}
}

// CreateJobChannel creates or replaces a channel for a peer
func (jm *Manager) CreateJobChannel(ctx context.Context, accountID, peerID string) *Channel {
	// all pending jobs stored in db for this peer should be failed
	if err := jm.Store.MarkAllPendingJobsAsFailed(ctx, accountID, peerID, "Pending job cleanup: marked as failed automatically due to being stuck too long"); err != nil {
		log.WithContext(ctx).Error(err.Error())
	}

	jm.mu.Lock()
	defer jm.mu.Unlock()

	if ch, ok := jm.jobChannels[peerID]; ok {
		ch.Close()
		delete(jm.jobChannels, peerID)
		jm.failPendingLocked(ctx, accountID, peerID, "Pending job cleanup: job stream replaced by a newer stream")
	}

	ch := NewChannel()
	jm.jobChannels[peerID] = ch
	return ch
}

// SendJob sends a job to a peer and tracks it as pending
func (jm *Manager) SendJob(ctx context.Context, accountID, peerID string, req *proto.JobRequest) error {
	jm.mu.RLock()
	ch, ok := jm.jobChannels[peerID]
	jm.mu.RUnlock()
	if !ok {
		return fmt.Errorf("peer %s has no channel", peerID)
	}

	event := &Event{
		PeerID:  peerID,
		Request: req,
	}

	jm.mu.Lock()
	jm.pending[string(req.ID)] = event
	jm.mu.Unlock()

	if err := ch.AddEvent(ctx, jm.responseWait, event); err != nil {
		jm.cleanup(ctx, accountID, string(req.ID), err.Error())
		return err
	}

	return nil
}

// SetHAHandler attaches the active-active HA job handler. When nil, Manager runs
// in standalone mode with process-local preconditions.
func (jm *Manager) SetHAHandler(h HAHandler) {
	jm.mu.Lock()
	jm.haHandler = h
	jm.mu.Unlock()
}

// IsHAEnabled reports whether an HA job handler is configured.
func (jm *Manager) IsHAEnabled() bool {
	jm.mu.RLock()
	defer jm.mu.RUnlock()
	return jm.haHandler != nil
}

// CreateAndRouteHAJob delegates durable job creation and cross-replica dispatch to the HA handler.
func (jm *Manager) CreateAndRouteHAJob(ctx context.Context, accountID, peerID string, job *types.Job) error {
	jm.mu.RLock()
	h := jm.haHandler
	responseWait := jm.responseWait
	jm.mu.RUnlock()
	if h == nil {
		return fmt.Errorf("HA job handler is not configured")
	}
	return h.CreateAndRouteJob(ctx, accountID, peerID, job, responseWait)
}

// DeliverLocalJob enqueues a job onto this replica's local job stream for peerID using a
// bounded enqueue timeout so NATS dispatch handlers never block indefinitely.
func (jm *Manager) DeliverLocalJob(ctx context.Context, accountID, peerID string, req *proto.JobRequest, enqueueTimeout time.Duration) error {
	jm.mu.RLock()
	ch, ok := jm.jobChannels[peerID]
	jm.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoLocalJobChannel, peerID)
	}

	event := &Event{
		PeerID:  peerID,
		Request: req,
	}

	jm.mu.Lock()
	// PostgreSQL enforces at most one active pending job per peer in HA mode; prune any
	// stale local transport entry for peerID (for example after reaper expiration).
	for existingID, existingEv := range jm.pending {
		if existingEv.PeerID == peerID {
			delete(jm.pending, existingID)
		}
	}
	jm.pending[string(req.ID)] = event
	jm.mu.Unlock()

	if err := ch.AddEvent(ctx, enqueueTimeout, event); err != nil {
		jm.mu.Lock()
		delete(jm.pending, string(req.ID))
		jm.mu.Unlock()
		return err
	}
	return nil
}

// HandleResponse marks a job as finished and moves it to completed
func (jm *Manager) HandleResponse(ctx context.Context, resp *proto.JobResponse, peerKey string) error {
	jm.mu.RLock()
	haHandler := jm.haHandler
	jm.mu.RUnlock()

	if haHandler != nil {
		var job types.Job
		if err := job.ApplyResponse(resp); err != nil {
			return fmt.Errorf("invalid job response: %w", err)
		}
		peerID, err := jm.peersManager.GetPeerID(ctx, peerKey)
		if err != nil {
			return fmt.Errorf("get peer ID: %w", err)
		}
		if err := haHandler.HandleResponse(ctx, peerID, &job); err != nil {
			return fmt.Errorf("complete HA job %s: %w", job.ID, err)
		}
		jm.mu.Lock()
		delete(jm.pending, job.ID)
		jm.mu.Unlock()
		return nil
	}

	jm.mu.Lock()
	defer jm.mu.Unlock()

	// todo: validate job ID and would be nice to use uuid text marshal instead of string
	jobID := string(resp.ID)

	// todo: in this map has jobs for all peers in any account. Consider to validate the jobID association for the peer
	event, ok := jm.pending[jobID]
	if !ok {
		return fmt.Errorf("job %s not found", jobID)
	}
	var job types.Job
	// todo: ApplyResponse should be static. Any member value is unusable in this way
	if err := job.ApplyResponse(resp); err != nil {
		return fmt.Errorf("invalid job response: %v", err)
	}

	peerID, err := jm.peersManager.GetPeerID(ctx, peerKey)
	if err != nil {
		return fmt.Errorf("failed to get peer ID: %v", err)
	}
	if peerID != event.PeerID {
		return fmt.Errorf("peer ID mismatch: %s != %s", peerID, event.PeerID)
	}

	// update or create the store for job response
	err = jm.Store.CompletePeerJob(ctx, &job)
	if err != nil {
		return fmt.Errorf("failed to complete job %s: %v", jobID, err)
	}

	delete(jm.pending, jobID)
	return nil
}

// CloseChannel closes the peer's job channel session and fails its pending jobs. It does nothing
// when a newer job stream has registered a different channel for the peer.
func (jm *Manager) CloseChannel(ctx context.Context, accountID, peerID string, session *Channel) {
	jm.mu.Lock()
	defer jm.mu.Unlock()

	if ch, ok := jm.jobChannels[peerID]; ok {
		if ch != session {
			log.WithContext(ctx).Debugf("skipped closing job channel: peer %s is owned by a newer job stream", peerID)
			return
		}
		ch.Close()
		delete(jm.jobChannels, peerID)
	}

	jm.failPendingLocked(ctx, accountID, peerID, "Time out peer disconnected")
}

// failPendingLocked marks the peer's pending jobs as failed and drops them from memory. The caller
// must hold jm.mu.
func (jm *Manager) failPendingLocked(ctx context.Context, accountID, peerID, reason string) {
	for jobID, ev := range jm.pending {
		if ev.PeerID != peerID {
			continue
		}
		if err := jm.Store.MarkPendingJobsAsFailed(ctx, accountID, peerID, jobID, reason); err != nil {
			log.WithContext(ctx).Errorf("failed to mark pending jobs as failed: %v", err)
		}
		delete(jm.pending, jobID)
	}
}

// cleanup removes a pending job safely
func (jm *Manager) cleanup(ctx context.Context, accountID, jobID string, reason string) {
	jm.mu.Lock()
	defer jm.mu.Unlock()

	if ev, ok := jm.pending[jobID]; ok {
		if err := jm.Store.MarkPendingJobsAsFailed(ctx, accountID, ev.PeerID, jobID, reason); err != nil {
			log.WithContext(ctx).Errorf("failed to mark pending jobs as failed: %v", err)
		}
		delete(jm.pending, jobID)
	}
}

func (jm *Manager) IsPeerConnected(peerID string) bool {
	jm.mu.RLock()
	defer jm.mu.RUnlock()

	_, ok := jm.jobChannels[peerID]
	return ok
}

func (jm *Manager) IsPeerHasPendingJobs(peerID string) bool {
	jm.mu.RLock()
	defer jm.mu.RUnlock()

	for _, ev := range jm.pending {
		if ev.PeerID == peerID {
			return true
		}
	}
	return false
}
