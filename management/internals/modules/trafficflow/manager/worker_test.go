package manager

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
)

func makeRawEvent(accountID, peerID string, ts time.Time) RawFlowEvent {
	evID := uuid.New()
	flowID := uuid.New()
	return RawFlowEvent{
		AccountID:        trafficflow.AccountID(accountID),
		ReporterPeerID:   trafficflow.PeerID(peerID),
		ReceiveTimestamp: ts,
		Event: &flowproto.FlowEvent{
			EventId:   evID[:],
			Timestamp: timestamppb.New(ts),
			FlowFields: &flowproto.FlowFields{
				FlowId:    flowID[:],
				Type:      flowproto.Type_TYPE_START,
				Direction: flowproto.Direction_EGRESS,
				Protocol:  6,
				SourceIp:  netip.MustParseAddr("100.64.0.1").AsSlice(),
				DestIp:    netip.MustParseAddr("100.64.0.2").AsSlice(),
			},
		},
	}
}

func TestWorker_BatchFlushHooksAndIdempotentStop(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)
	enricher := NewEnricher(sqlStore, nil, time.Minute)

	worker := NewWorker(repo, enricher, Config{
		QueueSize:     64,
		BatchSize:     4,
		FlushInterval: 25 * time.Millisecond,
		RetentionDays: -1, // disable background retention for this test
	})

	var hookCount atomic.Int32
	// Register a panicking hook before a healthy hook to verify panic isolation.
	worker.AddEventHook(func(_ *trafficflow.TrafficEvent) {
		panic("boom")
	})
	worker.AddEventHook(func(_ *trafficflow.TrafficEvent) {
		hookCount.Add(1)
	})

	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		require.True(t, worker.Enqueue(makeRawEvent("acc-w", "peer-1", now.Add(time.Duration(i)*time.Millisecond))))
	}

	// Stop must drain all queued events before returning and be idempotent.
	worker.Stop()
	worker.Stop()

	assert.False(t, worker.Enqueue(makeRawEvent("acc-w", "peer-1", now)), "Enqueue after Stop must return false")

	events, total, err := repo.ListByAccount(ctx, "acc-w", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(10), total)
	assert.Len(t, events, 10)
	assert.Equal(t, int32(10), hookCount.Load())
}

func TestWorker_BackpressureDropsWhenQueueFull(t *testing.T) {
	// Use a blocking repository so the worker goroutine pauses on flush and the queue fills up.
	blockCh := make(chan struct{})
	startedCh := make(chan struct{}, 1)
	blockingRepo := &blockingBatchRepo{
		onCreateBatch: func() {
			select {
			case startedCh <- struct{}{}:
			default:
			}
			<-blockCh
		},
	}

	worker := NewWorker(blockingRepo, NewEnricher(nil, nil, time.Minute), Config{
		QueueSize:     2,
		BatchSize:     1,
		FlushInterval: 10 * time.Millisecond,
		RetentionDays: -1,
	})

	now := time.Now().UTC()
	require.True(t, worker.Enqueue(makeRawEvent("acc-bp", "peer-1", now)))
	<-startedCh // worker is now blocked inside CreateBatch

	var rejected int
	for i := 0; i < 10; i++ {
		if !worker.Enqueue(makeRawEvent("acc-bp", "peer-1", now)) {
			rejected++
		}
	}
	assert.Greater(t, rejected, 0, "bounded queue must apply backpressure once full")
	assert.Equal(t, uint64(rejected), worker.DroppedCount())

	close(blockCh)
	worker.Stop()
}

func TestWorker_RetentionCleanup(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)
	now := time.Now().UTC()

	require.NoError(t, repo.CreateBatch(ctx, []*trafficflow.TrafficEvent{
		{
			ID:               "ev-expired",
			AccountID:        "acc-ret",
			FlowID:           "f-old",
			EventType:        trafficflow.EventTypeEnd,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-1",
			Timestamp:        now.AddDate(0, 0, -45),
			ReceiveTimestamp: now.AddDate(0, 0, -45),
		},
		{
			ID:               "ev-fresh",
			AccountID:        "acc-ret",
			FlowID:           "f-new",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-1",
			Timestamp:        now.Add(-time.Hour),
			ReceiveTimestamp: now.Add(-time.Hour),
		},
	}))

	worker := NewWorker(repo, NewEnricher(sqlStore, nil, time.Minute), Config{
		RetentionDays:   30,
		CleanupInterval: time.Hour,
	})
	defer worker.Stop()

	require.Eventually(t, func() bool {
		events, total, err := repo.ListByAccount(ctx, "acc-ret", trafficflow.TrafficEventFilter{})
		return err == nil && total == 1 && len(events) == 1 && events[0].ID == "ev-fresh"
	}, 3*time.Second, 25*time.Millisecond)
}

type blockingBatchRepo struct {
	trafficflow.Repository
	mu            sync.Mutex
	onCreateBatch func()
}

func (r *blockingBatchRepo) CreateBatch(_ context.Context, _ []*trafficflow.TrafficEvent) error {
	r.mu.Lock()
	fn := r.onCreateBatch
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
	return nil
}
