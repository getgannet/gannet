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

func (r *blockingBatchRepo) CreateBatch(ctx context.Context, _ []*trafficflow.TrafficEvent) error {
	r.mu.Lock()
	fn := r.onCreateBatch
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
	return ctx.Err()
}

func TestWorker_ConcurrentStopWaitsForCompletionAndBoundsDrainBudget(t *testing.T) {
	t.Run("concurrent Stop callers all wait for drain", func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{}, 1)
		var flushFinished atomic.Bool

		repo := &blockingBatchRepo{
			onCreateBatch: func() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				flushFinished.Store(true)
			},
		}

		worker := NewWorker(repo, NewEnricher(nil, nil, time.Minute), Config{
			QueueSize:       16,
			BatchSize:       1,
			FlushInterval:   10 * time.Millisecond,
			RetentionDays:   -1,
			ShutdownTimeout: 2 * time.Second,
		})

		require.True(t, worker.Enqueue(makeRawEvent("acc-c", "peer-1", time.Now().UTC())))
		<-started

		var returnedBeforeFlush atomic.Int32
		var stopWG sync.WaitGroup
		for i := 0; i < 4; i++ {
			stopWG.Add(1)
			go func() {
				defer stopWG.Done()
				worker.Stop()
				if !flushFinished.Load() {
					returnedBeforeFlush.Add(1)
				}
			}()
		}

		time.Sleep(30 * time.Millisecond)
		close(release)
		stopWG.Wait()

		assert.Equal(t, int32(0), returnedBeforeFlush.Load(), "every concurrent Stop caller must wait until flush completes")
	})

	t.Run("drain respects single shared ShutdownTimeout budget", func(t *testing.T) {
		var batchCalls atomic.Int32
		slowRepo := &blockingBatchRepo{
			onCreateBatch: func() {
				batchCalls.Add(1)
				time.Sleep(60 * time.Millisecond)
			},
		}

		worker := NewWorker(slowRepo, NewEnricher(nil, nil, time.Minute), Config{
			QueueSize:       64,
			BatchSize:       1,
			FlushInterval:   time.Hour,
			RetentionDays:   -1,
			ShutdownTimeout: 100 * time.Millisecond,
		})

		now := time.Now().UTC()
		for i := 0; i < 20; i++ {
			worker.Enqueue(makeRawEvent("acc-budget", "peer-1", now))
		}

		start := time.Now()
		worker.Stop()
		elapsed := time.Since(start)

		assert.Less(t, elapsed, 400*time.Millisecond, "drain must be bounded by single shared ShutdownTimeout")
		assert.Less(t, batchCalls.Load(), int32(20), "drain must stop once shared ShutdownTimeout expires")
	})
}
