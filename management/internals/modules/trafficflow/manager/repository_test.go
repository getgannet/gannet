package manager

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/store"
)

func newTestSQLiteRepo(t *testing.T) (trafficflow.Repository, *store.SqlStore) {
	t.Helper()
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, sqlStore.Close(ctx))
	})
	return NewRepository(sqlStore.Conn()), sqlStore
}

func TestRepository_FlowSettingsCRUD(t *testing.T) {
	ctx := context.Background()
	repo, _ := newTestSQLiteRepo(t)

	// Missing account returns disabled defaults.
	got, err := repo.GetFlowSettings(ctx, "acc-1")
	require.NoError(t, err)
	assert.False(t, got.FlowEnabled)
	assert.Empty(t, got.FlowGroups)

	// Save new settings.
	require.NoError(t, repo.SaveFlowSettings(ctx, &trafficflow.FlowSettings{
		AccountID:            "acc-1",
		FlowEnabled:          true,
		FlowGroups:           []string{"grp-a", "grp-b"},
		PacketCounterEnabled: true,
		ExitNodeCollection:   true,
		DNSCollection:        true,
		UserEmailMapping:     true,
	}))

	got, err = repo.GetFlowSettings(ctx, "acc-1")
	require.NoError(t, err)
	assert.True(t, got.FlowEnabled)
	assert.Equal(t, []string{"grp-a", "grp-b"}, got.FlowGroups)
	assert.True(t, got.PacketCounterEnabled)
	assert.True(t, got.ExitNodeCollection)
	assert.True(t, got.DNSCollection)
	assert.True(t, got.UserEmailMapping)

	// Upsert updates existing row.
	require.NoError(t, repo.SaveFlowSettings(ctx, &trafficflow.FlowSettings{
		AccountID:            "acc-1",
		FlowEnabled:          false,
		FlowGroups:           []string{},
		PacketCounterEnabled: false,
	}))
	got, err = repo.GetFlowSettings(ctx, "acc-1")
	require.NoError(t, err)
	assert.False(t, got.FlowEnabled)
	assert.Empty(t, got.FlowGroups)
	assert.False(t, got.PacketCounterEnabled)

	// Account deletion cleanup.
	require.NoError(t, repo.DeleteFlowSettingsByAccount(ctx, "acc-1"))
	got, err = repo.GetFlowSettings(ctx, "acc-1")
	require.NoError(t, err)
	assert.False(t, got.FlowEnabled)
}

func TestRepository_TrafficEventsFiltersPaginationIsolationAndRetention(t *testing.T) {
	ctx := context.Background()
	repo, _ := newTestSQLiteRepo(t)

	baseTime := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

	seed := []*trafficflow.TrafficEvent{
		{
			ID:                 "ev-1",
			AccountID:          "acc-1",
			FlowID:             "flow-1",
			EventType:          trafficflow.EventTypeStart,
			Direction:          trafficflow.DirectionEgress,
			ConnectionType:     trafficflow.ConnectionTypeP2P,
			Protocol:           6,
			ReporterID:         "peer-1",
			SourceID:           "peer-1",
			SourceType:         trafficflow.EndpointTypePeer,
			SourceName:         "Alice Laptop",
			SourceAddress:      "100.64.0.1:50000",
			DestinationID:      "peer-2",
			DestinationType:    trafficflow.EndpointTypePeer,
			DestinationName:    "Prod_DB%1!x",
			DestinationAddress: "100.64.0.2:5432",
			UserID:             "user-alice",
			UserEmail:          "alice@example.com",
			UserName:           "Alice",
			PolicyID:           "pol-1",
			PolicyName:         "DB Access",
			RxBytes:            100,
			TxBytes:            500,
			Timestamp:          baseTime,
			ReceiveTimestamp:   baseTime,
		},
		{
			ID:                 "ev-2",
			AccountID:          "acc-1",
			FlowID:             "flow-2",
			EventType:          trafficflow.EventTypeDrop,
			Direction:          trafficflow.DirectionIngress,
			ConnectionType:     trafficflow.ConnectionTypeRouted,
			Protocol:           17,
			ReporterID:         "peer-router",
			SourceID:           "peer-2",
			SourceType:         trafficflow.EndpointTypePeer,
			SourceName:         "Bob Server",
			SourceAddress:      "100.64.0.2:53000",
			DestinationID:      "res-1",
			DestinationType:    trafficflow.EndpointTypeHostResource,
			DestinationName:    "DNS Resolver",
			DestinationAddress: "10.0.0.53:53",
			UserID:             "user-bob",
			UserEmail:          "bob@example.com",
			UserName:           "Bob",
			RxBytes:            900,
			TxBytes:            200,
			Timestamp:          baseTime.Add(time.Minute),
			ReceiveTimestamp:   baseTime.Add(time.Minute),
		},
		{
			ID:               "ev-other-account",
			AccountID:        "acc-2",
			FlowID:           "flow-other",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-9",
			SourceID:         "peer-9",
			SourceName:       "Secret Machine",
			SourceAddress:    "100.64.9.9:443",
			UserID:           "user-eve",
			UserEmail:        "alice@example.com",
			Timestamp:        baseTime.Add(2 * time.Minute),
			ReceiveTimestamp: baseTime.Add(2 * time.Minute),
		},
	}

	// Duplicate insert must be idempotent (OnConflict DoNothing).
	require.NoError(t, repo.CreateBatch(ctx, seed))
	require.NoError(t, repo.CreateBatch(ctx, seed[:1]))

	// Account isolation: acc-1 sees only its 2 events.
	events, total, err := repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		Page: 1, PageSize: 10, SortBy: "timestamp", SortOrder: "desc",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), total)
	require.Len(t, events, 2)
	assert.Equal(t, "ev-2", events[0].ID)
	assert.Equal(t, "ev-1", events[1].ID)

	// Filter by reporter_id, user_id, protocol, type, connection_type, direction.
	protoTCP := uint16(6)
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		ReporterID:     "peer-1",
		UserID:         "user-alice",
		SourceID:       "peer-1",
		DestinationID:  "peer-2",
		Protocol:       &protoTCP,
		EventType:      trafficflow.EventTypeStart,
		ConnectionType: trafficflow.ConnectionTypeP2P,
		Direction:      trafficflow.DirectionEgress,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, events, 1)
	assert.Equal(t, "ev-1", events[0].ID)

	// Case-insensitive search with literal LIKE wildcard and escape characters ('%', '_', '!').
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		Search: "prod_db%1!x",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.Equal(t, "ev-1", events[0].ID)

	// Literal '!' must be escaped cleanly.
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		Search: "1!x",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.Equal(t, "ev-1", events[0].ID)

	// Literal '%' must not match unrelated rows.
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		Search: "%",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.Equal(t, "ev-1", events[0].ID)

	// Date range filter.
	start := baseTime.Add(30 * time.Second)
	end := baseTime.Add(90 * time.Second)
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		StartDate: &start,
		EndDate:   &end,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.Equal(t, "ev-2", events[0].ID)

	// Sorting by rx_bytes ASC.
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		SortBy:    "rx_bytes",
		SortOrder: "asc",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), total)
	assert.Equal(t, "ev-1", events[0].ID)
	assert.Equal(t, "ev-2", events[1].ID)

	// Pagination.
	events, total, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		Page:      2,
		PageSize:  1,
		SortBy:    "timestamp",
		SortOrder: "desc",
	})
	require.NoError(t, err)
	assert.Equal(t, int64(2), total)
	require.Len(t, events, 1)
	assert.Equal(t, "ev-1", events[0].ID)

	// SQL injection rejected fail-closed at repository layer.
	_, _, err = repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{
		SortBy: "timestamp; DROP TABLE network_traffic_events",
	})
	require.Error(t, err)

	// Batched retention deletion.
	sqlRepo := repo.(*sqlRepository)
	sqlRepo.deleteBatchSize = 2
	oldTS := baseTime.Add(-48 * time.Hour)
	var oldBatch []*trafficflow.TrafficEvent
	for i := 0; i < 5; i++ {
		oldBatch = append(oldBatch, &trafficflow.TrafficEvent{
			ID:               fmt.Sprintf("old-%d", i),
			AccountID:        "acc-1",
			FlowID:           fmt.Sprintf("flow-old-%d", i),
			EventType:        trafficflow.EventTypeEnd,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-1",
			Timestamp:        oldTS.Add(time.Duration(i) * time.Second),
			ReceiveTimestamp: oldTS,
		})
	}
	require.NoError(t, repo.CreateBatch(ctx, oldBatch))

	deleted, err := repo.DeleteOlderThan(ctx, baseTime.Add(-24*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, int64(5), deleted)

	// Account deletion removes remaining acc-1 events while preserving acc-2.
	require.NoError(t, repo.DeleteEventsByAccount(ctx, "acc-1"))
	_, totalAcc1, err := repo.ListByAccount(ctx, "acc-1", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(0), totalAcc1)

	_, totalAcc2, err := repo.ListByAccount(ctx, "acc-2", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(1), totalAcc2)
}

func TestRepository_AggregatedEventTypeFilter(t *testing.T) {
	ctx := context.Background()
	repo, _ := newTestSQLiteRepo(t)
	now := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)

	// Real NetBird clients send aggregated events with EventType=TYPE_UNKNOWN and non-zero counters.
	require.NoError(t, repo.CreateBatch(ctx, []*trafficflow.TrafficEvent{
		{
			ID:               "agg-start-end",
			AccountID:        "acc-agg",
			FlowID:           "flow-agg-1",
			EventType:        trafficflow.EventTypeUnknown,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-1",
			NumOfStarts:      2,
			NumOfEnds:        1,
			NumOfDrops:       0,
			Timestamp:        now,
			ReceiveTimestamp: now,
		},
		{
			ID:               "agg-drop",
			AccountID:        "acc-agg",
			FlowID:           "flow-agg-2",
			EventType:        trafficflow.EventTypeUnknown,
			Direction:        trafficflow.DirectionIngress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         17,
			ReporterID:       "peer-1",
			NumOfStarts:      0,
			NumOfEnds:        0,
			NumOfDrops:       3,
			Timestamp:        now.Add(time.Second),
			ReceiveTimestamp: now.Add(time.Second),
		},
	}))

	starts, total, err := repo.ListByAccount(ctx, "acc-agg", trafficflow.TrafficEventFilter{EventType: trafficflow.EventTypeStart})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, starts, 1)
	assert.Equal(t, "agg-start-end", starts[0].ID)

	ends, total, err := repo.ListByAccount(ctx, "acc-agg", trafficflow.TrafficEventFilter{EventType: trafficflow.EventTypeEnd})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, ends, 1)
	assert.Equal(t, "agg-start-end", ends[0].ID)

	drops, total, err := repo.ListByAccount(ctx, "acc-agg", trafficflow.TrafficEventFilter{EventType: trafficflow.EventTypeDrop})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, drops, 1)
	assert.Equal(t, "agg-drop", drops[0].ID)

	unknowns, total, err := repo.ListByAccount(ctx, "acc-agg", trafficflow.TrafficEventFilter{EventType: trafficflow.EventTypeUnknown})
	require.NoError(t, err)
	assert.Equal(t, int64(2), total)
	assert.Len(t, unknowns, 2)
}

func TestOpenEventsConn_DedicatedWALSQLiteAndSplitRepository(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	sqlStore, err := store.NewSqliteStore(ctx, dataDir, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sqlStore.Close(ctx)) })

	eventsConn, dedicated, err := OpenEventsConn(ctx, dataDir, sqlStore.Conn())
	require.NoError(t, err)
	require.True(t, dedicated, "SQLite mode must open a dedicated events connection")
	t.Cleanup(func() { assert.NoError(t, eventsConn.Close()) })

	// Verify dedicated traffic_events.db file exists and uses WAL + NORMAL + 30s busy timeout.
	_, statErr := os.Stat(filepath.Join(dataDir, defaultTrafficEventsSQLiteFile))
	require.NoError(t, statErr)

	var journalMode string
	require.NoError(t, eventsConn.DB(nil).Raw("PRAGMA journal_mode").Scan(&journalMode).Error)
	assert.Equal(t, "wal", strings.ToLower(journalMode))

	var synchronous int
	require.NoError(t, eventsConn.DB(nil).Raw("PRAGMA synchronous").Scan(&synchronous).Error)
	assert.Equal(t, 1, synchronous, "synchronous must be NORMAL (1)")

	var busyTimeout int
	require.NoError(t, eventsConn.DB(nil).Raw("PRAGMA busy_timeout").Scan(&busyTimeout).Error)
	assert.Equal(t, 30000, busyTimeout)

	// Verify SplitRepository persists flow_settings on mainConn and traffic events on eventsConn.
	repo := NewSplitRepository(sqlStore.Conn(), eventsConn)
	require.NoError(t, repo.SaveFlowSettings(ctx, &trafficflow.FlowSettings{
		AccountID:   "acc-split",
		FlowEnabled: true,
		FlowGroups:  []string{"grp-1"},
	}))
	now := time.Now().UTC()
	require.NoError(t, repo.CreateBatch(ctx, []*trafficflow.TrafficEvent{
		{
			ID:               "ev-split-1",
			AccountID:        "acc-split",
			FlowID:           "flow-split-1",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-1",
			Timestamp:        now,
			ReceiveTimestamp: now,
		},
	}))

	// Events must live in eventsConn and NOT in mainConn.
	var mainEventCount, dedicatedEventCount int64
	require.NoError(t, sqlStore.Conn().DB(nil).Model(&trafficflow.TrafficEvent{}).Where("account_id = ?", "acc-split").Count(&mainEventCount).Error)
	require.NoError(t, eventsConn.DB(nil).Model(&trafficflow.TrafficEvent{}).Where("account_id = ?", "acc-split").Count(&dedicatedEventCount).Error)
	assert.Zero(t, mainEventCount)
	assert.Equal(t, int64(1), dedicatedEventCount)

	// FlowSettings must live on mainConn.
	gotSettings, err := repo.GetFlowSettings(ctx, "acc-split")
	require.NoError(t, err)
	assert.True(t, gotSettings.FlowEnabled)
	assert.Equal(t, []string{"grp-1"}, gotSettings.FlowGroups)

	events, total, err := repo.ListByAccount(ctx, "acc-split", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, events, 1)
	assert.Equal(t, "ev-split-1", events[0].ID)
}
