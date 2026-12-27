package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/util/crypt"
)

func TestTrafficEventToStreamEvent(t *testing.T) {
	_, ok := trafficEventToStreamEvent(nil)
	assert.False(t, ok)

	_, ok = trafficEventToStreamEvent(&trafficflow.TrafficEvent{})
	assert.False(t, ok)

	ts := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ev := &trafficflow.TrafficEvent{
		ID:                 "evt-1",
		AccountID:          "acc-1",
		FlowID:             "flow-1",
		EventType:          trafficflow.EventTypeStart,
		Direction:          trafficflow.DirectionEgress,
		ConnectionType:     trafficflow.ConnectionTypeP2P,
		Protocol:           6,
		ReporterID:         "peer-reporter",
		SourceID:           "peer-src",
		SourceType:         trafficflow.EndpointTypePeer,
		SourceName:         "laptop",
		SourceAddress:      "100.64.0.1:51234",
		DestinationID:      "peer-dst",
		DestinationType:    trafficflow.EndpointTypePeer,
		DestinationName:    "db-server",
		DestinationAddress: "100.64.0.2:5432",
		PolicyID:           "pol-1",
		PolicyName:         "allow-db",
		RxBytes:            128,
		TxBytes:            256,
		NumOfStarts:        1,
		Timestamp:          ts,
	}

	got, ok := trafficEventToStreamEvent(ev)
	require.True(t, ok)
	assert.Equal(t, trafficStreamActivityCode, got.ActivityCode)
	assert.Equal(t, "acc-1", got.AccountID)
	assert.Equal(t, "peer-reporter", got.InitiatorID, "falls back to reporter ID when UserID is empty")
	assert.Equal(t, "peer-dst", got.TargetID)
	assert.Equal(t, ts, got.Timestamp)
	assert.Equal(t, "flow-1", got.Meta["flow_id"])
	assert.Equal(t, uint64(128), got.Meta["rx_bytes"])
	assert.Equal(t, ts, got.Meta["window_start"])
	assert.Equal(t, ts, got.Meta["window_end"])

	ev.UserID = "user-42"
	ev.UserEmail = "alice@example.com"
	ev.UserName = "Alice"
	gotWithUser, ok := trafficEventToStreamEvent(ev)
	require.True(t, ok)
	assert.Equal(t, "user-42", gotWithUser.InitiatorID)
	assert.Equal(t, "alice@example.com", gotWithUser.InitiatorEmail)
	assert.Equal(t, "Alice", gotWithUser.InitiatorName)
}

func TestForwardTrafficEventToStreaming_DeliversToDestination(t *testing.T) {
	conn := dbtest.NewConn(t, &eventstreaming.Integration{})
	fe, err := crypt.NewFieldEncrypt("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	require.NoError(t, err)
	repo := eventstreaming.NewRepository(conn, fe)

	received := make(chan eventstreaming.StreamEvent, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload eventstreaming.StreamEvent
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, err = repo.Create(context.Background(), &eventstreaming.Integration{
		AccountID: "acc-e2e",
		Platform:  eventstreaming.PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": srv.URL},
	})
	require.NoError(t, err)

	dispatcher := eventstreaming.NewDispatcher(repo, eventstreaming.DispatcherOptions{
		QueueSize:         8,
		Workers:           1,
		ValidationOptions: eventstreaming.ValidationOptions{AllowInsecureHTTP: true},
	})
	defer dispatcher.Stop()

	hook := forwardTrafficEventToStreaming(dispatcher)
	hook(&trafficflow.TrafficEvent{
		ID:             "evt-stream-1",
		AccountID:      "acc-e2e",
		FlowID:         "flow-stream-1",
		EventType:      trafficflow.EventTypeDrop,
		Direction:      trafficflow.DirectionIngress,
		ConnectionType: trafficflow.ConnectionTypeRouted,
		Protocol:       17,
		ReporterID:     "peer-1",
		SourceID:       "peer-1",
		DestinationID:  "res-1",
		NumOfDrops:     3,
		Timestamp:      time.Now().UTC(),
	})

	select {
	case got := <-received:
		assert.Equal(t, trafficStreamActivityCode, got.ActivityCode)
		assert.Equal(t, "acc-e2e", got.AccountID)
		assert.Equal(t, "res-1", got.TargetID)
		assert.Equal(t, "flow-stream-1", got.Meta["flow_id"])
		assert.Equal(t, "TYPE_DROP", got.Meta["event_type"])
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for forwarded traffic event")
	}
}

func TestForwardAuditEventToStreaming_EnrichesInitiatorAndPreservesDeletedUserMeta(t *testing.T) {
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sqlStore.Close(ctx)) })

	require.NoError(t, sqlStore.SaveUsers(ctx, []*types.User{
		{Id: "admin-1", AccountID: "acc-audit", Role: types.UserRoleAdmin, Name: "Alice Admin", Email: "alice@example.com"},
		{Id: "svc-1", AccountID: "acc-audit", Role: types.UserRoleAdmin, IsServiceUser: true, ServiceUserName: "ci-bot"},
	}))

	fe, err := crypt.NewFieldEncrypt("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	require.NoError(t, err)
	repo := eventstreaming.NewRepository(sqlStore.Conn(), fe)

	received := make(chan eventstreaming.StreamEvent, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload eventstreaming.StreamEvent
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, err = repo.Create(ctx, &eventstreaming.Integration{
		AccountID:  "acc-audit",
		Name:       "Audit Sink",
		Platform:   eventstreaming.PlatformGenericHTTP,
		Enabled:    true,
		EventTypes: []eventstreaming.EventType{eventstreaming.EventTypeActivity},
		Config:     map[string]string{"url": srv.URL},
	})
	require.NoError(t, err)

	dispatcher := eventstreaming.NewDispatcher(repo, eventstreaming.DispatcherOptions{
		QueueSize:         8,
		Workers:           1,
		ValidationOptions: eventstreaming.ValidationOptions{AllowInsecureHTTP: true},
	})
	defer dispatcher.Stop()

	hook := forwardAuditEventToStreaming(dispatcher, sqlStore)

	// Deleted-user event carries email and name in unstripped Meta; initiator info is enriched from store.
	hook(&activity.Event{
		ID:          42,
		Timestamp:   time.Now().UTC(),
		Activity:    activity.UserDeleted,
		AccountID:   "acc-audit",
		InitiatorID: "admin-1",
		TargetID:    "deleted-user-99",
		Meta: map[string]any{
			"name":  "Bob Former",
			"email": "bob@example.com",
		},
	})

	select {
	case got := <-received:
		assert.Equal(t, uint64(42), got.ID)
		assert.Equal(t, "Alice Admin", got.InitiatorName)
		assert.Equal(t, "alice@example.com", got.InitiatorEmail)
		assert.Equal(t, "Bob Former", got.Meta["name"])
		assert.Equal(t, "bob@example.com", got.Meta["email"])
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for enriched audit event")
	}

	// Service user initiator resolves ServiceUserName.
	hook(&activity.Event{
		ID:          43,
		Timestamp:   time.Now().UTC(),
		Activity:    activity.PeerRemovedByUser,
		AccountID:   "acc-audit",
		InitiatorID: "svc-1",
		TargetID:    "peer-7",
	})

	select {
	case got := <-received:
		assert.Equal(t, uint64(43), got.ID)
		assert.Equal(t, "ci-bot", got.InitiatorName)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for service-user enriched audit event")
	}
}
