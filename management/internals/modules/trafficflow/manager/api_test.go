package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func TestAPI_ListNetworkTrafficEvents(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)

	for _, u := range []*types.User{
		{Id: "user-owner", AccountID: "acc-api", Role: types.UserRoleOwner},
		{Id: "user-auditor", AccountID: "acc-api", Role: types.UserRoleAuditor},
		{Id: "user-regular", AccountID: "acc-api", Role: types.UserRoleUser},
		{Id: "user-other", AccountID: "acc-other", Role: types.UserRoleOwner},
	} {
		require.NoError(t, sqlStore.SaveUser(ctx, u))
	}

	baseTS := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	require.NoError(t, repo.CreateBatch(ctx, []*trafficflow.TrafficEvent{
		{
			ID:                 "ev-a1",
			AccountID:          "acc-api",
			FlowID:             "flow-a1",
			EventType:          trafficflow.EventTypeStart,
			Direction:          trafficflow.DirectionEgress,
			ConnectionType:     trafficflow.ConnectionTypeP2P,
			Protocol:           6,
			ReporterID:         "peer-1",
			SourceID:           "peer-1",
			SourceType:         trafficflow.EndpointTypePeer,
			SourceName:         "web-1",
			SourceAddress:      "100.64.0.1:40000",
			DestinationID:      "peer-2",
			DestinationType:    trafficflow.EndpointTypePeer,
			DestinationName:    "db-1",
			DestinationAddress: "100.64.0.2:5432",
			UserID:             "user-owner",
			UserEmail:          "owner@example.com",
			UserName:           "Owner",
			PolicyID:           "pol-1",
			PolicyName:         "Default",
			RxBytes:            512,
			TxBytes:            1024,
			RxPackets:          4,
			TxPackets:          8,
			NumOfStarts:        1,
			Timestamp:          baseTS,
			ReceiveTimestamp:   baseTS,
			WindowStart:        baseTS,
			WindowEnd:          baseTS.Add(time.Minute),
		},
		{
			ID:                 "ev-a2",
			AccountID:          "acc-api",
			FlowID:             "flow-a2",
			EventType:          trafficflow.EventTypeDrop,
			Direction:          trafficflow.DirectionIngress,
			ConnectionType:     trafficflow.ConnectionTypeRouted,
			Protocol:           17,
			ReporterID:         "peer-2",
			SourceID:           "peer-3",
			SourceType:         trafficflow.EndpointTypePeer,
			SourceName:         "client-3",
			SourceAddress:      "100.64.0.3:53000",
			DestinationID:      "res-1",
			DestinationType:    trafficflow.EndpointTypeHostResource,
			DestinationName:    "dns-internal",
			DestinationAddress: "10.0.0.53:53",
			UserID:             "user-auditor",
			UserEmail:          "auditor@example.com",
			RxBytes:            256,
			TxBytes:            128,
			Timestamp:          baseTS.Add(5 * time.Minute),
			ReceiveTimestamp:   baseTS.Add(5 * time.Minute),
		},
		{
			ID:               "ev-other",
			AccountID:        "acc-other",
			FlowID:           "flow-other",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Protocol:         6,
			ReporterID:       "peer-x",
			SourceName:       "other-host",
			Timestamp:        baseTS.Add(10 * time.Minute),
			ReceiveTimestamp: baseTS.Add(10 * time.Minute),
		},
	}))

	permMgr := permissions.NewManager(sqlStore)
	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{SigningSecret: "api-sec", RetentionDays: -1})
	defer mgr.Close()

	router := mux.NewRouter().PathPrefix("/api").Subrouter()
	RegisterEndpoints(router, mgr)

	doRequest := func(targetURL, accountID, userID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, targetURL, nil)
		reqCtx := nbcontext.SetUserAuthInContext(req.Context(), auth.UserAuth{
			AccountId: accountID,
			UserId:    userID,
		})
		req = req.WithContext(reqCtx)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	t.Run("auditor reads paginated traffic events with schema match", func(t *testing.T) {
		rec := doRequest("/api/events/network-traffic?page=1&page_size=1", "acc-api", "user-auditor")
		require.Equal(t, http.StatusOK, rec.Code)

		var resp api.NetworkTrafficEventsResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.Page)
		assert.Equal(t, 1, resp.PageSize)
		assert.Equal(t, 2, resp.TotalRecords)
		assert.Equal(t, 2, resp.TotalPages)
		require.Len(t, resp.Data, 1)
		assert.Equal(t, "flow-a2", resp.Data[0].FlowId)
		require.Len(t, resp.Data[0].Events, 1)
		assert.Equal(t, "TYPE_DROP", resp.Data[0].Events[0].Type)
	})

	t.Run("owner filters by reporter, protocol, type, direction, search, and date", func(t *testing.T) {
		url := "/api/events/network-traffic?reporter_id=peer-1&user_id=user-owner&protocol=6&type=TYPE_START&direction=EGRESS&search=db-1&start_date=2026-06-15T09:00:00Z&end_date=2026-06-15T10:01:00Z&sort_by=rx_bytes&sort_order=desc"
		rec := doRequest(url, "acc-api", "user-owner")
		require.Equal(t, http.StatusOK, rec.Code)

		var resp api.NetworkTrafficEventsResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.TotalRecords)
		require.Len(t, resp.Data, 1)
		assert.Equal(t, "flow-a1", resp.Data[0].FlowId)
		assert.Equal(t, "owner@example.com", resp.Data[0].User.Email)
		assert.Equal(t, "Default", resp.Data[0].Policy.Name)
		assert.Equal(t, 512, resp.Data[0].RxBytes)
		assert.Equal(t, 1024, resp.Data[0].TxBytes)
	})

	t.Run("regular user denied with 403", func(t *testing.T) {
		rec := doRequest("/api/events/network-traffic", "acc-api", "user-regular")
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("invalid sort_by SQL injection rejected with 400", func(t *testing.T) {
		rec := doRequest("/api/events/network-traffic?sort_by=timestamp;DROP+TABLE+network_traffic_events", "acc-api", "user-owner")
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		recEncoded := doRequest("/api/events/network-traffic?sort_by=timestamp%3BDROP+TABLE+network_traffic_events", "acc-api", "user-owner")
		assert.Equal(t, http.StatusBadRequest, recEncoded.Code)
	})

	t.Run("invalid filter value rejected with 400", func(t *testing.T) {
		rec := doRequest("/api/events/network-traffic?direction=INVALID", "acc-api", "user-owner")
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		recOverflow := doRequest("/api/events/network-traffic?page=1000001", "acc-api", "user-owner")
		assert.Equal(t, http.StatusBadRequest, recOverflow.Code)
	})

	t.Run("account isolation prevents cross-account leakage", func(t *testing.T) {
		rec := doRequest("/api/events/network-traffic", "acc-other", "user-other")
		require.Equal(t, http.StatusOK, rec.Code)

		var resp api.NetworkTrafficEventsResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.TotalRecords)
		require.Len(t, resp.Data, 1)
		assert.Equal(t, "flow-other", resp.Data[0].FlowId)
	})
}
