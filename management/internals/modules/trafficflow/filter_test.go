package trafficflow

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFilterFromRequest_Defaults(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/events/network-traffic", nil)
	f, err := ParseFilterFromRequest(req)
	require.NoError(t, err)

	assert.Equal(t, DefaultPage, f.Page)
	assert.Equal(t, DefaultPageSize, f.PageSize)
	assert.Equal(t, DefaultSortBy, f.SortBy)
	assert.Equal(t, DefaultSortOrder, f.SortOrder)
	assert.Nil(t, f.Protocol)
	assert.Nil(t, f.StartDate)
	assert.Nil(t, f.EndDate)
}

func TestParseFilterFromRequest_ValidFilters(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet,
		"/api/events/network-traffic?page=2&page_size=50&reporter_id=peer-1&user_id=user-1&source_id=src-1&destination_id=dst-1&protocol=6&type=TYPE_START&connection_type=P2P&direction=EGRESS&search=alice&start_date=2026-01-01T00:00:00Z&end_date=2026-01-02T00:00:00Z&sort_by=rx_bytes&sort_order=ASC",
		nil)
	f, err := ParseFilterFromRequest(req)
	require.NoError(t, err)

	assert.Equal(t, 2, f.Page)
	assert.Equal(t, 50, f.PageSize)
	assert.Equal(t, "peer-1", f.ReporterID)
	assert.Equal(t, "user-1", f.UserID)
	assert.Equal(t, "src-1", f.SourceID)
	assert.Equal(t, "dst-1", f.DestinationID)
	require.NotNil(t, f.Protocol)
	assert.Equal(t, uint16(6), *f.Protocol)
	assert.Equal(t, EventTypeStart, f.EventType)
	assert.Equal(t, ConnectionTypeP2P, f.ConnectionType)
	assert.Equal(t, DirectionEgress, f.Direction)
	assert.Equal(t, "alice", f.Search)
	require.NotNil(t, f.StartDate)
	require.NotNil(t, f.EndDate)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), *f.StartDate)
	assert.Equal(t, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), *f.EndDate)
	assert.Equal(t, "rx_bytes", f.SortBy)
	assert.Equal(t, "asc", f.SortOrder)

	col, err := f.SortColumn()
	require.NoError(t, err)
	assert.Equal(t, "rx_bytes", col)
	dir, err := f.SortDirectionSQL()
	require.NoError(t, err)
	assert.Equal(t, "ASC", dir)
	assert.Equal(t, 50, f.Offset())
	assert.Equal(t, 50, f.Limit())
}

func TestParseFilterFromRequest_PageSizeCapped(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/events/network-traffic?page_size=999999", nil)
	f, err := ParseFilterFromRequest(req)
	require.NoError(t, err)
	assert.Equal(t, MaxPageSize, f.PageSize)
}

func TestParseFilterFromRequest_FailClosedInvalidInputs(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"negative page", "page=-1"},
		{"zero page", "page=0"},
		{"overflow page above MaxPage", "page=1000001"},
		{"extreme int64 overflow page", "page=999999999999999999999"},
		{"non-int page", "page=abc"},
		{"zero page_size", "page_size=0"},
		{"negative page_size", "page_size=-5"},
		{"sql injection sort_by", "sort_by=timestamp;DROP+TABLE+network_traffic_events--"},
		{"encoded sql injection sort_by", "sort_by=timestamp%3BDROP+TABLE+network_traffic_events--"},
		{"unknown sort_by", "sort_by=account_id"},
		{"invalid sort_order", "sort_order=sideways"},
		{"sql injection sort_order", "sort_order=desc;DELETE+FROM+flow_settings"},
		{"encoded sql injection sort_order", "sort_order=desc%3BDELETE+FROM+flow_settings"},
		{"negative protocol", "protocol=-1"},
		{"overflow protocol", "protocol=256"},
		{"non-int protocol", "protocol=tcp"},
		{"invalid type", "type=TYPE_INVALID"},
		{"invalid connection_type", "connection_type=DIRECT"},
		{"invalid direction", "direction=SIDEWAYS"},
		{"invalid start_date", "start_date=not-a-date"},
		{"invalid end_date", "end_date=2026-99-99"},
		{"start after end", "start_date=2026-02-01T00:00:00Z&end_date=2026-01-01T00:00:00Z"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/events/network-traffic?"+tc.query, nil)
			_, err := ParseFilterFromRequest(req)
			require.Error(t, err, "invalid query %q must fail closed", tc.query)
		})
	}
}

func TestFilterValidate_ProgrammaticSQLiRejected(t *testing.T) {
	f := TrafficEventFilter{SortBy: "1; DROP TABLE users"}
	require.Error(t, f.Validate())
	_, err := f.SortColumn()
	require.Error(t, err)

	f2 := TrafficEventFilter{SortOrder: "DESC; --"}
	require.Error(t, f2.Validate())
	_, err = f2.SortDirectionSQL()
	require.Error(t, err)

	f3 := TrafficEventFilter{Page: MaxPage + 1, PageSize: MaxPageSize}
	require.Error(t, f3.Validate())
	assert.GreaterOrEqual(t, f3.Offset(), 0, "Offset must never overflow to negative")
}
