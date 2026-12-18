package trafficflow

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultPage is the default 1-indexed page number.
	DefaultPage = 1
	// MaxPage caps the maximum 1-indexed page number to prevent SQL OFFSET integer overflow.
	MaxPage = 1_000_000
	// DefaultPageSize is the default number of records returned per page.
	DefaultPageSize = 100
	// MaxPageSize caps the maximum number of records returned per page.
	MaxPageSize = 1000
	// DefaultSortBy is the default sort key.
	DefaultSortBy = "timestamp"
	// DefaultSortOrder is the default sort order.
	DefaultSortOrder = "desc"
)

// allowedSortColumns maps public sort_by keys to safe, fixed SQL column names.
// Any key not present in this map is rejected to prevent SQL injection.
var allowedSortColumns = map[string]string{
	"timestamp":         "timestamp",
	"receive_timestamp": "receive_timestamp",
	"rx_bytes":          "rx_bytes",
	"tx_bytes":          "tx_bytes",
	"rx_packets":        "rx_packets",
	"tx_packets":        "tx_packets",
	"protocol":          "protocol",
	"direction":         "direction",
	"type":              "event_type",
	"event_type":        "event_type",
	"source":            "source_address",
	"destination":       "destination_address",
	"reporter_id":       "reporter_id",
}

// TrafficEventFilter holds validated query filters, pagination, and sorting options.
type TrafficEventFilter struct {
	Page      int
	PageSize  int
	SortBy    string
	SortOrder string

	ReporterID     string
	UserID         string
	SourceID       string
	DestinationID  string
	Protocol       *uint16
	EventType      EventType
	ConnectionType ConnectionType
	Direction      Direction
	Search         string
	StartDate      *time.Time
	EndDate        *time.Time
}

// ParseFilterFromRequest parses and validates network traffic query parameters from r.
// Invalid filter values, timestamps, or sort keys fail closed with an error.
func ParseFilterFromRequest(r *http.Request) (TrafficEventFilter, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return TrafficEventFilter{}, fmt.Errorf("invalid query string: %w", err)
	}
	filter := TrafficEventFilter{
		Page:      DefaultPage,
		PageSize:  DefaultPageSize,
		SortBy:    DefaultSortBy,
		SortOrder: DefaultSortOrder,
	}

	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > MaxPage {
			return TrafficEventFilter{}, fmt.Errorf("invalid page %q: must be an integer between 1 and %d", raw, MaxPage)
		}
		filter.Page = v
	}

	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			return TrafficEventFilter{}, fmt.Errorf("invalid page_size %q: must be a positive integer", raw)
		}
		if v > MaxPageSize {
			v = MaxPageSize
		}
		filter.PageSize = v
	}

	if raw := strings.TrimSpace(q.Get("sort_by")); raw != "" {
		if _, ok := allowedSortColumns[raw]; !ok {
			return TrafficEventFilter{}, fmt.Errorf("invalid sort_by %q", raw)
		}
		filter.SortBy = raw
	}

	if raw := strings.TrimSpace(q.Get("sort_order")); raw != "" {
		lower := strings.ToLower(raw)
		if lower != "asc" && lower != "desc" {
			return TrafficEventFilter{}, fmt.Errorf("invalid sort_order %q: must be asc or desc", raw)
		}
		filter.SortOrder = lower
	}

	filter.ReporterID = strings.TrimSpace(q.Get("reporter_id"))
	filter.UserID = strings.TrimSpace(q.Get("user_id"))
	filter.SourceID = strings.TrimSpace(q.Get("source_id"))
	filter.DestinationID = strings.TrimSpace(q.Get("destination_id"))
	filter.Search = strings.TrimSpace(q.Get("search"))

	if raw := strings.TrimSpace(q.Get("protocol")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > 255 {
			return TrafficEventFilter{}, fmt.Errorf("invalid protocol %q: must be an integer between 0 and 255", raw)
		}
		proto := uint16(v)
		filter.Protocol = &proto
	}

	if raw := strings.TrimSpace(q.Get("type")); raw != "" {
		et := EventType(raw)
		if !et.IsValid() {
			return TrafficEventFilter{}, fmt.Errorf("invalid type %q", raw)
		}
		filter.EventType = et
	}

	if raw := strings.TrimSpace(q.Get("connection_type")); raw != "" {
		ct := ConnectionType(raw)
		if !ct.IsValid() {
			return TrafficEventFilter{}, fmt.Errorf("invalid connection_type %q", raw)
		}
		filter.ConnectionType = ct
	}

	if raw := strings.TrimSpace(q.Get("direction")); raw != "" {
		dir := Direction(raw)
		if !dir.IsValid() {
			return TrafficEventFilter{}, fmt.Errorf("invalid direction %q", raw)
		}
		filter.Direction = dir
	}

	if raw := strings.TrimSpace(q.Get("start_date")); raw != "" {
		t, err := parseTimestamp(raw)
		if err != nil {
			return TrafficEventFilter{}, fmt.Errorf("invalid start_date %q: %w", raw, err)
		}
		filter.StartDate = &t
	}

	if raw := strings.TrimSpace(q.Get("end_date")); raw != "" {
		t, err := parseTimestamp(raw)
		if err != nil {
			return TrafficEventFilter{}, fmt.Errorf("invalid end_date %q: %w", raw, err)
		}
		filter.EndDate = &t
	}

	if filter.StartDate != nil && filter.EndDate != nil && filter.StartDate.After(*filter.EndDate) {
		return TrafficEventFilter{}, fmt.Errorf("start_date must not be after end_date")
	}

	return filter, nil
}

// Validate normalizes defaults and rejects invalid programmatic filter values fail-closed.
func (f *TrafficEventFilter) Validate() error {
	if f.Page == 0 {
		f.Page = DefaultPage
	}
	if f.Page < 1 || f.Page > MaxPage {
		return fmt.Errorf("invalid page %d: must be between 1 and %d", f.Page, MaxPage)
	}

	if f.PageSize == 0 {
		f.PageSize = DefaultPageSize
	}
	if f.PageSize < 1 {
		return fmt.Errorf("invalid page_size %d: must be >= 1", f.PageSize)
	}
	if f.PageSize > MaxPageSize {
		f.PageSize = MaxPageSize
	}

	if f.SortBy == "" {
		f.SortBy = DefaultSortBy
	}
	if _, ok := allowedSortColumns[f.SortBy]; !ok {
		return fmt.Errorf("invalid sort_by %q", f.SortBy)
	}

	if f.SortOrder == "" {
		f.SortOrder = DefaultSortOrder
	}
	f.SortOrder = strings.ToLower(f.SortOrder)
	if f.SortOrder != "asc" && f.SortOrder != "desc" {
		return fmt.Errorf("invalid sort_order %q", f.SortOrder)
	}

	if f.EventType != "" && !f.EventType.IsValid() {
		return fmt.Errorf("invalid event_type %q", f.EventType)
	}
	if f.ConnectionType != "" && !f.ConnectionType.IsValid() {
		return fmt.Errorf("invalid connection_type %q", f.ConnectionType)
	}
	if f.Direction != "" && !f.Direction.IsValid() {
		return fmt.Errorf("invalid direction %q", f.Direction)
	}
	if f.Protocol != nil && *f.Protocol > 255 {
		return fmt.Errorf("invalid protocol %d", *f.Protocol)
	}
	if f.StartDate != nil && f.EndDate != nil && f.StartDate.After(*f.EndDate) {
		return fmt.Errorf("start_date must not be after end_date")
	}

	return nil
}

// SortColumn returns the allowlisted SQL column for SortBy, or an error if SortBy is invalid.
func (f TrafficEventFilter) SortColumn() (string, error) {
	key := f.SortBy
	if key == "" {
		key = DefaultSortBy
	}
	col, ok := allowedSortColumns[key]
	if !ok {
		return "", fmt.Errorf("disallowed sort column %q", key)
	}
	return col, nil
}

// SortDirectionSQL returns the validated SQL sort direction ("ASC" or "DESC").
func (f TrafficEventFilter) SortDirectionSQL() (string, error) {
	switch strings.ToLower(f.SortOrder) {
	case "", "desc":
		return "DESC", nil
	case "asc":
		return "ASC", nil
	default:
		return "", fmt.Errorf("disallowed sort order %q", f.SortOrder)
	}
}

// Offset returns the bounded SQL OFFSET for pagination.
func (f TrafficEventFilter) Offset() int {
	page := f.Page
	if page < 1 {
		return 0
	}
	if page > MaxPage {
		page = MaxPage
	}
	return (page - 1) * f.Limit()
}

// Limit returns the bounded SQL LIMIT for pagination.
func (f TrafficEventFilter) Limit() int {
	if f.PageSize < 1 {
		return DefaultPageSize
	}
	if f.PageSize > MaxPageSize {
		return MaxPageSize
	}
	return f.PageSize
}

func parseTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
