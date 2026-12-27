package server

import (
	"context"
	"sync"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	trafficStreamActivityCode   = eventstreaming.NetworkTrafficActivityCode
	auditInitiatorLookupTimeout = 2 * time.Second
	emailMappingCacheTTL        = 30 * time.Second
)

type cachedEmailMapping struct {
	enabled   bool
	expiresAt time.Time
}

// emailMappingResolver caches per-account user_email_mapping_enabled settings so
// streaming hooks never leak user PII by default and fail closed on lookup error.
type emailMappingResolver struct {
	mgr extra_settings.Manager
	ttl time.Duration

	mu    sync.RWMutex
	cache map[string]cachedEmailMapping
}

func newEmailMappingResolver(mgr extra_settings.Manager) *emailMappingResolver {
	return &emailMappingResolver{
		mgr:   mgr,
		ttl:   emailMappingCacheTTL,
		cache: make(map[string]cachedEmailMapping),
	}
}

func (r *emailMappingResolver) Invalidate(accountID string) {
	if r == nil || accountID == "" {
		return
	}
	r.mu.Lock()
	delete(r.cache, accountID)
	r.mu.Unlock()
}

func (r *emailMappingResolver) Enabled(accountID string) bool {
	if r == nil || r.mgr == nil || accountID == "" {
		return false
	}

	now := time.Now()
	r.mu.RLock()
	if entry, ok := r.cache[accountID]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.enabled
	}
	r.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), auditInitiatorLookupTimeout)
	defer cancel()

	extra, err := r.mgr.GetExtraSettings(ctx, accountID)
	if err != nil || extra == nil {
		// Fail closed: omit PII when settings cannot be read.
		return false
	}

	r.mu.Lock()
	r.cache[accountID] = cachedEmailMapping{
		enabled:   extra.UserEmailMappingEnabled,
		expiresAt: now.Add(r.ttl),
	}
	r.mu.Unlock()
	return extra.UserEmailMappingEnabled
}

// trafficEventToStreamEvent converts a persisted TrafficEvent into the canonical
// StreamEvent payload delivered by the shared event streaming dispatcher.
// InitiatorName and InitiatorEmail are populated only when includeEmail is true.
func trafficEventToStreamEvent(event *trafficflow.TrafficEvent, includeEmail bool) (eventstreaming.StreamEvent, bool) {
	if event == nil || event.AccountID == "" {
		return eventstreaming.StreamEvent{}, false
	}

	ts := event.Timestamp.UTC()
	windowStart := event.WindowStart.UTC()
	if event.WindowStart.IsZero() {
		windowStart = ts
	}
	windowEnd := event.WindowEnd.UTC()
	if event.WindowEnd.IsZero() {
		windowEnd = ts
	}

	initiatorID := event.UserID
	if initiatorID == "" {
		initiatorID = string(event.ReporterID)
	}

	msg := string(event.EventType)
	if msg == "" {
		msg = "Network traffic event"
	}

	meta := map[string]any{
		"traffic_event_id": event.ID,
		"flow_id":          event.FlowID,
		"event_type":       string(event.EventType),
		"direction":        string(event.Direction),
		"connection_type":  string(event.ConnectionType),
		"protocol":         event.Protocol,
		"reporter_id":      string(event.ReporterID),
		"source": map[string]any{
			"id":           event.SourceID,
			"type":         string(event.SourceType),
			"name":         event.SourceName,
			"os":           event.SourceOS,
			"address":      event.SourceAddress,
			"dns_label":    event.SourceDNSLabel,
			"city":         event.SourceCity,
			"country_code": event.SourceCountryCode,
		},
		"destination": map[string]any{
			"id":           event.DestinationID,
			"type":         string(event.DestinationType),
			"name":         event.DestinationName,
			"os":           event.DestinationOS,
			"address":      event.DestinationAddress,
			"dns_label":    event.DestinationDNSLabel,
			"city":         event.DestinationCity,
			"country_code": event.DestinationCountryCode,
		},
		"policy_id":     event.PolicyID,
		"policy_name":   event.PolicyName,
		"icmp_type":     event.ICMPType,
		"icmp_code":     event.ICMPCode,
		"rx_bytes":      event.RxBytes,
		"rx_packets":    event.RxPackets,
		"tx_bytes":      event.TxBytes,
		"tx_packets":    event.TxPackets,
		"num_of_starts": event.NumOfStarts,
		"num_of_ends":   event.NumOfEnds,
		"num_of_drops":  event.NumOfDrops,
		"window_start":  windowStart,
		"window_end":    windowEnd,
	}

	streamEvent := eventstreaming.StreamEvent{
		EventID:      event.ID,
		Timestamp:    ts,
		Activity:     "Network traffic event",
		ActivityCode: trafficStreamActivityCode,
		Message:      msg,
		AccountID:    string(event.AccountID),
		InitiatorID:  initiatorID,
		TargetID:     event.DestinationID,
		Meta:         meta,
		EventType:    eventstreaming.EventTypeNetworkTraffic,
	}
	if includeEmail {
		streamEvent.InitiatorName = event.UserName
		streamEvent.InitiatorEmail = event.UserEmail
	}
	return streamEvent, true
}

func forwardTrafficEventToStreaming(dispatcher *eventstreaming.Dispatcher, emailResolver *emailMappingResolver) trafficflow.EventHook {
	return func(event *trafficflow.TrafficEvent) {
		if dispatcher == nil || event == nil || event.AccountID == "" {
			return
		}
		includeEmail := emailResolver.Enabled(string(event.AccountID))
		streamEvent, ok := trafficEventToStreamEvent(event, includeEmail)
		if !ok {
			return
		}
		dispatcher.EnqueueStreamEvent(streamEvent)
	}
}

// forwardAuditEventToStreaming forwards persisted audit events received from
// DefaultAccountManager's event hook (which preserves unstripped Meta such as
// deleted-user email and name) to the event streaming dispatcher. Initiator name
// and email are included only when user_email_mapping_enabled is true for the account.
func forwardAuditEventToStreaming(dispatcher *eventstreaming.Dispatcher, st store.Store, emailResolver *emailMappingResolver) func(*activity.Event) {
	return func(event *activity.Event) {
		if dispatcher == nil || event == nil || event.AccountID == "" {
			return
		}
		enriched := event.Copy()
		if emailResolver.Enabled(event.AccountID) {
			enrichAuditEventInitiator(enriched, st)
		} else {
			enriched.InitiatorName = ""
			enriched.InitiatorEmail = ""
		}
		dispatcher.Enqueue(enriched)
	}
}

func enrichAuditEventInitiator(event *activity.Event, st store.Store) {
	if event == nil || st == nil {
		return
	}
	if event.InitiatorName != "" && event.InitiatorEmail != "" {
		return
	}
	if event.InitiatorID == "" ||
		event.InitiatorID == activity.SystemInitiator ||
		event.InitiatorID == event.AccountID ||
		event.Activity == activity.PeerAddedWithSetupKey {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), auditInitiatorLookupTimeout)
	defer cancel()

	user, err := st.GetUserByUserID(ctx, store.LockingStrengthNone, event.InitiatorID)
	if err != nil || user == nil {
		return
	}
	if event.InitiatorName == "" {
		if user.Name != "" {
			event.InitiatorName = user.Name
		} else if user.IsServiceUser && user.ServiceUserName != "" {
			event.InitiatorName = user.ServiceUserName
		}
	}
	if event.InitiatorEmail == "" && user.Email != "" {
		event.InitiatorEmail = user.Email
	}
}
