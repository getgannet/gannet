package notifications

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/netbirdio/netbird/management/server/activity"
)

// EventType identifies a notification event code that a channel can subscribe to.
type EventType string

// High-level notification event types exposed in the dashboard UI alongside
// the raw activity codes from management/server/activity.
const (
	EventPeerPendingApproval   EventType = "peer.pending.approval"
	EventPeerAdd               EventType = "peer.add"
	EventRoutingPeerDisconnect EventType = "routing.peer.disconnect"
	EventRoutingPeerDelete     EventType = "routing.peer.delete"
	EventUserPendingApproval   EventType = "user.pending.approval"
	EventUserJoin              EventType = "user.join"
	EventServiceUserCreate     EventType = "service.user.create"
	EventIdpSyncTokenExpire    EventType = "idp.sync.token.expire" //nolint:gosec // Event code identifier, not a credential.
	EventEdrSyncTokenExpire    EventType = "edr.sync.token.expire" //nolint:gosec // Event code identifier, not a credential.
	EventTestNotification      EventType = "notification.test"

	// MetaKeyNotificationEvent carries an explicit composite notification event code
	// (for example routing.peer.disconnect, idp.sync.token.expire, edr.sync.token.expire)
	// on ephemeral notification events that do not correspond to a persisted activity code.
	MetaKeyNotificationEvent = "notification_event"
)

var compositeEventDescriptions = map[EventType]string{ //nolint:gosec // Event code descriptions, not credentials.
	EventPeerPendingApproval:   "Peer pending approval",
	EventPeerAdd:               "Peer added",
	EventRoutingPeerDisconnect: "Routing peer disconnected",
	EventRoutingPeerDelete:     "Routing peer deleted",
	EventUserPendingApproval:   "User pending approval",
	EventIdpSyncTokenExpire:    "IdP sync token expired",
	EventEdrSyncTokenExpire:    "EDR sync token expired",
}

// NotificationPayload is the canonical event body delivered to notification transports.
type NotificationPayload struct {
	ID          string         `json:"id"`
	EventType   EventType      `json:"event_type"`
	Activity    string         `json:"activity"`
	Message     string         `json:"message"`
	AccountID   AccountID      `json:"account_id"`
	InitiatorID string         `json:"initiator_id,omitempty"`
	TargetID    string         `json:"target_id,omitempty"`
	Timestamp   time.Time      `json:"timestamp"`
	Meta        map[string]any `json:"meta,omitempty"`
}

// SupportedEventTypes returns all event type codes and descriptions accepted on
// notification channels. This includes every activity code as well as the
// high-level notification categories used by the dashboard.
func SupportedEventTypes() map[string]string {
	types := activity.AllCodes()
	for code, desc := range compositeEventDescriptions {
		types[string(code)] = desc
	}
	return types
}

// IsValidEventType reports whether code is a recognized notification event type.
func IsValidEventType(code EventType) bool {
	if code == "" {
		return false
	}
	if _, ok := compositeEventDescriptions[code]; ok {
		return true
	}
	_, ok := activity.AllCodes()[string(code)]
	return ok
}

// EventDescription returns a human-readable description for code.
func EventDescription(code EventType) string {
	if desc, ok := compositeEventDescriptions[code]; ok {
		return desc
	}
	if desc, ok := activity.AllCodes()[string(code)]; ok {
		return desc
	}
	if code == EventTestNotification {
		return "Test notification"
	}
	return string(code)
}

// MatchEventTypes returns every notification event type triggered by event,
// ordered from most specific composite notification type to raw activity code.
func MatchEventTypes(event *activity.Event) []EventType {
	if event == nil {
		return nil
	}

	var matched []EventType
	add := func(et EventType) {
		if et != "" && !slices.Contains(matched, et) {
			matched = append(matched, et)
		}
	}

	if event.Meta != nil {
		if raw, ok := event.Meta[MetaKeyNotificationEvent].(string); ok {
			et := EventType(raw)
			if _, known := compositeEventDescriptions[et]; known {
				return []EventType{et}
			}
		}
	}

	switch event.Activity {
	case activity.PeerAddedByUser, activity.PeerAddedWithSetupKey:
		if isMetaBoolTrue(event.Meta, "pending_approval") {
			add(EventPeerPendingApproval)
		}
		add(EventPeerAdd)
	case activity.UserJoined:
		if isMetaBoolTrue(event.Meta, "pending_approval") {
			add(EventUserPendingApproval)
		}
	case activity.NetworkRouterDeleted, activity.RouteRemoved, activity.ExitNodeDeleted:
		add(EventRoutingPeerDelete)
	case activity.PeerRemovedByUser:
		if isMetaBoolTrue(event.Meta, "is_routing_peer") {
			add(EventRoutingPeerDelete)
		}
	}

	if code := event.Activity.StringCode(); code != "" && code != "UNKNOWN_ACTIVITY" {
		add(EventType(code))
	}

	return matched
}

// NewPayload constructs a delivery payload for a stored activity event.
func NewPayload(event *activity.Event, matchedType EventType) *NotificationPayload {
	if event == nil {
		return nil
	}

	var meta map[string]any
	if len(event.Meta) > 0 {
		meta = maps.Clone(event.Meta)
	}

	activityCode := event.Activity.StringCode()
	msg := event.Activity.Message()
	if event.Meta != nil {
		if raw, ok := event.Meta[MetaKeyNotificationEvent].(string); ok && EventType(raw) == matchedType {
			activityCode = string(matchedType)
		}
	}
	if activityCode == "" || activityCode == "UNKNOWN_ACTIVITY" {
		activityCode = string(matchedType)
	}
	if desc, ok := compositeEventDescriptions[matchedType]; ok {
		msg = desc
	}

	ts := event.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	id := fmt.Sprintf("%d", event.ID)
	if event.ID == 0 {
		id = fmt.Sprintf("%s-%d", matchedType, ts.UnixNano())
	}

	return &NotificationPayload{
		ID:          id,
		EventType:   matchedType,
		Activity:    activityCode,
		Message:     msg,
		AccountID:   AccountID(event.AccountID),
		InitiatorID: event.InitiatorID,
		TargetID:    event.TargetID,
		Timestamp:   ts,
		Meta:        meta,
	}
}

// NewTestPayload constructs a synthetic payload for testing a channel.
func NewTestPayload(accountID AccountID, channelID ChannelID, initiatorID string) *NotificationPayload {
	now := time.Now().UTC()
	return &NotificationPayload{
		ID:          fmt.Sprintf("test-%s-%d", channelID, now.UnixNano()),
		EventType:   EventTestNotification,
		Activity:    string(EventTestNotification),
		Message:     "Test notification from Gannet",
		AccountID:   accountID,
		InitiatorID: initiatorID,
		TargetID:    string(channelID),
		Timestamp:   now,
		Meta: map[string]any{
			"test": true,
		},
	}
}

func isMetaBoolTrue(meta map[string]any, key string) bool {
	if meta == nil {
		return false
	}
	v, ok := meta[key]
	if !ok {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}
