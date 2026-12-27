package notifications

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/activity"
)

func TestSupportedEventTypes_ContainsDashboardAndActivityCodes(t *testing.T) {
	supported := SupportedEventTypes()
	assert.NotEmpty(t, supported)

	dashboardCodes := []EventType{
		EventPeerPendingApproval,
		EventPeerAdd,
		EventRoutingPeerDisconnect,
		EventRoutingPeerDelete,
		EventUserPendingApproval,
		EventUserJoin,
		EventServiceUserCreate,
		EventIdpSyncTokenExpire,
		EventEdrSyncTokenExpire,
	}
	for _, code := range dashboardCodes {
		assert.True(t, IsValidEventType(code), "dashboard event type %s must be supported", code)
		assert.NotEmpty(t, supported[string(code)], "description for %s must be present", code)
	}

	assert.True(t, IsValidEventType(EventType("peer.user.add")))
	assert.True(t, IsValidEventType(EventType("policy.add")))
	assert.False(t, IsValidEventType(EventType("does.not.exist")))
}

func TestMatchEventTypes(t *testing.T) {
	t.Run("peer added with pending approval prioritizes peer.pending.approval before peer.add before peer.user.add", func(t *testing.T) {
		ev := &activity.Event{
			Activity: activity.PeerAddedByUser,
			Meta:     map[string]any{"pending_approval": true},
		}
		matched := MatchEventTypes(ev)
		assert.Equal(t, []EventType{EventPeerPendingApproval, EventPeerAdd, "peer.user.add"}, matched)
	})

	t.Run("peer added via setup key without approval prioritizes peer.add before peer.setupkey.add", func(t *testing.T) {
		ev := &activity.Event{
			Activity: activity.PeerAddedWithSetupKey,
		}
		matched := MatchEventTypes(ev)
		assert.Equal(t, []EventType{EventPeerAdd, "peer.setupkey.add"}, matched)
	})

	t.Run("user joined pending approval prioritizes user.pending.approval before user.join", func(t *testing.T) {
		ev := &activity.Event{
			Activity: activity.UserJoined,
			Meta:     map[string]any{"pending_approval": true},
		}
		matched := MatchEventTypes(ev)
		assert.Equal(t, []EventType{EventUserPendingApproval, EventUserJoin}, matched)
	})

	t.Run("network router deleted prioritizes routing.peer.delete before network.router.delete", func(t *testing.T) {
		ev := &activity.Event{
			Activity: activity.NetworkRouterDeleted,
		}
		matched := MatchEventTypes(ev)
		assert.Equal(t, []EventType{EventRoutingPeerDelete, "network.router.delete"}, matched)
	})

	t.Run("service user created matches service.user.create", func(t *testing.T) {
		ev := &activity.Event{
			Activity: activity.ServiceUserCreated,
		}
		matched := MatchEventTypes(ev)
		assert.Equal(t, []EventType{EventServiceUserCreate}, matched)
	})

	t.Run("ephemeral composite events match via MetaKeyNotificationEvent", func(t *testing.T) {
		for _, tc := range []struct {
			code EventType
			desc string
		}{
			{EventRoutingPeerDisconnect, "Routing peer disconnected"},
			{EventIdpSyncTokenExpire, "IdP sync token expired"},
			{EventEdrSyncTokenExpire, "EDR sync token expired"},
		} {
			ev := &activity.Event{
				AccountID: "acc-1",
				TargetID:  "target-1",
				Meta:      map[string]any{MetaKeyNotificationEvent: string(tc.code)},
			}
			matched := MatchEventTypes(ev)
			assert.Equal(t, []EventType{tc.code}, matched)

			payload := NewPayload(ev, tc.code)
			require.NotNil(t, payload)
			assert.Equal(t, tc.code, payload.EventType)
			assert.Equal(t, string(tc.code), payload.Activity)
			assert.Equal(t, tc.desc, payload.Message)
		}
	})
}

func TestNewPayload(t *testing.T) {
	ts := time.Date(2026, 5, 1, 10, 30, 0, 0, time.UTC)
	ev := &activity.Event{
		ID:          42,
		Timestamp:   ts,
		Activity:    activity.UserJoined,
		InitiatorID: "user-1",
		TargetID:    "user-1",
		AccountID:   "acc-1",
		Meta:        map[string]any{"pending_approval": true},
	}

	payload := NewPayload(ev, EventUserPendingApproval)
	require.NotNil(t, payload)
	assert.Equal(t, "42", payload.ID)
	assert.Equal(t, EventUserPendingApproval, payload.EventType)
	assert.Equal(t, "user.join", payload.Activity)
	assert.Equal(t, "User pending approval", payload.Message)
	assert.Equal(t, AccountID("acc-1"), payload.AccountID)
	assert.Equal(t, ts, payload.Timestamp)
	assert.Equal(t, true, payload.Meta["pending_approval"])
}
