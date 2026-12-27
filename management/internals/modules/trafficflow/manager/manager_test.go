package manager

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestManager_ExtraSettingsPersistenceAndChangeCallback(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)
	permMgr := permissions.NewManager(sqlStore)

	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{
		ReceiverURL:   "https://mgmt.example.com:443",
		SigningSecret: "mgr-test-secret",
		FlowInterval:  30 * time.Second,
		RetentionDays: -1,
	})
	defer mgr.Close()

	var changeNotifications atomic.Int32
	mgr.SetOnFlowSettingsChanged(func(_ context.Context, accountID string) {
		if accountID == "acc-settings" {
			changeNotifications.Add(1)
		}
	})

	extraMgr := mgr.ExtraSettingsManager()

	// Initial state is disabled.
	got, err := extraMgr.GetExtraSettings(ctx, "acc-settings")
	require.NoError(t, err)
	assert.False(t, got.FlowEnabled)
	assert.Empty(t, got.FlowGroups)

	// Enabling flow settings persists and returns changed=true.
	changed, err := extraMgr.UpdateExtraSettings(ctx, "acc-settings", "user-1", &types.ExtraSettings{
		FlowEnabled:              true,
		FlowGroups:               []string{"grp-2", "grp-1", "grp-1"},
		FlowPacketCounterEnabled: true,
		FlowENCollectionEnabled:  true,
		FlowDnsCollectionEnabled: true,
		UserEmailMappingEnabled:  true,
	})
	require.NoError(t, err)
	assert.True(t, changed)

	require.Eventually(t, func() bool {
		return changeNotifications.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	got, err = extraMgr.GetExtraSettings(ctx, "acc-settings")
	require.NoError(t, err)
	assert.True(t, got.FlowEnabled)
	assert.Equal(t, []string{"grp-1", "grp-2"}, got.FlowGroups)
	assert.True(t, got.FlowPacketCounterEnabled)
	assert.True(t, got.FlowENCollectionEnabled)
	assert.True(t, got.FlowDnsCollectionEnabled)
	assert.True(t, got.UserEmailMappingEnabled)

	// Re-applying identical settings is a no-op (changed=false).
	changed, err = extraMgr.UpdateExtraSettings(ctx, "acc-settings", "user-1", &types.ExtraSettings{
		FlowEnabled:              true,
		FlowGroups:               []string{"grp-1", "grp-2"},
		FlowPacketCounterEnabled: true,
		FlowENCollectionEnabled:  true,
		FlowDnsCollectionEnabled: true,
		UserEmailMappingEnabled:  true,
	})
	require.NoError(t, err)
	assert.False(t, changed)

	// Simulating PUT /api/accounts/{id} which omits FlowENCollectionEnabled and FlowDnsCollectionEnabled
	// (zero values in REST request) must preserve the persisted true values.
	changed, err = extraMgr.UpdateExtraSettings(ctx, "acc-settings", "user-1", &types.ExtraSettings{
		FlowEnabled:              true,
		FlowGroups:               []string{"grp-1", "grp-2"},
		FlowPacketCounterEnabled: false,
	})
	require.NoError(t, err)
	assert.True(t, changed)

	got, err = extraMgr.GetExtraSettings(ctx, "acc-settings")
	require.NoError(t, err)
	assert.False(t, got.FlowPacketCounterEnabled)
	assert.True(t, got.FlowENCollectionEnabled, "FlowENCollectionEnabled must be preserved when omitted by REST update")
	assert.True(t, got.FlowDnsCollectionEnabled, "FlowDnsCollectionEnabled must be preserved when omitted by REST update")
	assert.True(t, got.UserEmailMappingEnabled, "UserEmailMappingEnabled must be preserved when omitted by partial PUT")

	// Explicitly disabling UserEmailMappingEnabled clears it and notifies email-mapping listeners.
	var emailMappingCallbacks atomic.Int32
	mgr.SetOnEmailMappingChanged(func(accountID string) {
		if accountID == "acc-settings" {
			emailMappingCallbacks.Add(1)
		}
	})
	changed, err = extraMgr.UpdateExtraSettings(ctx, "acc-settings", "user-1", &types.ExtraSettings{
		FlowEnabled:             true,
		FlowGroups:              []string{"grp-1", "grp-2"},
		UserEmailMappingEnabled: false,
		UserEmailMappingSet:     true,
	})
	require.NoError(t, err)
	assert.False(t, changed, "toggling only user_email_mapping_enabled does not alter peer FlowConfig")
	assert.Equal(t, int32(1), emailMappingCallbacks.Load())
	got, err = extraMgr.GetExtraSettings(ctx, "acc-settings")
	require.NoError(t, err)
	assert.False(t, got.UserEmailMappingEnabled)

	// DeleteAccountData clears persisted settings and events.
	require.NoError(t, mgr.DeleteAccountData(ctx, "acc-settings"))
	got, err = extraMgr.GetExtraSettings(ctx, "acc-settings")
	require.NoError(t, err)
	assert.False(t, got.FlowEnabled)
}

func TestManager_BuildFlowConfig(t *testing.T) {
	repo, sqlStore := newTestSQLiteRepo(t)
	permMgr := permissions.NewManager(sqlStore)

	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{
		ReceiverURL:   "https://flow.example.com:443",
		SigningSecret: "flow-signing-secret",
		FlowInterval:  45 * time.Second,
		TokenTTL:      time.Hour,
		RetentionDays: -1,
	})
	defer mgr.Close()

	signer, err := trafficflow.NewTokenSigner("flow-signing-secret", time.Hour)
	require.NoError(t, err)

	t.Run("disabled when extraSettings is nil or FlowEnabled is false", func(t *testing.T) {
		fc := mgr.BuildFlowConfig("acc-1", "peer-1", []string{"grp-1"}, nil)
		require.NotNil(t, fc)
		assert.False(t, fc.Enabled)
		require.NotNil(t, fc.Interval)
		assert.Equal(t, 45*time.Second, fc.Interval.AsDuration())
		assert.Empty(t, fc.TokenPayload)
		assert.Empty(t, fc.TokenSignature)

		fc = mgr.BuildFlowConfig("acc-1", "peer-1", []string{"grp-1"}, &types.ExtraSettings{FlowEnabled: false})
		assert.False(t, fc.Enabled)
		require.NotNil(t, fc.Interval)
	})

	t.Run("enabled for all peers when FlowGroups is empty", func(t *testing.T) {
		fc := mgr.BuildFlowConfig("acc-1", "peer-1", nil, &types.ExtraSettings{
			FlowEnabled:              true,
			FlowPacketCounterEnabled: true,
			FlowENCollectionEnabled:  true,
			FlowDnsCollectionEnabled: true,
		})
		require.NotNil(t, fc)
		assert.True(t, fc.Enabled)
		assert.Equal(t, "https://flow.example.com:443", fc.Url)
		assert.True(t, fc.Counters)
		assert.True(t, fc.ExitNodeCollection)
		assert.True(t, fc.DnsCollection)
		require.NotNil(t, fc.Interval)
		assert.Equal(t, 45*time.Second, fc.Interval.AsDuration())

		header := fmt.Sprintf("Bearer %s.%s", fc.TokenSignature, fc.TokenPayload)
		claims, err := signer.VerifyAuthorizationHeader(header, time.Now())
		require.NoError(t, err)
		assert.Equal(t, trafficflow.AccountID("acc-1"), claims.AccountID)
		assert.Equal(t, trafficflow.PeerID("peer-1"), claims.PeerID)
	})

	t.Run("scoped to FlowGroups", func(t *testing.T) {
		extra := &types.ExtraSettings{
			FlowEnabled: true,
			FlowGroups:  []string{"grp-eng"},
		}
		inGroup := mgr.BuildFlowConfig("acc-1", "peer-1", []string{"grp-all", "grp-eng"}, extra)
		assert.True(t, inGroup.Enabled)
		assert.NotEmpty(t, inGroup.TokenSignature)

		outOfGroup := mgr.BuildFlowConfig("acc-1", "peer-2", []string{"grp-all"}, extra)
		assert.False(t, outOfGroup.Enabled)
		assert.Empty(t, outOfGroup.TokenSignature)
		require.NotNil(t, outOfGroup.Interval)
	})

	t.Run("fails closed when signing key or receiver URL is missing", func(t *testing.T) {
		noKeyMgr := NewManager(repo, sqlStore, permMgr, nil, Config{
			ReceiverURL:   "https://flow.example.com:443",
			SigningSecret: "",
			RetentionDays: -1,
		})
		defer noKeyMgr.Close()
		fc := noKeyMgr.BuildFlowConfig("acc-1", "peer-1", nil, &types.ExtraSettings{FlowEnabled: true})
		assert.False(t, fc.Enabled)
		assert.Empty(t, fc.TokenPayload)

		noURLMgr := NewManager(repo, sqlStore, permMgr, nil, Config{
			ReceiverURL:   "",
			SigningSecret: "secret",
			RetentionDays: -1,
		})
		defer noURLMgr.Close()
		fc = noURLMgr.BuildFlowConfig("acc-1", "peer-1", nil, &types.ExtraSettings{FlowEnabled: true})
		assert.False(t, fc.Enabled)
		assert.Empty(t, fc.TokenPayload)
	})
}

func TestManager_ListTrafficEvents_RBACFailClosed(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)

	accountID := "acc-rbac"
	for _, u := range []*types.User{
		{Id: "user-owner", AccountID: accountID, Role: types.UserRoleOwner},
		{Id: "user-admin", AccountID: accountID, Role: types.UserRoleAdmin},
		{Id: "user-auditor", AccountID: accountID, Role: types.UserRoleAuditor},
		{Id: "user-regular", AccountID: accountID, Role: types.UserRoleUser},
		{Id: "user-netadmin", AccountID: accountID, Role: types.UserRoleNetworkAdmin},
	} {
		require.NoError(t, sqlStore.SaveUser(ctx, u))
	}

	permMgr := permissions.NewManager(sqlStore)
	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{SigningSecret: "sec", RetentionDays: -1})
	defer mgr.Close()

	for _, allowedUser := range []string{"user-owner", "user-admin", "user-auditor"} {
		_, _, err := mgr.ListTrafficEvents(ctx, accountID, allowedUser, trafficflow.TrafficEventFilter{})
		require.NoError(t, err, "user %s should be allowed to read traffic events", allowedUser)
	}

	for _, deniedUser := range []string{"user-regular", "user-netadmin"} {
		_, _, err := mgr.ListTrafficEvents(ctx, accountID, deniedUser, trafficflow.TrafficEventFilter{})
		require.Error(t, err, "user %s must be denied", deniedUser)
		sErr, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.PermissionDenied, sErr.Type())
	}

	// Nil permissions manager must fail closed.
	nilPermMgr := NewManager(repo, sqlStore, nil, nil, Config{SigningSecret: "sec", RetentionDays: -1})
	defer nilPermMgr.Close()
	_, _, err := nilPermMgr.ListTrafficEvents(ctx, accountID, "user-owner", trafficflow.TrafficEventFilter{})
	require.Error(t, err)
	sErr, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.PermissionDenied, sErr.Type())
}

func TestExtraSettingsManager_NotifyFlowGroupMembershipChanged(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)
	permMgr := permissions.NewManager(sqlStore)

	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{
		ReceiverURL:   "https://mgmt.example.com:443",
		SigningSecret: "mgr-test-secret",
		RetentionDays: -1,
	})
	defer mgr.Close()

	pushed := make(chan string, 4)
	mgr.SetOnFlowSettingsChanged(func(_ context.Context, accountID string) {
		pushed <- accountID
	})

	extraMgr := mgr.ExtraSettingsManager()

	// Enable flow scoped to grp-flow only.
	_, err := extraMgr.UpdateExtraSettings(ctx, "acc-grp", "user-1", &types.ExtraSettings{
		FlowEnabled: true,
		FlowGroups:  []string{"grp-flow"},
	})
	require.NoError(t, err)
	select {
	case id := <-pushed:
		assert.Equal(t, "acc-grp", id)
	case <-time.After(2 * time.Second):
		t.Fatal("expected initial settings change push")
	}

	// Unrelated group change must NOT trigger a push.
	mgr.NotifyFlowGroupMembershipChanged(ctx, "acc-grp", "grp-other")
	select {
	case id := <-pushed:
		t.Fatalf("unexpected push for unrelated group: %s", id)
	case <-time.After(100 * time.Millisecond):
	}

	// Flow group membership change MUST trigger an immediate push.
	mgr.NotifyFlowGroupMembershipChanged(ctx, "acc-grp", "grp-flow")
	select {
	case id := <-pushed:
		assert.Equal(t, "acc-grp", id)
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate push for flow group membership change")
	}

	// Disabled flow must NOT trigger a push even for a previously referenced group.
	_, err = extraMgr.UpdateExtraSettings(ctx, "acc-grp", "user-1", &types.ExtraSettings{
		FlowEnabled: false,
		FlowGroups:  []string{"grp-flow"},
	})
	require.NoError(t, err)
	select {
	case <-pushed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected push when disabling flow")
	}

	mgr.NotifyFlowGroupMembershipChanged(ctx, "acc-grp", "grp-flow")
	select {
	case id := <-pushed:
		t.Fatalf("unexpected push when flow is disabled: %s", id)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestManager_ExternalRetentionAndCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)
	permMgr := permissions.NewManager(sqlStore)

	now := time.Now().UTC()
	require.NoError(t, repo.CreateBatch(ctx, []*trafficflow.TrafficEvent{
		{
			ID:               "evt-old",
			AccountID:        "acc-ret",
			FlowID:           "flow-old",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Timestamp:        now.AddDate(0, 0, -40),
			ReceiveTimestamp: now.AddDate(0, 0, -40),
			WindowStart:      now.AddDate(0, 0, -40),
			WindowEnd:        now.AddDate(0, 0, -40),
		},
		{
			ID:               "evt-new",
			AccountID:        "acc-ret",
			FlowID:           "flow-new",
			EventType:        trafficflow.EventTypeStart,
			Direction:        trafficflow.DirectionEgress,
			ConnectionType:   trafficflow.ConnectionTypeP2P,
			Timestamp:        now,
			ReceiveTimestamp: now,
			WindowStart:      now,
			WindowEnd:        now,
		},
	}))

	mgr := NewManager(repo, sqlStore, permMgr, nil, Config{
		SigningSecret:        "sec",
		RetentionDays:        30,
		CleanupInterval:      12 * time.Hour,
		DisableRetentionLoop: true,
	})
	defer mgr.Close()

	days, interval := mgr.RetentionConfig()
	assert.Equal(t, 30, days)
	assert.Equal(t, 12*time.Hour, interval)

	// Because DisableRetentionLoop is true, old events remain until CleanupExpiredEvents runs.
	time.Sleep(50 * time.Millisecond)
	events, total, err := repo.ListByAccount(ctx, "acc-ret", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(2), total)
	assert.Len(t, events, 2)

	// Explicit CleanupExpiredEvents (invoked by HA singleton worker) removes expired events.
	require.NoError(t, mgr.CleanupExpiredEvents(ctx))
	events, total, err = repo.ListByAccount(ctx, "acc-ret", trafficflow.TrafficEventFilter{})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, events, 1)
	assert.Equal(t, "evt-new", events[0].ID)

	// InvalidateAccountCache should not panic or fail.
	mgr.InvalidateAccountCache("acc-ret")
}
