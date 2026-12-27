package server

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

func TestAccountManager_DeletePeer_SetsIsRoutingPeerMeta(t *testing.T) {
	ctx := context.Background()
	manager, _, _ := createManagerWithNetworkMapStore(t)

	acc, err := createAccount(manager, "routing_meta_acc", userID, "netbird.cloud")
	require.NoError(t, err)

	setupKey, err := manager.CreateSetupKey(ctx, acc.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)

	addPeer := func(t *testing.T) *nbpeer.Peer {
		t.Helper()
		key, err := wgtypes.GenerateKey()
		require.NoError(t, err)
		pub := key.PublicKey().String()
		p, _, _, _, err := manager.AddPeer(ctx, "", setupKey.Key, "", &nbpeer.Peer{
			Key:  pub,
			Meta: nbpeer.PeerSystemMeta{Hostname: pub},
		}, false)
		require.NoError(t, err)
		return p
	}

	routingPeer := addPeer(t)
	regularPeer := addPeer(t)

	// Place routingPeer into a group used as PeerGroups on a network route.
	routerGroup := &types.Group{
		ID:        "grp-routers",
		AccountID: acc.Id,
		Name:      "Routers",
		Issued:    types.GroupIssuedAPI,
		Peers:     []string{routingPeer.ID},
	}
	require.NoError(t, manager.CreateGroup(ctx, acc.Id, userID, routerGroup))

	prefix := netip.MustParsePrefix("10.20.0.0/24")
	_, err = manager.CreateRoute(ctx, acc.Id, prefix, route.IPv4Network, nil, "", []string{routerGroup.ID}, "corp route", route.NetID("corp-lan"), false, 9999, []string{routerGroup.ID}, nil, true, userID, false, false)
	require.NoError(t, err)

	var mu sync.Mutex
	var events []*activity.Event
	manager.AddEventHook(func(ev *activity.Event) {
		if ev.Activity == activity.PeerRemovedByUser {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
	})

	require.NoError(t, manager.DeletePeer(ctx, acc.Id, routingPeer.ID, userID))
	require.NoError(t, manager.DeletePeer(ctx, acc.Id, regularPeer.ID, userID))

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(events) == 2
	}, 3*time.Second, 10*time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	byTarget := make(map[string]*activity.Event, len(events))
	for _, ev := range events {
		byTarget[ev.TargetID] = ev
	}

	require.Contains(t, byTarget, routingPeer.ID)
	assert.Equal(t, true, byTarget[routingPeer.ID].Meta["is_routing_peer"])

	require.Contains(t, byTarget, regularPeer.ID)
	_, hasFlag := byTarget[regularPeer.ID].Meta["is_routing_peer"]
	assert.False(t, hasFlag)
}

func TestAccountManager_GroupMembershipHooks(t *testing.T) {
	ctx := context.Background()
	manager, _, _ := createManagerWithNetworkMapStore(t)

	acc, err := createAccount(manager, "group_hook_acc", userID, "netbird.cloud")
	require.NoError(t, err)

	setupKey, err := manager.CreateSetupKey(ctx, acc.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	pub := key.PublicKey().String()
	peer, _, _, _, err := manager.AddPeer(ctx, "", setupKey.Key, "", &nbpeer.Peer{
		Key:  pub,
		Meta: nbpeer.PeerSystemMeta{Hostname: pub},
	}, false)
	require.NoError(t, err)

	grp := &types.Group{
		ID:        "grp-flow-test",
		AccountID: acc.Id,
		Name:      "Flow Group",
		Issued:    types.GroupIssuedAPI,
	}
	require.NoError(t, manager.CreateGroup(ctx, acc.Id, userID, grp))

	var mu sync.Mutex
	var calls []string
	manager.AddGroupMembershipHook(func(_ context.Context, accountID, groupID string) {
		mu.Lock()
		calls = append(calls, accountID+":"+groupID)
		mu.Unlock()
	})

	// Renaming without changing peers must NOT fire membership hook.
	require.NoError(t, manager.UpdateGroup(ctx, acc.Id, userID, &types.Group{
		ID:        grp.ID,
		AccountID: acc.Id,
		Name:      "Flow Group Renamed",
		Issued:    types.GroupIssuedAPI,
	}))
	mu.Lock()
	assert.Empty(t, calls)
	mu.Unlock()

	// Adding a peer via UpdateGroup fires hook.
	require.NoError(t, manager.UpdateGroup(ctx, acc.Id, userID, &types.Group{
		ID:        grp.ID,
		AccountID: acc.Id,
		Name:      "Flow Group Renamed",
		Issued:    types.GroupIssuedAPI,
		Peers:     []string{peer.ID},
	}))
	// Removing and re-adding via GroupDeletePeer / GroupAddPeer fires hook.
	require.NoError(t, manager.GroupDeletePeer(ctx, acc.Id, grp.ID, peer.ID))
	require.NoError(t, manager.GroupAddPeer(ctx, acc.Id, grp.ID, peer.ID))

	mu.Lock()
	defer mu.Unlock()
	expected := acc.Id + ":" + grp.ID
	assert.Equal(t, []string{expected, expected, expected}, calls)
}

func TestDefaultAccountManager_MarkPeerDisconnected_NotifiesRoutingPeerHook(t *testing.T) {
	ctx := context.Background()
	manager, _, _ := createManagerWithNetworkMapStore(t)

	acc, err := createAccount(manager, "routing_disconnect_acc", userID, "example.com")
	require.NoError(t, err)

	setupKey, err := manager.CreateSetupKey(ctx, acc.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)

	addPeer := func() *nbpeer.Peer {
		key, keyErr := wgtypes.GenerateKey()
		require.NoError(t, keyErr)
		pub := key.PublicKey().String()
		p, _, _, _, addErr := manager.AddPeer(ctx, "", setupKey.Key, "", &nbpeer.Peer{
			Key:  pub,
			Meta: nbpeer.PeerSystemMeta{Hostname: pub},
		}, false)
		require.NoError(t, addErr)
		return p
	}

	regularPeer := addPeer()
	routingPeer := addPeer()

	groupAll, err := acc.GetGroupAll()
	require.NoError(t, err)

	prefix := netip.MustParsePrefix("10.20.0.0/24")
	_, err = manager.CreateRoute(ctx, acc.Id, prefix, route.IPv4Network, nil, routingPeer.ID, nil, "corp route", route.NetID("corp-lan"), false, 9999, []string{groupAll.ID}, nil, true, userID, false, false)
	require.NoError(t, err)

	notified := make(chan *activity.Event, 2)
	manager.AddRoutingPeerDisconnectedHook(func(ev *activity.Event) {
		notified <- ev
	})

	session := time.Now().UTC().UnixNano()
	require.NoError(t, manager.MarkPeerConnected(ctx, regularPeer.Key, acc.Id, session, acc.Settings))
	require.NoError(t, manager.MarkPeerDisconnected(ctx, regularPeer.Key, acc.Id, session))

	select {
	case ev := <-notified:
		t.Fatalf("unexpected routing peer disconnect notification for regular peer: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}

	require.NoError(t, manager.MarkPeerConnected(ctx, routingPeer.Key, acc.Id, session, acc.Settings))
	require.NoError(t, manager.MarkPeerDisconnected(ctx, routingPeer.Key, acc.Id, session))

	select {
	case ev := <-notified:
		assert.Equal(t, acc.Id, ev.AccountID)
		assert.Equal(t, routingPeer.ID, ev.TargetID)
		assert.Equal(t, "routing.peer.disconnect", ev.Meta["notification_event"])
	case <-time.After(time.Second):
		t.Fatal("expected routing.peer.disconnect notification for routing peer")
	}
}
