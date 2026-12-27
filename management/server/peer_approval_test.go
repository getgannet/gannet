package server

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	ephemeral_manager "github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy/manager"
	reverseproxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service/manager"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	networkmap_sqlite "github.com/netbirdio/netbird/management/internals/network_map_db/sqlite"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/job"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/users"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/status"
)

type peerApprovalExtraSettings struct{}

func (peerApprovalExtraSettings) GetExtraSettings(context.Context, string) (*types.ExtraSettings, error) {
	return &types.ExtraSettings{}, nil
}

func (peerApprovalExtraSettings) UpdateExtraSettings(context.Context, string, string, *types.ExtraSettings) (bool, error) {
	return false, nil
}

func createPeerApprovalTestManager(t *testing.T) (*DefaultAccountManager, *update_channel.PeersUpdateManager, *activity.InMemoryEventStore) {
	t.Helper()

	if engine := os.Getenv("NETBIRD_STORE_ENGINE"); engine != "" && !strings.EqualFold(engine, string(types.SqliteStoreEngine)) {
		t.Skipf("network map store test needs the sqlite engine, got %s", engine)
	}

	dataDir := t.TempDir()
	s, err := createStoreAt(t, dataDir)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	eventStore := &activity.InMemoryEventStore{}
	metrics, err := telemetry.NewDefaultAppMetrics(ctx)
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	proxyManager := proxy.NewMockManager(ctrl)
	proxyManager.EXPECT().
		CleanupStale(gomock.Any(), gomock.Any()).
		Return(nil).
		AnyTimes()

	cacheStore, err := cache.NewStore(ctx, 100*time.Millisecond, 0, 100)
	require.NoError(t, err)

	permissionsManager := permissions.NewManager(s)
	settingsManager := settings.NewManager(s, users.NewManager(s), peerApprovalExtraSettings{}, permissionsManager, settings.IdpConfig{})
	peerLiveness := peerlivenesstest.NewStarted(t, s)
	peersManager := peers.NewManager(s, permissionsManager, peerLiveness)
	integratedValidator, err := validator.NewIntegratedValidator(ctx, peersManager, settingsManager, eventStore, cacheStore)
	require.NoError(t, err)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, s)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(types.SqliteStoreEngine).
		WithSqliteDataDir(dataDir).
		Finish()
	require.NoError(t, err)

	nmdataStore, err := networkmapdbfactory.NewNetworkMapDBStore(ctx, nmapStoreConfig, integratedValidator, settingsManager, nil, nil)
	require.NoError(t, err)
	sqliteStore, ok := nmdataStore.Store.(*networkmap_sqlite.SqliteStore)
	require.True(t, ok, "network map store is %T, want *networkmap_sqlite.SqliteStore", nmdataStore.Store)
	t.Cleanup(func() { assert.NoError(t, sqliteStore.Db.Close()) })

	networkMapController := controller.NewController(ctx, s, metrics, updateManager, requestBuffer, integratedValidator, settingsManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(s, peersManager), &config.Config{}, nmdataStore)
	manager, err := BuildManager(ctx, &config.Config{}, s, networkMapController, job.NewJobManager(nil, s, peersManager), nil, "", eventStore, nil, false, integratedValidator, metrics, settingsManager, permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)
	cacheManager := manager.cacheManager
	t.Cleanup(func() { assert.NoError(t, cacheManager.Close()) })

	proxyGrpcServer := nbgrpc.NewProxyServiceServer(nil, nil, nil, nbgrpc.ProxyOIDCConfig{}, peersManager, nil, nil, proxyManager, nil)
	t.Cleanup(proxyGrpcServer.Close)
	proxyController, err := proxymanager.NewGRPCController(proxyGrpcServer, noop.Meter{})
	require.NoError(t, err)
	manager.SetServiceManager(reverseproxymanager.NewManager(s, manager, permissionsManager, proxyController, proxyManager, nil))

	return manager, updateManager, eventStore
}

func createPeerApprovalAccount(t *testing.T, manager *DefaultAccountManager, accountID, ownerID string) *types.Account {
	t.Helper()

	account := newAccountWithId(context.Background(), accountID, ownerID, "", "", "", false)
	account.Network.Net = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))
	return account
}

func createPeerApprovalSetupKey(t *testing.T, manager *DefaultAccountManager, accountID, ownerID string) *types.SetupKey {
	t.Helper()

	setupKey, err := manager.CreateSetupKey(context.Background(), accountID, "peer-approval-key", types.SetupKeyReusable, time.Hour, nil, 999, ownerID, false, false)
	require.NoError(t, err)
	return setupKey
}

func createPeerApprovalPostureAndSSHPolicy(t *testing.T, manager *DefaultAccountManager, account *types.Account, ownerID string) {
	t.Helper()

	ctx := context.Background()
	check, err := manager.SavePostureChecks(ctx, account.Id, ownerID, &posture.Checks{
		Name: "peer approval posture",
		Checks: posture.ChecksDefinition{
			NBVersionCheck: &posture.NBVersionCheck{MinVersion: "0.26.0"},
		},
	}, true)
	require.NoError(t, err)

	allGroup, err := account.GetGroupAll()
	require.NoError(t, err)
	_, err = manager.SavePolicy(ctx, account.Id, ownerID, &types.Policy{
		Name:                "peer approval ssh",
		Enabled:             true,
		SourcePostureChecks: []string{check.ID},
		Rules: []*types.PolicyRule{
			{
				Name:         "allow ssh",
				Enabled:      true,
				Action:       types.PolicyTrafficActionAccept,
				Protocol:     types.PolicyRuleProtocolNetbirdSSH,
				Sources:      []string{allGroup.ID},
				Destinations: []string{allGroup.ID},
			},
		},
	}, true)
	require.NoError(t, err)
}

func addPeerWithSetupKey(t *testing.T, manager *DefaultAccountManager, setupKey string) *nbpeer.Peer {
	t.Helper()

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	hostname := key.PublicKey().String()
	peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey, "", &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: hostname},
	}, false)
	require.NoError(t, err)
	return peer
}

func setPeerApprovalEnabled(t *testing.T, manager *DefaultAccountManager, accountID, ownerID string, enabled bool) {
	t.Helper()

	ctx := context.Background()
	accountSettings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	if accountSettings.Extra == nil {
		accountSettings.Extra = &types.ExtraSettings{}
	}
	accountSettings.Extra.PeerApprovalEnabled = enabled
	_, err = manager.UpdateAccountSettings(ctx, accountID, ownerID, accountSettings)
	require.NoError(t, err)
}

func syncPeerMap(t *testing.T, manager *DefaultAccountManager, accountID string, peer *nbpeer.Peer) (*types.NetworkMap, []*nmdata.PostureChecks, int64) {
	t.Helper()

	ctx := context.Background()
	syncedPeer, peerNotValid, _, _, err := manager.SyncPeer(ctx, types.PeerSync{
		WireGuardPubKey: peer.Key,
		Meta:            peer.Meta,
	}, accountID)
	require.NoError(t, err)

	settings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)

	validatedPeer, nmapData, postureChecks, dnsFwdPort, err := manager.networkMapController.GetValidatedPeerWithNetworkMapData(ctx, peerNotValid, accountID, syncedPeer)
	require.NoError(t, err)

	dnsName := manager.networkMapController.GetDNSDomain(settings)
	peersCustomZone := nmapData.PeersCustomZone(ctx, accountID, dnsName)
	networkMap := nmapData.GetPeerNetworkMap(ctx, validatedPeer.ID, peersCustomZone)
	return networkMap, postureChecks, dnsFwdPort
}

func peerApprovalEvents(eventStore *activity.InMemoryEventStore, accountID string) []*activity.Event {
	events, err := eventStore.Get(context.Background(), accountID, 0, 10000, false)
	if err != nil {
		return nil
	}
	var result []*activity.Event
	for _, event := range events {
		switch event.Activity {
		case activity.AccountPeerApprovalEnabled, activity.AccountPeerApprovalDisabled, activity.PeerApproved, activity.PeerApprovalRevoked:
			result = append(result, event)
		}
	}
	return result
}

func waitForPeerApprovalEvent(t *testing.T, eventStore *activity.InMemoryEventStore, accountID string, want activity.Activity) *activity.Event {
	t.Helper()

	var found *activity.Event
	require.Eventually(t, func() bool {
		for _, event := range peerApprovalEvents(eventStore, accountID) {
			if event.Activity == want {
				found = event
				return true
			}
		}
		return false
	}, time.Second, 10*time.Millisecond)
	return found
}

func networkMapPeerIDs(peers []*nmdata.Peer) map[string]struct{} {
	ids := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if peer != nil {
			ids[peer.ID] = struct{}{}
		}
	}
	return ids
}

func TestPeerApproval_NewPeerPendingAndRestricted(t *testing.T) {
	manager, _, _ := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-account"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	approvedPeer1 := addPeerWithSetupKey(t, manager, setupKey.Key)
	approvedPeer2 := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.False(t, approvedPeer1.Status.RequiresApproval, "peer added before enabling approval must not be pending")
	require.False(t, approvedPeer2.Status.RequiresApproval, "peer added before enabling approval must not be pending")

	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)

	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.NotNil(t, pendingPeer.Status)
	assert.True(t, pendingPeer.Status.RequiresApproval, "new peer must be pending while peer approval is enabled")

	storedPending, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	require.NotNil(t, storedPending.Status)
	assert.True(t, storedPending.Status.RequiresApproval, "pending state must be persisted")

	storedApproved, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, approvedPeer1.ID)
	require.NoError(t, err)
	require.NotNil(t, storedApproved.Status)
	assert.False(t, storedApproved.Status.RequiresApproval, "already approved peer must stay approved")

	networkMap, postureChecks, dnsFwdPort := syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Empty(t, networkMap.Peers, "pending peer must receive the restricted map")
	assert.Empty(t, networkMap.OfflinePeers, "pending peer must not receive offline peers")
	assert.Nil(t, postureChecks)
	assert.Equal(t, int64(0), dnsFwdPort)

	approvedMap, _, _ := syncPeerMap(t, manager, account.Id, approvedPeer1)
	assert.Contains(t, networkMapPeerIDs(approvedMap.Peers), approvedPeer2.ID, "approved peers must still see each other")
	assert.NotContains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID, "pending peer must be absent from another peer's map")
	assert.NotContains(t, networkMapPeerIDs(approvedMap.OfflinePeers), pendingPeer.ID, "pending peer must not be listed offline")
}

func TestPeerApproval_LoginPathCreatesAndReturnsPendingPeer(t *testing.T) {
	manager, _, _ := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-login"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	createPeerApprovalPostureAndSSHPolicy(t, manager, account, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	approvedPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	login := types.PeerLogin{
		WireGuardPubKey: key.PublicKey().String(),
		SetupKey:        setupKey.Key,
		Meta:            nbpeer.PeerSystemMeta{Hostname: key.PublicKey().String()},
	}

	peer, network, postureChecks, enableSSH, err := manager.LoginPeer(ctx, login)
	require.NoError(t, err)
	require.NotNil(t, peer.Status)
	assert.True(t, peer.Status.RequiresApproval, "peer created by login must be pending")
	assert.NotNil(t, network)
	assert.Nil(t, postureChecks, "pending peer login must not receive policy posture checks")
	assert.False(t, enableSSH, "pending peer login must not receive policy SSH access")

	storedPeer, err := manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, login.WireGuardPubKey)
	require.NoError(t, err)
	assert.True(t, storedPeer.Status.RequiresApproval, "pending state created by login must be persisted")

	peer, network, postureChecks, enableSSH, err = manager.LoginPeer(ctx, login)
	require.NoError(t, err)
	assert.True(t, peer.Status.RequiresApproval, "returning login must keep the peer pending")
	assert.NotNil(t, network)
	assert.Nil(t, postureChecks, "returning pending login must not receive policy posture checks")
	assert.False(t, enableSSH, "returning pending login must not receive policy SSH access")

	networkMap, _, _ := syncPeerMap(t, manager, account.Id, peer)
	assert.Empty(t, networkMap.Peers, "peer created by login must receive the restricted map")

	approvedLogin := types.PeerLogin{
		WireGuardPubKey: approvedPeer.Key,
		Meta:            approvedPeer.Meta,
	}
	_, network, approvedPostureChecks, approvedEnableSSH, err := manager.LoginPeer(ctx, approvedLogin)
	require.NoError(t, err)
	assert.NotNil(t, network)
	assert.NotEmpty(t, approvedPostureChecks, "approved peer login must receive policy posture checks")
	assert.True(t, approvedEnableSSH, "approved peer login must receive policy SSH access")
}

func TestPeerApproval_ApproveRevokeStateEventsAndMaps(t *testing.T) {
	manager, updateManager, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-transitions"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	approvedPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)
	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.True(t, pendingPeer.Status.RequiresApproval)

	pendingUpdates := updateManager.CreateChannel(ctx, pendingPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), pendingPeer.ID) })
	approvedUpdates := updateManager.CreateChannel(ctx, approvedPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), approvedPeer.ID) })

	approve := pendingPeer.Copy()
	approve.Status = &nbpeer.PeerStatus{RequiresApproval: false}
	updated, err := manager.UpdatePeer(ctx, account.Id, ownerID, approve)
	require.NoError(t, err)
	require.NotNil(t, updated.Status)
	assert.False(t, updated.Status.RequiresApproval, "approval update must clear the pending flag")

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	assert.False(t, stored.Status.RequiresApproval, "approval must be persisted")

	event := waitForPeerApprovalEvent(t, eventStore, account.Id, activity.PeerApproved)
	assert.Equal(t, pendingPeer.ID, event.TargetID)
	assert.Equal(t, ownerID, event.InitiatorID)

	peerShouldReceiveUpdate(t, pendingUpdates)
	peerShouldReceiveUpdate(t, approvedUpdates)

	pendingMap, _, _ := syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Contains(t, networkMapPeerIDs(pendingMap.Peers), approvedPeer.ID, "approved peer must see the account again")
	approvedMap, _, _ := syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.Contains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID, "other peers must see the approved peer")

	eventsBefore := len(peerApprovalEvents(eventStore, account.Id))
	noopUpdate := updated.Copy()
	noopUpdate.Status = &nbpeer.PeerStatus{RequiresApproval: false}
	_, err = manager.UpdatePeer(ctx, account.Id, ownerID, noopUpdate)
	require.NoError(t, err)
	require.Never(t, func() bool {
		return len(peerApprovalEvents(eventStore, account.Id)) != eventsBefore
	}, 200*time.Millisecond, 10*time.Millisecond, "unchanged approval must not emit an event")

	revoke := updated.Copy()
	revoke.Status = &nbpeer.PeerStatus{RequiresApproval: true}
	revokedPeer, err := manager.UpdatePeer(ctx, account.Id, ownerID, revoke)
	require.NoError(t, err)
	require.NotNil(t, revokedPeer.Status)
	assert.True(t, revokedPeer.Status.RequiresApproval, "revocation update must set the pending flag")

	stored, err = manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	assert.True(t, stored.Status.RequiresApproval, "revocation must be persisted")

	event = waitForPeerApprovalEvent(t, eventStore, account.Id, activity.PeerApprovalRevoked)
	assert.Equal(t, pendingPeer.ID, event.TargetID)

	peerShouldReceiveUpdate(t, pendingUpdates)
	peerShouldReceiveUpdate(t, approvedUpdates)

	pendingMap, _, _ = syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Empty(t, pendingMap.Peers, "revoked peer must get the restricted map")
	approvedMap, _, _ = syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.NotContains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID, "revoked peer must be removed from other peers' maps")
	assert.NotContains(t, networkMapPeerIDs(approvedMap.OfflinePeers), pendingPeer.ID)
}

func TestPeerApproval_AccountSettingsEventsAutoApprovalAndDisabledAdmission(t *testing.T) {
	manager, updateManager, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-settings"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	approvedPeer := addPeerWithSetupKey(t, manager, setupKey.Key)

	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)
	event := waitForPeerApprovalEvent(t, eventStore, account.Id, activity.AccountPeerApprovalEnabled)
	assert.Equal(t, account.Id, event.TargetID)

	accountSettings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	require.NotNil(t, accountSettings.Extra)
	assert.True(t, accountSettings.Extra.PeerApprovalEnabled, "enabled setting must be persisted")

	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.True(t, pendingPeer.Status.RequiresApproval)

	approvedUpdates := updateManager.CreateChannel(ctx, approvedPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), approvedPeer.ID) })

	setPeerApprovalEnabled(t, manager, account.Id, ownerID, false)
	event = waitForPeerApprovalEvent(t, eventStore, account.Id, activity.AccountPeerApprovalDisabled)
	assert.Equal(t, account.Id, event.TargetID)

	peerShouldReceiveUpdate(t, approvedUpdates)

	storedPending, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	require.NotNil(t, storedPending.Status)
	assert.False(t, storedPending.Status.RequiresApproval, "disabling approval must auto-approve pending peers")

	approvedMap, _, _ := syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.Contains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID, "auto-approved peer must appear in other peers' maps")
	pendingMap, _, _ := syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Contains(t, networkMapPeerIDs(pendingMap.Peers), approvedPeer.ID, "auto-approved peer must receive the full map")

	newPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.NotNil(t, newPeer.Status)
	assert.False(t, newPeer.Status.RequiresApproval, "new peer must be admitted immediately while approval is disabled")
	storedNewPeer, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, newPeer.ID)
	require.NoError(t, err)
	assert.False(t, storedNewPeer.Status.RequiresApproval)
	approvedMap, _, _ = syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.Contains(t, networkMapPeerIDs(approvedMap.Peers), newPeer.ID, "new peer must appear in other peers' maps while approval is disabled")
}

func TestPeerApproval_RequiresApprovalFlagIgnoredWhileDisabled(t *testing.T) {
	manager, _, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-disabled"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	peerA := addPeerWithSetupKey(t, manager, setupKey.Key)
	peerB := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.False(t, peerA.Status.RequiresApproval)

	update := peerA.Copy()
	update.Status = &nbpeer.PeerStatus{RequiresApproval: true}
	updated, err := manager.UpdatePeer(ctx, account.Id, ownerID, update)
	require.NoError(t, err, "setting the approval flag while disabled must persist as a peer update")
	require.NotNil(t, updated.Status)
	assert.True(t, updated.Status.RequiresApproval)

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, peerA.ID)
	require.NoError(t, err)
	assert.True(t, stored.Status.RequiresApproval, "approval flag must be persisted")

	require.Never(t, func() bool {
		return len(peerApprovalEvents(eventStore, account.Id)) > 0
	}, 200*time.Millisecond, 10*time.Millisecond, "toggling approval while disabled must not emit approval audit events")

	mapA, _, _ := syncPeerMap(t, manager, account.Id, peerA)
	assert.Contains(t, networkMapPeerIDs(mapA.Peers), peerB.ID, "flagged peer must not be restricted while approval is disabled")
	mapB, _, _ := syncPeerMap(t, manager, account.Id, peerB)
	assert.Contains(t, networkMapPeerIDs(mapB.Peers), peerA.ID, "flagged peer must stay in other peers' maps while approval is disabled")
}

func TestPeerApproval_UpdateWithoutStatusPreservesPendingFlag(t *testing.T) {
	manager, _, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-nil-status"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)
	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.True(t, pendingPeer.Status.RequiresApproval)

	rename := pendingPeer.Copy()
	rename.Name = "renamed-pending-peer"
	rename.Status = nil
	updated, err := manager.UpdatePeer(ctx, account.Id, ownerID, rename)
	require.NoError(t, err)
	require.NotNil(t, updated.Status)
	assert.Equal(t, "renamed-pending-peer", updated.Name)
	assert.True(t, updated.Status.RequiresApproval, "omitting Status in UpdatePeer must not approve a pending peer")

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.Status)
	assert.True(t, stored.Status.RequiresApproval, "pending flag must remain persisted after rename")

	require.Never(t, func() bool {
		for _, event := range peerApprovalEvents(eventStore, account.Id) {
			if event.Activity == activity.PeerApproved {
				return true
			}
		}
		return false
	}, 200*time.Millisecond, 10*time.Millisecond, "rename with nil Status must not emit PeerApproved")
}

type nilExtraSettingsStore struct {
	store.Store
	clearOnce *atomic.Bool
}

func (s *nilExtraSettingsStore) ExecuteInTransaction(ctx context.Context, operation func(tx store.Store) error) error {
	return s.Store.ExecuteInTransaction(ctx, func(tx store.Store) error {
		return operation(&nilExtraSettingsStore{Store: tx, clearOnce: s.clearOnce})
	})
}

func (s *nilExtraSettingsStore) GetAccountSettings(ctx context.Context, lockStrength store.LockingStrength, accountID string) (*types.Settings, error) {
	accountSettings, err := s.Store.GetAccountSettings(ctx, lockStrength, accountID)
	if err != nil {
		return nil, err
	}
	if s.clearOnce.CompareAndSwap(true, false) {
		accountSettings.Extra = nil
	}
	return accountSettings, nil
}

func TestPeerApproval_EnableFromNilExtraSettingsRefreshesMaps(t *testing.T) {
	manager, updateManager, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-nil-extra"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	approvedPeer := addPeerWithSetupKey(t, manager, setupKey.Key)

	flag := pendingPeer.Copy()
	flag.Status = &nbpeer.PeerStatus{RequiresApproval: true}
	_, err := manager.UpdatePeer(ctx, account.Id, ownerID, flag)
	require.NoError(t, err)

	pendingUpdates := updateManager.CreateChannel(ctx, pendingPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), pendingPeer.ID) })
	approvedUpdates := updateManager.CreateChannel(ctx, approvedPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), approvedPeer.ID) })

	clearOnce := &atomic.Bool{}
	clearOnce.Store(true)
	origStore := manager.Store
	manager.Store = &nilExtraSettingsStore{Store: origStore, clearOnce: clearOnce}
	t.Cleanup(func() { manager.Store = origStore })

	newSettings, err := origStore.GetAccountSettings(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	newSettings.Extra = &types.ExtraSettings{PeerApprovalEnabled: true}
	_, err = manager.UpdateAccountSettings(ctx, account.Id, ownerID, newSettings)
	require.NoError(t, err)
	require.False(t, clearOnce.Load(), "precondition: UpdateAccountSettings must have observed nil oldSettings.Extra")

	event := waitForPeerApprovalEvent(t, eventStore, account.Id, activity.AccountPeerApprovalEnabled)
	assert.Equal(t, account.Id, event.TargetID)

	peerShouldReceiveUpdate(t, pendingUpdates)
	peerShouldReceiveUpdate(t, approvedUpdates)

	pendingMap, _, _ := syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Empty(t, pendingMap.Peers, "enabling approval from nil Extra settings must restrict pending peer")
	approvedMap, _, _ := syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.NotContains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID)
}

func TestPeerApproval_EnablingRefreshesMapsForPendingPeers(t *testing.T) {
	manager, updateManager, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-enable"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	approvedPeer := addPeerWithSetupKey(t, manager, setupKey.Key)

	flag := pendingPeer.Copy()
	flag.Status = &nbpeer.PeerStatus{RequiresApproval: true}
	updated, err := manager.UpdatePeer(ctx, account.Id, ownerID, flag)
	require.NoError(t, err)
	require.NotNil(t, updated.Status)
	require.True(t, updated.Status.RequiresApproval)

	pendingUpdates := updateManager.CreateChannel(ctx, pendingPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), pendingPeer.ID) })
	approvedUpdates := updateManager.CreateChannel(ctx, approvedPeer.ID)
	t.Cleanup(func() { updateManager.CloseChannel(context.Background(), approvedPeer.ID) })

	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)
	event := waitForPeerApprovalEvent(t, eventStore, account.Id, activity.AccountPeerApprovalEnabled)
	assert.Equal(t, account.Id, event.TargetID)

	peerShouldReceiveUpdate(t, pendingUpdates)
	peerShouldReceiveUpdate(t, approvedUpdates)

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, pendingPeer.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.Status)
	assert.True(t, stored.Status.RequiresApproval, "enabling approval must keep the pending flag")

	pendingMap, _, _ := syncPeerMap(t, manager, account.Id, pendingPeer)
	assert.Empty(t, pendingMap.Peers, "enabling approval must restrict the pending peer's map")
	approvedMap, _, _ := syncPeerMap(t, manager, account.Id, approvedPeer)
	assert.NotContains(t, networkMapPeerIDs(approvedMap.Peers), pendingPeer.ID, "pending peer must leave other peers' maps when approval is enabled")
}

func TestPeerApproval_TemporaryPeerNotPending(t *testing.T) {
	manager, _, _ := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-temporary"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peer, _, _, _, err := manager.AddPeer(ctx, "", setupKey.Key, "", &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: key.PublicKey().String()},
	}, true)
	require.NoError(t, err)
	require.NotNil(t, peer.Status)
	assert.False(t, peer.Status.RequiresApproval, "temporary peer must bypass approval")

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, peer.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.Status)
	assert.False(t, stored.Status.RequiresApproval, "temporary peer must not be stored pending")
}

func TestPeerApproval_EmbeddedPeerValidDespiteFlag(t *testing.T) {
	manager, _, _ := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-embedded"
	const ownerID = "peer-approval-owner"

	account := createPeerApprovalAccount(t, manager, accountID, ownerID)
	setupKey := createPeerApprovalSetupKey(t, manager, account.Id, ownerID)
	validPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	setPeerApprovalEnabled(t, manager, account.Id, ownerID, true)

	proxyKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	embeddedPeer, _, _, _, err := manager.AddPeer(ctx, account.Id, "", "", &nbpeer.Peer{
		Key:  proxyKey.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "embedded-proxy"},
		ProxyMeta: nbpeer.ProxyMeta{
			Embedded: true,
			Cluster:  "cluster-1",
		},
	}, true)
	require.NoError(t, err)
	require.NoError(t, manager.Store.AddPeerToAllGroup(ctx, account.Id, embeddedPeer.ID))
	require.NoError(t, manager.Store.SavePeerStatus(ctx, account.Id, embeddedPeer.ID, nbpeer.PeerStatus{
		RequiresApproval: true,
	}))

	embeddedMap, _, _ := syncPeerMap(t, manager, account.Id, embeddedPeer)
	assert.Contains(t, networkMapPeerIDs(embeddedMap.Peers), validPeer.ID, "embedded peer must not be restricted by the approval flag")

	validMap, _, _ := syncPeerMap(t, manager, account.Id, validPeer)
	assert.Contains(t, networkMapPeerIDs(validMap.Peers), embeddedPeer.ID, "embedded peer must stay in other peers' maps despite the approval flag")
}

func TestPeerApproval_UpdateRequiresPeerPermission(t *testing.T) {
	manager, _, eventStore := createPeerApprovalTestManager(t)
	ctx := context.Background()
	const accountID = "peer-approval-permissions"
	const ownerID = "peer-approval-owner"
	const regularUserID = "peer-approval-regular-user"

	account := newAccountWithId(ctx, accountID, ownerID, "", "", "", false)
	account.Network.Net = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	account.Users[regularUserID] = &types.User{
		Id:        regularUserID,
		AccountID: accountID,
		Role:      types.UserRoleUser,
		Issued:    types.UserIssuedAPI,
	}
	require.NoError(t, manager.Store.SaveAccount(ctx, account))
	setupKey := createPeerApprovalSetupKey(t, manager, accountID, ownerID)
	setPeerApprovalEnabled(t, manager, accountID, ownerID, true)
	pendingPeer := addPeerWithSetupKey(t, manager, setupKey.Key)
	require.True(t, pendingPeer.Status.RequiresApproval)

	approve := pendingPeer.Copy()
	approve.Status = &nbpeer.PeerStatus{RequiresApproval: false}
	_, err := manager.UpdatePeer(ctx, accountID, regularUserID, approve)
	require.Error(t, err)
	statusErr, ok := status.FromError(err)
	require.True(t, ok, "unauthorized update must return a status error")
	assert.Equal(t, status.PermissionDenied, statusErr.Type())

	stored, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, pendingPeer.ID)
	require.NoError(t, err)
	assert.True(t, stored.Status.RequiresApproval, "unauthorized update must not change approval state")

	require.Never(t, func() bool {
		for _, event := range peerApprovalEvents(eventStore, accountID) {
			if event.Activity == activity.PeerApproved {
				return true
			}
		}
		return false
	}, 200*time.Millisecond, 10*time.Millisecond, "unauthorized update must not emit PeerApproved")
}
