package grpc

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbContext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/groups"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/util"
)

type stubFlowConfigProvider struct {
	fn func(accountID, peerID string, peerGroups []string, extra *types.ExtraSettings) *proto.FlowConfig
}

func (s stubFlowConfigProvider) BuildFlowConfig(accountID, peerID string, peerGroups []string, extra *types.ExtraSettings) *proto.FlowConfig {
	return s.fn(accountID, peerID, peerGroups, extra)
}

func TestFlowConfigPropagation_InitialSyncAndFanOutInvariant(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, peerGroups []string, extra *types.ExtraSettings) *proto.FlowConfig {
			enabled := extra != nil && extra.FlowEnabled
			return &proto.FlowConfig{
				Url:            "https://flow.example.com:443",
				TokenPayload:   accountID + ":" + peerID,
				TokenSignature: "sig",
				Interval:       durationpb.New(30 * time.Second),
				Enabled:        enabled,
			}
		},
	})
	defer restore()

	ctx := context.WithValue(context.Background(), nbContext.AccountIDKey, "acc-flow") //nolint:staticcheck
	peer := &nmdata.Peer{
		ID:       "peer-1",
		IP:       netip.MustParseAddr("100.64.0.1"),
		DNSLabel: "peer-1",
	}
	netMap := &types.NetworkMap{
		Network: &nmdata.Network{
			Net: net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(16, 32)},
		},
	}
	components := &types.NetworkMapComponents{
		Network: netMap.Network,
		Peers:   map[string]*nmdata.Peer{peer.ID: peer},
	}
	accSettings := &nmdata.AccountSettingsInfo{}
	extra := &types.ExtraSettings{FlowEnabled: true}
	cfg := &nbconfig.Config{
		Relay: &nbconfig.Relay{Addresses: []string{"rels://relay.example.com:443"}},
	}

	t.Run("initial legacy sync carries FlowConfig", func(t *testing.T) {
		resp := ToSyncResponse(ctx, cfg, nil, nil, peer, nil, &Token{Payload: "p", Signature: "s"}, netMap, "example.internal", nil, nil, accSettings, extra, []string{"grp-1"}, 0)
		require.NotNil(t, resp.NetbirdConfig)
		require.NotNil(t, resp.NetbirdConfig.Relay)
		require.NotNil(t, resp.NetbirdConfig.Flow)
		assert.True(t, resp.NetbirdConfig.Flow.Enabled)
		assert.Equal(t, "acc-flow:peer-1", resp.NetbirdConfig.Flow.TokenPayload)
	})

	t.Run("initial component sync carries FlowConfig", func(t *testing.T) {
		resp := ToComponentSyncResponse(ctx, cfg, nil, nil, peer, nil, &Token{Payload: "p", Signature: "s"}, components, "example.internal", nil, accSettings, extra, []string{"grp-1"}, 0)
		require.NotNil(t, resp.NetbirdConfig)
		require.NotNil(t, resp.NetbirdConfig.Relay)
		require.NotNil(t, resp.NetbirdConfig.Flow)
		assert.True(t, resp.NetbirdConfig.Flow.Enabled)
		assert.Equal(t, "acc-flow:peer-1", resp.NetbirdConfig.Flow.TokenPayload)
	})

	t.Run("fan-out sync with nil server config preserves nil NetbirdConfig", func(t *testing.T) {
		legacy := ToSyncResponse(ctx, nil, nil, nil, peer, nil, nil, netMap, "example.internal", nil, nil, accSettings, extra, []string{"grp-1"}, 0)
		assert.Nil(t, legacy.NetbirdConfig)

		comp := ToComponentSyncResponse(ctx, nil, nil, nil, peer, nil, nil, components, "example.internal", nil, accSettings, extra, []string{"grp-1"}, 0)
		assert.Nil(t, comp.NetbirdConfig)
	})
}

func TestTimeBasedAuthSecretsManager_PushFlowConfigPreservesRelay(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, _ []string, extra *types.ExtraSettings) *proto.FlowConfig {
			return &proto.FlowConfig{
				Url:            "https://flow.example.com:443",
				TokenPayload:   accountID + ":" + peerID,
				TokenSignature: "sig",
				Interval:       durationpb.New(60 * time.Second),
				Enabled:        extra != nil && extra.FlowEnabled,
			}
		},
	})
	defer restore()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	settingsMgr := settings.NewMockManager(ctrl)
	settingsMgr.EXPECT().GetExtraSettings(gomock.Any(), "acc-push").Return(&types.ExtraSettings{FlowEnabled: true}, nil)

	groupsMgr := groups.NewManagerMock()

	updateMgr := update_channel.NewPeersUpdateManager(nil)
	ch := updateMgr.CreateChannel(context.Background(), "peer-push")
	defer updateMgr.CloseChannel(context.Background(), "peer-push")

	relayCfg := &nbconfig.Relay{
		Addresses:      []string{"rels://relay.example.com:443"},
		CredentialsTTL: util.Duration{Duration: time.Hour},
		Secret:         "relay-secret",
	}

	secretsMgr, err := NewTimeBasedAuthSecretsManager(updateMgr, nil, relayCfg, settingsMgr, groupsMgr)
	require.NoError(t, err)

	secretsMgr.SetupRefresh(context.Background(), "acc-push", "peer-push", PeerAuthKeys{})
	defer secretsMgr.CancelRefresh("peer-push")

	secretsMgr.PushFlowConfig(context.Background(), "acc-push")

	select {
	case msg := <-ch:
		require.Equal(t, network_map.MessageTypeControlConfig, msg.MessageType)
		require.NotNil(t, msg.Update.NetbirdConfig)
		require.NotNil(t, msg.Update.NetbirdConfig.Relay, "PushFlowConfig must preserve Relay config")
		assert.Equal(t, relayCfg.Addresses, msg.Update.NetbirdConfig.Relay.Urls)
		assert.NotEmpty(t, msg.Update.NetbirdConfig.Relay.TokenPayload)
		require.NotNil(t, msg.Update.NetbirdConfig.Flow)
		assert.True(t, msg.Update.NetbirdConfig.Flow.Enabled)
		assert.Equal(t, "acc-push:peer-push", msg.Update.NetbirdConfig.Flow.TokenPayload)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pushed control config update")
	}
}

func TestPrepareLoginResponse_PopulatesFlowConfig(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, _ []string, extra *types.ExtraSettings) *proto.FlowConfig {
			return &proto.FlowConfig{
				Url:            "https://flow.example.com:443",
				TokenPayload:   accountID + ":" + peerID,
				TokenSignature: "login-sig",
				Interval:       durationpb.New(60 * time.Second),
				Enabled:        extra != nil && extra.FlowEnabled,
			}
		},
	})
	defer restore()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	nmCtrl := network_map.NewMockController(ctrl)
	nmCtrl.EXPECT().GetDNSDomain(gomock.Any()).Return("example.internal")

	secretsMgr, err := NewTimeBasedAuthSecretsManager(nil, nil, nil, nil, nil)
	require.NoError(t, err)

	srv := &Server{
		config:               &nbconfig.Config{},
		secretsManager:       secretsMgr,
		networkMapController: nmCtrl,
	}

	peer := &nbpeer.Peer{
		ID:        "peer-login",
		AccountID: "acc-login",
		IP:        netip.MustParseAddr("100.64.0.5"),
		DNSLabel:  "peer-login",
	}
	network := &types.Network{
		Net: net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(16, 32)},
	}
	accSettings := &types.Settings{
		Extra: &types.ExtraSettings{FlowEnabled: true},
	}

	resp, err := srv.prepareLoginResponse(context.Background(), peer, network, nil, false, accSettings)
	require.NoError(t, err)
	require.NotNil(t, resp.NetbirdConfig)
	require.NotNil(t, resp.NetbirdConfig.Flow)
	assert.True(t, resp.NetbirdConfig.Flow.Enabled)
	assert.Equal(t, "acc-login:peer-login", resp.NetbirdConfig.Flow.TokenPayload)
	assert.Equal(t, "login-sig", resp.NetbirdConfig.Flow.TokenSignature)
}

type failingGroupsManager struct {
	groups.Manager
	err error
}

func (m *failingGroupsManager) GetPeerGroupIDs(_ context.Context, _, _ string) ([]string, error) {
	return nil, m.err
}

func TestTimeBasedAuthSecretsManager_TransientLookupErrorsLeaveFlowNil(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, _ []string, extra *types.ExtraSettings) *proto.FlowConfig {
			return &proto.FlowConfig{
				Enabled:  extra != nil && extra.FlowEnabled,
				Interval: durationpb.New(60 * time.Second),
			}
		},
	})
	defer restore()

	t.Run("GetExtraSettings error skips Flow field", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		settingsMgr := settings.NewMockManager(ctrl)
		settingsMgr.EXPECT().GetExtraSettings(gomock.Any(), "acc-err").Return(nil, errors.New("db timeout"))

		mgr, err := NewTimeBasedAuthSecretsManager(nil, nil, nil, settingsMgr, groups.NewManagerMock())
		require.NoError(t, err)

		update := &proto.SyncResponse{NetbirdConfig: &proto.NetbirdConfig{}}
		mgr.extendNetbirdConfig(context.Background(), "peer-1", "acc-err", update)
		assert.Nil(t, update.NetbirdConfig.Flow, "transient GetExtraSettings error must leave Flow nil")
	})

	t.Run("GetPeerGroupIDs error skips Flow field", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		settingsMgr := settings.NewMockManager(ctrl)
		settingsMgr.EXPECT().GetExtraSettings(gomock.Any(), "acc-err").Return(&types.ExtraSettings{FlowEnabled: true}, nil)

		failingGroups := &failingGroupsManager{Manager: groups.NewManagerMock(), err: errors.New("db timeout")}
		mgr, err := NewTimeBasedAuthSecretsManager(nil, nil, nil, settingsMgr, failingGroups)
		require.NoError(t, err)

		update := &proto.SyncResponse{NetbirdConfig: &proto.NetbirdConfig{}}
		mgr.extendNetbirdConfig(context.Background(), "peer-1", "acc-err", update)
		assert.Nil(t, update.NetbirdConfig.Flow, "transient GetPeerGroupIDs error must leave Flow nil")
	})
}

func TestTimeBasedAuthSecretsManager_PushFlowConfigOmitsTurnsOnTokenFailure(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, _ []string, extra *types.ExtraSettings) *proto.FlowConfig {
			return &proto.FlowConfig{
				Url:            "https://flow.example.com:443",
				TokenPayload:   accountID + ":" + peerID,
				TokenSignature: "sig",
				Interval:       durationpb.New(60 * time.Second),
				Enabled:        extra != nil && extra.FlowEnabled,
			}
		},
	})
	defer restore()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	settingsMgr := settings.NewMockManager(ctrl)
	settingsMgr.EXPECT().GetExtraSettings(gomock.Any(), "acc-turn").Return(&types.ExtraSettings{FlowEnabled: true}, nil)

	updateMgr := update_channel.NewPeersUpdateManager(nil)
	ch := updateMgr.CreateChannel(context.Background(), "peer-turn")
	defer updateMgr.CloseChannel(context.Background(), "peer-turn")

	turnCfg := &nbconfig.TURNConfig{
		TimeBasedCredentials: true,
		CredentialsTTL:       util.Duration{Duration: time.Hour},
		Turns: []*nbconfig.Host{
			{Proto: nbconfig.UDP, URI: "turn:turn.example.com:3478", Username: "static", Password: "bad"},
		},
	}

	secretsMgr, err := NewTimeBasedAuthSecretsManager(updateMgr, turnCfg, nil, settingsMgr, groups.NewManagerMock())
	require.NoError(t, err)
	// Force GenerateTurnToken failure by clearing turnHmacToken.
	secretsMgr.turnHmacToken = nil

	secretsMgr.pushFlowConfigToPeer(context.Background(), "acc-turn", "peer-turn", PeerAuthKeys{})

	select {
	case msg := <-ch:
		require.NotNil(t, msg.Update.NetbirdConfig)
		assert.Empty(t, msg.Update.NetbirdConfig.Turns, "failed time-based TURN token generation must omit Turns")
		require.NotNil(t, msg.Update.NetbirdConfig.Flow)
		assert.True(t, msg.Update.NetbirdConfig.Flow.Enabled)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for control config update")
	}
}

func TestTimeBasedAuthSecretsManager_PeriodicFlowTokenRefresh(t *testing.T) {
	restore := SetFlowConfigProvider(stubFlowConfigProvider{
		fn: func(accountID, peerID string, _ []string, extra *types.ExtraSettings) *proto.FlowConfig {
			return &proto.FlowConfig{
				Url:            "https://flow.example.com:443",
				TokenPayload:   accountID + ":" + peerID,
				TokenSignature: "refreshed-sig",
				Interval:       durationpb.New(60 * time.Second),
				Enabled:        extra != nil && extra.FlowEnabled,
			}
		},
	})
	defer restore()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	settingsMgr := settings.NewMockManager(ctrl)
	settingsMgr.EXPECT().GetExtraSettings(gomock.Any(), "acc-refresh").Return(&types.ExtraSettings{FlowEnabled: true}, nil).AnyTimes()

	updateMgr := update_channel.NewPeersUpdateManager(nil)
	ch := updateMgr.CreateChannel(context.Background(), "peer-refresh")
	defer updateMgr.CloseChannel(context.Background(), "peer-refresh")

	// Relay TTL is 1h, flow token TTL is 80ms (refresh at 60ms) so flow refresh must run independently and preserve Relay.
	relayCfg := &nbconfig.Relay{
		Addresses:      []string{"rels://relay.example.com:443"},
		CredentialsTTL: util.Duration{Duration: time.Hour},
		Secret:         "relay-secret",
	}

	secretsMgr, err := NewTimeBasedAuthSecretsManager(
		updateMgr,
		nil,
		relayCfg,
		settingsMgr,
		groups.NewManagerMock(),
		WithFlowTokenTTL(80*time.Millisecond),
	)
	require.NoError(t, err)

	secretsMgr.SetupRefresh(context.Background(), "acc-refresh", "peer-refresh", PeerAuthKeys{})
	defer secretsMgr.CancelRefresh("peer-refresh")

	select {
	case msg := <-ch:
		require.Equal(t, network_map.MessageTypeControlConfig, msg.MessageType)
		require.NotNil(t, msg.Update.NetbirdConfig)
		require.NotNil(t, msg.Update.NetbirdConfig.Relay, "periodic flow refresh must preserve Relay")
		require.NotNil(t, msg.Update.NetbirdConfig.Flow)
		assert.Equal(t, "refreshed-sig", msg.Update.NetbirdConfig.Flow.TokenSignature)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for periodic flow token refresh")
	}
}
