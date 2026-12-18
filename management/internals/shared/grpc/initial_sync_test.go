package grpc

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	grpcstd "google.golang.org/grpc"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/server/config"
	accountmgr "github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	sharedgrpc "github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type initialSyncRecordingStream struct {
	grpcstd.ServerStream
	sent *proto.EncryptedMessage
}

func (s *initialSyncRecordingStream) Send(msg *proto.EncryptedMessage) error {
	s.sent = msg
	return nil
}

func TestSendInitialSync_ComponentPathUsesValidatorApproval(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)

	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().
		GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-1").
		Return([]string{"all"}, nil)

	mockAccountManager := accountmgr.NewMockManager(ctrl)
	mockAccountManager.EXPECT().GetStore().Return(mockStore)

	settings := &types.Settings{Extra: &types.ExtraSettings{}}
	peer := &nbpeer.Peer{
		ID:        "peer-1",
		AccountID: "account-1",
		Key:       clientKey.PublicKey().String(),
		Name:      "pending-peer",
		IP:        netip.MustParseAddr("100.64.0.2"),
		Meta: nbpeer.PeerSystemMeta{
			Hostname:           "pending-peer",
			WtVersion:          "0.59.0",
			SyncMessageVersion: int(sharedgrpc.ComponentNetworkMap),
		},
		Status: &nbpeer.PeerStatus{RequiresApproval: true},
	}

	mockValidator := integrated_validator.NewMockIntegratedValidator(ctrl)
	mockValidator.EXPECT().
		IsNotValidPeer(gomock.Any(), "account-1", peer, []string{"all"}, settings.Extra).
		Return(true, false, nil)

	components := types.EmptyNetworkMapComponents(&types.NetworkMapComponents{
		Network: &nmdata.Network{
			Identifier: "network-1",
			Net:        net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)},
		},
	})
	mockController := network_map.NewMockController(ctrl)
	mockController.EXPECT().GetDNSDomain(settings).Return("netbird.cloud")
	mockController.EXPECT().
		GetValidatedPeerWithComponents(gomock.Any(), true, "account-1", peer).
		Return(peer, components, nil, int64(0), nil)

	s := &Server{
		config:                  &config.Config{},
		accountManager:          mockAccountManager,
		secretsManager:          &TimeBasedAuthSecretsManager{wgKey: serverKey},
		integratedPeerValidator: mockValidator,
		networkMapController:    mockController,
		challenger:              newCertChallenger("", serverKey),
	}

	stream := &initialSyncRecordingStream{}
	err = s.sendInitialSync(ctx, clientKey.PublicKey(), peer, &types.NetworkMap{}, nil, stream, 0, settings, func() {})
	require.NoError(t, err)
	require.NotNil(t, stream.sent)

	resp := &proto.SyncResponse{}
	require.NoError(t, encryption.DecryptMessage(serverKey.PublicKey(), clientKey, stream.sent.Body, resp))
	assert.Equal(t, int32(sharedgrpc.ComponentNetworkMap), resp.Version)
	require.NotNil(t, resp.NetworkMapEnvelope)
	full := resp.NetworkMapEnvelope.GetFull()
	require.NotNil(t, full)
	assert.Len(t, full.Peers, 1, "restricted initial sync must include only the requesting peer")

	decoded, err := networkmap.EnvelopeToNetworkMap(ctx, resp.NetworkMapEnvelope, peer.Key, "netbird.cloud", true)
	require.NoError(t, err, "restricted initial sync envelope must decode on the client")
	assert.Empty(t, decoded.NetworkMap.RemotePeers)
}
