package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/shared/management/proto"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

type stubSharedLoginFilter struct {
	allowed     bool
	err         error
	checkCalls  int
	recordCalls int
	lastBlock   bool
}

func (s *stubSharedLoginFilter) Check(_ context.Context, _ string, _ uint64) (bool, error) {
	s.checkCalls++
	return s.allowed, s.err
}

func (s *stubSharedLoginFilter) CheckAndRecord(_ context.Context, _ string, _ uint64, blockOnDeny bool) (bool, error) {
	s.recordCalls++
	s.lastBlock = blockOnDeny
	return s.allowed, s.err
}

func TestServerHALoginFilterModes(t *testing.T) {
	ctx := context.Background()

	t.Run("HA hard-block fails closed when shared filter returns error", func(t *testing.T) {
		stub := &stubSharedLoginFilter{err: errors.New("redis connection refused")}
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: true}},
			blockPeersWithSameConfig: true,
			loginFilter:              newLoginFilter(),
		}
		srv.SetSharedLoginFilter(stub)

		err := srv.checkSyncLoginFilter(ctx, "peer-1", 10)
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))

		err = srv.checkLoginLoginFilter(ctx, "peer-1", 10)
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Equal(t, 1, stub.recordCalls)
		assert.True(t, stub.lastBlock)
		assert.Equal(t, 1, stub.checkCalls)
	})

	t.Run("HA hard-block fails closed when shared filter is nil and never falls back to memory", func(t *testing.T) {
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: true}},
			blockPeersWithSameConfig: true,
			loginFilter:              newLoginFilter(),
		}

		err := srv.checkSyncLoginFilter(ctx, "peer-1", 10)
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))

		err = srv.checkLoginLoginFilter(ctx, "peer-1", 10)
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))
	})

	t.Run("HA hard-block denies peer when shared filter denies", func(t *testing.T) {
		stub := &stubSharedLoginFilter{allowed: false}
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: true}},
			blockPeersWithSameConfig: true,
			loginFilter:              newLoginFilter(),
		}
		srv.SetSharedLoginFilter(stub)

		err := srv.checkSyncLoginFilter(ctx, "peer-1", 10)
		require.Error(t, err)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))

		err = srv.checkLoginLoginFilter(ctx, "peer-1", 10)
		require.ErrorIs(t, err, internalStatus.ErrPeerAlreadyLoggedIn)
	})

	t.Run("HA advisory mode allows through on denial and outage without rejecting", func(t *testing.T) {
		stub := &stubSharedLoginFilter{allowed: false}
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: true}},
			blockPeersWithSameConfig: false,
			loginFilter:              newLoginFilter(),
		}
		srv.SetSharedLoginFilter(stub)

		assert.NoError(t, srv.checkSyncLoginFilter(ctx, "peer-1", 10))
		assert.False(t, stub.lastBlock)
		assert.NoError(t, srv.checkLoginLoginFilter(ctx, "peer-1", 10))

		stub.err = errors.New("valkey unavailable")
		assert.NoError(t, srv.checkSyncLoginFilter(ctx, "peer-1", 10))
		assert.NoError(t, srv.checkLoginLoginFilter(ctx, "peer-1", 10))
	})

	t.Run("standalone mode uses in-memory login filter untouched", func(t *testing.T) {
		stub := &stubSharedLoginFilter{err: errors.New("must not be called")}
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: false}},
			blockPeersWithSameConfig: true,
			loginFilter:              newLoginFilterWithCfg(testAdvancedCfg()),
		}
		srv.SetSharedLoginFilter(stub)

		assert.NoError(t, srv.checkSyncLoginFilter(ctx, "peer-standalone", 1))
		assert.NoError(t, srv.checkLoginLoginFilter(ctx, "peer-standalone", 1))
		assert.Equal(t, 0, stub.recordCalls)
		assert.Equal(t, 0, stub.checkCalls)
	})
}

type stubSyncServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *stubSyncServerStream) Context() context.Context {
	return s.ctx
}

func (s *stubSyncServerStream) Send(*proto.EncryptedMessage) error {
	return nil
}

func TestServerHASyncRunsLoginFilterOnlyAfterPeerRegistrationCheck(t *testing.T) {
	ctx := context.Background()
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	encryptedBody, err := encryption.EncryptMessage(serverKey.PublicKey(), peerKey, &proto.SyncRequest{
		Meta: &proto.PeerSystemMeta{Hostname: "host-1"},
	})
	require.NoError(t, err)
	req := &proto.EncryptedMessage{
		WgPubKey: peerKey.PublicKey().String(),
		Body:     encryptedBody,
	}

	newHAServer := func(t *testing.T, am account.Manager, sf *stubSharedLoginFilter) *Server {
		t.Helper()
		ctrl := gomock.NewController(t)
		secretsMgr := NewMockSecretsManager(ctrl)
		secretsMgr.EXPECT().GetWGKey().Return(serverKey, nil).AnyTimes()
		srv := &Server{
			config:                   &nbconfig.Config{HA: nbconfig.HAConfig{Enabled: true}},
			accountManager:           am,
			secretsManager:           secretsMgr,
			blockPeersWithSameConfig: true,
			loginFilter:              newLoginFilter(),
		}
		srv.SetSharedLoginFilter(sf)
		return srv
	}

	t.Run("unauthenticated peer does not write to shared login filter", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		am := account.NewMockManager(ctrl)
		am.EXPECT().GetAccountIDForPeerKey(gomock.Any(), peerKey.PublicKey().String()).
			Return("", internalStatus.Errorf(internalStatus.NotFound, "peer not found"))

		sf := &stubSharedLoginFilter{allowed: true}
		srv := newHAServer(t, am, sf)

		syncErr := srv.Sync(req, &stubSyncServerStream{ctx: ctx})
		require.Error(t, syncErr)
		assert.Equal(t, codes.PermissionDenied, status.Code(syncErr))
		assert.Equal(t, 0, sf.recordCalls, "unregistered peer must not touch shared Redis login filter")
	})

	t.Run("database outage during GetAccountIDForPeerKey does not charge shared login filter", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		am := account.NewMockManager(ctrl)
		dbErr := errors.New("postgres failover in progress")
		am.EXPECT().GetAccountIDForPeerKey(gomock.Any(), peerKey.PublicKey().String()).
			Return("", dbErr)

		sf := &stubSharedLoginFilter{allowed: true}
		srv := newHAServer(t, am, sf)

		syncErr := srv.Sync(req, &stubSyncServerStream{ctx: ctx})
		require.ErrorIs(t, syncErr, dbErr)
		assert.Equal(t, 0, sf.recordCalls, "DB outage retries must not increment shared login filter")
	})

	t.Run("registered peer runs single atomic shared login filter check and blocks when denied", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		am := account.NewMockManager(ctrl)
		am.EXPECT().GetAccountIDForPeerKey(gomock.Any(), peerKey.PublicKey().String()).
			Return("acc-1", nil)

		sf := &stubSharedLoginFilter{allowed: false}
		srv := newHAServer(t, am, sf)

		syncErr := srv.Sync(req, &stubSyncServerStream{ctx: ctx})
		require.Error(t, syncErr)
		assert.Equal(t, codes.PermissionDenied, status.Code(syncErr))
		assert.Equal(t, 1, sf.recordCalls, "registered peer must invoke atomic CheckAndRecord once")
	})
}
