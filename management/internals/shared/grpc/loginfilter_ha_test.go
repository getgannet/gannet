package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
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
