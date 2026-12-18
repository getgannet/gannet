package controller

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	nmsqlite "github.com/netbirdio/netbird/management/internals/network_map_db/sqlite"
	"github.com/netbirdio/netbird/management/internals/shared/requestbuffer"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/shared/management/networkmap"
)

type recordingEphemeralManager struct {
	disconnected []string
}

func (r *recordingEphemeralManager) LoadInitialPeers(context.Context)              {}
func (r *recordingEphemeralManager) Stop()                                         {}
func (r *recordingEphemeralManager) OnPeerConnected(context.Context, *nbpeer.Peer) {}
func (r *recordingEphemeralManager) OnPeerDisconnected(_ context.Context, peer *nbpeer.Peer) {
	r.disconnected = append(r.disconnected, peer.ID)
}

func TestOnPeerDisconnected_OwnSession(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepository(gomock.NewController(t))
	ephemeralManager := &recordingEphemeralManager{}
	updateManager := update_channel.NewPeersUpdateManager(nil)
	c := Controller{repo: repo, peersUpdateManager: updateManager, EphemeralPeersManager: ephemeralManager}

	session := updateManager.CreateChannel(ctx, "peer-1")
	repo.EXPECT().GetPeerByID(gomock.Any(), "account-1", "peer-1").Return(&nbpeer.Peer{ID: "peer-1", Ephemeral: true}, nil)

	require.True(t, c.OnPeerDisconnected(ctx, "account-1", "peer-1", session))
	assert.False(t, updateManager.HasChannel("peer-1"))
	assert.Equal(t, []string{"peer-1"}, ephemeralManager.disconnected)
}

func TestOnPeerDisconnected_NilSessionClosesOlderChannel(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepository(gomock.NewController(t))
	ephemeralManager := &recordingEphemeralManager{}
	updateManager := update_channel.NewPeersUpdateManager(nil)
	c := Controller{repo: repo, peersUpdateManager: updateManager, EphemeralPeersManager: ephemeralManager}

	older := updateManager.CreateChannel(ctx, "peer-1")
	repo.EXPECT().GetPeerByID(gomock.Any(), "account-1", "peer-1").Return(&nbpeer.Peer{ID: "peer-1", Ephemeral: true}, nil)

	require.True(t, c.OnPeerDisconnected(ctx, "account-1", "peer-1", nil))
	assert.False(t, updateManager.HasChannel("peer-1"))
	_, open := <-older
	assert.False(t, open, "older channel must be closed")
	assert.Equal(t, []string{"peer-1"}, ephemeralManager.disconnected)
}

func TestOnPeerDisconnected_NewerSessionOwnsPeer(t *testing.T) {
	ctx := context.Background()
	ephemeralManager := &recordingEphemeralManager{}
	updateManager := update_channel.NewPeersUpdateManager(nil)
	c := Controller{repo: NewMockRepository(gomock.NewController(t)), peersUpdateManager: updateManager, EphemeralPeersManager: ephemeralManager}

	stale := updateManager.CreateChannel(ctx, "peer-1")
	current := updateManager.CreateChannel(ctx, "peer-1")

	require.False(t, c.OnPeerDisconnected(ctx, "account-1", "peer-1", stale))
	require.True(t, updateManager.HasChannel("peer-1"))
	updateManager.SendUpdate(ctx, "peer-1", &network_map.UpdateMessage{})
	select {
	case _, open := <-current:
		assert.True(t, open, "newer session channel must stay open")
	default:
		t.Fatal("newer session channel did not receive the update")
	}
	assert.Empty(t, ephemeralManager.disconnected, "a live peer must not be scheduled for ephemeral cleanup")
}

func TestReconcileLocalPeers_DeletedAccountClosesChannels(t *testing.T) {
	notFoundErrors := []struct {
		name string
		err  error
	}{
		{name: "pgx ErrNoRows", err: pgx.ErrNoRows},
		{name: "sql ErrNoRows", err: sql.ErrNoRows},
		{name: "networkmapdb ErrNoRows", err: networkmapdb.ErrNoRows},
		{name: "sqlite ErrNoRows", err: nmsqlite.ErrNoRows},
	}

	for _, tc := range notFoundErrors {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			updateManager := update_channel.NewPeersUpdateManager(nil)
			ch1 := updateManager.CreateChannel(ctx, "peer-1")
			ch2 := updateManager.CreateChannel(ctx, "peer-2")

			c := Controller{
				peersUpdateManager: updateManager,
				nmdataBuffer: requestbuffer.NewSerialized(ctx, "test-nmdata", time.Millisecond, func(context.Context, string) (*networkmap.NetworkMapData, error) {
					return nil, tc.err
				}),
			}

			require.NoError(t, c.ReconcileLocalPeers(ctx, "deleted-account", []string{"peer-1", "peer-2"}))
			assert.False(t, updateManager.HasChannel("peer-1"), "peer-1 channel must close when account is deleted")
			assert.False(t, updateManager.HasChannel("peer-2"), "peer-2 channel must close when account is deleted")
			_, open1 := <-ch1
			_, open2 := <-ch2
			assert.False(t, open1)
			assert.False(t, open2)
		})
	}

	t.Run("transient database error leaves peer channels open", func(t *testing.T) {
		ctx := context.Background()
		updateManager := update_channel.NewPeersUpdateManager(nil)
		_ = updateManager.CreateChannel(ctx, "peer-1")

		dbErr := errors.New("connection reset by peer")
		c := Controller{
			peersUpdateManager: updateManager,
			nmdataBuffer: requestbuffer.NewSerialized(ctx, "test-nmdata", time.Millisecond, func(context.Context, string) (*networkmap.NetworkMapData, error) {
				return nil, dbErr
			}),
		}

		err := c.ReconcileLocalPeers(ctx, "live-account", []string{"peer-1"})
		require.ErrorIs(t, err, dbErr)
		assert.True(t, updateManager.HasChannel("peer-1"), "transient DB error must not disconnect live peer")
	})
}
