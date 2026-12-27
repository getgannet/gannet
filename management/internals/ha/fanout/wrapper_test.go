package fanout

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

type stubNetworkMapController struct {
	mu                     sync.Mutex
	updateAccountCalls     int
	updateAffectedCalls    int
	updateAccountPeerCalls int
	deletedCalls           int
	disconnectCalls        int
	channels               map[string]chan *network_map.UpdateMessage
}

func newStubNetworkMapController() *stubNetworkMapController {
	return &stubNetworkMapController{
		channels: make(map[string]chan *network_map.UpdateMessage),
	}
}

func (s *stubNetworkMapController) UpdateAccountPeers(_ context.Context, _ string, _ types.UpdateReason) error {
	s.mu.Lock()
	s.updateAccountCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) UpdateAffectedPeers(_ context.Context, _ string, _ []string, _ types.UpdateReason) error {
	s.mu.Lock()
	s.updateAffectedCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) BufferUpdateAffectedPeers(_ context.Context, _ string, _ []string, _ types.UpdateReason) error {
	s.mu.Lock()
	s.updateAffectedCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) UpdateAccountPeer(_ context.Context, _ string, _ string) error {
	s.mu.Lock()
	s.updateAccountPeerCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) BufferUpdateAccountPeers(_ context.Context, _ string, _ types.UpdateReason) error {
	s.mu.Lock()
	s.updateAccountCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) GetValidatedPeerWithMap(_ context.Context, _ bool, _ string, _ string) (*types.NetworkMap, []*nmdata.PostureChecks, int64, error) {
	return nil, nil, 0, nil
}

func (s *stubNetworkMapController) GetValidatedPeerWithComponents(_ context.Context, _ bool, _ string, _ *nbpeer.Peer) (*nbpeer.Peer, *types.NetworkMapComponents, []*nmdata.PostureChecks, int64, error) {
	return nil, nil, nil, 0, nil
}

func (s *stubNetworkMapController) GetValidatedPeerWithNetworkMapData(_ context.Context, _ bool, _ string, _ *nbpeer.Peer) (*nbpeer.Peer, *networkmap.NetworkMapData, []*nmdata.PostureChecks, int64, error) {
	return nil, nil, nil, 0, nil
}

func (s *stubNetworkMapController) GetDNSDomain(_ *types.Settings) string { return "" }
func (s *stubNetworkMapController) StartWarmup(_ context.Context)         {}
func (s *stubNetworkMapController) CountStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.channels)
}

func (s *stubNetworkMapController) OnPeersUpdated(_ context.Context, _ string, _ []string, _ []string) error {
	return nil
}

func (s *stubNetworkMapController) OnPeersAdded(_ context.Context, _ string, _ []string, _ []string) error {
	return nil
}

func (s *stubNetworkMapController) OnPeersDeleted(_ context.Context, _ string, _ []string, _ []string) error {
	s.mu.Lock()
	s.deletedCalls++
	s.mu.Unlock()
	return nil
}

func (s *stubNetworkMapController) DisconnectPeers(_ context.Context, _ string, _ []string) {
	s.mu.Lock()
	s.disconnectCalls++
	s.mu.Unlock()
}

func (s *stubNetworkMapController) OnPeerConnected(_ context.Context, _ string, peerID string) (chan *network_map.UpdateMessage, error) {
	ch := make(chan *network_map.UpdateMessage, 1)
	s.mu.Lock()
	s.channels[peerID] = ch
	s.mu.Unlock()
	return ch, nil
}

func (s *stubNetworkMapController) OnPeerDisconnected(_ context.Context, _ string, peerID string, session chan *network_map.UpdateMessage) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.channels[peerID]
	if ok && session != nil && ch != session {
		return false
	}
	delete(s.channels, peerID)
	return true
}

func (s *stubNetworkMapController) TrackEphemeralPeer(_ context.Context, _ *nbpeer.Peer) {}

func TestControllerWrapperTracksPeersAndPublishesHints(t *testing.T) {
	ctx := context.Background()
	bus := newFakeBus()
	rebuilderA := &fakeRebuilder{}
	rebuilderB := &fakeRebuilder{}

	coordA, err := NewCoordinator(bus, rebuilderA, Config{InstanceID: "replica-a", ReconcileInterval: time.Hour})
	require.NoError(t, err)
	coordB, err := NewCoordinator(bus, rebuilderB, Config{InstanceID: "replica-b", ReconcileInterval: time.Hour})
	require.NoError(t, err)
	require.NoError(t, coordA.Start(ctx))
	t.Cleanup(coordA.Stop)
	require.NoError(t, coordB.Start(ctx))
	t.Cleanup(coordB.Stop)

	innerA := newStubNetworkMapController()
	wrapperA := NewControllerWrapper(innerA, coordA)

	// Connect peer-local on replica A, peer-remote on replica B.
	session1, err := wrapperA.OnPeerConnected(ctx, "acc-1", "peer-local")
	require.NoError(t, err)
	assert.True(t, coordA.HasLocalPeer("peer-local"))
	coordB.RegisterLocalPeer("acc-1", "peer-remote")

	// Updating peer-remote on replica A must NOT error even though peer-remote is not on replica A,
	// and must deliver a hint to replica B.
	require.NoError(t, wrapperA.UpdateAccountPeer(ctx, "acc-1", "peer-remote"))
	assert.Equal(t, 0, innerA.updateAccountPeerCalls, "inner UpdateAccountPeer should not be called for remote peer")
	require.Eventually(t, func() bool {
		return rebuilderB.rebuildCount() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Updating account peers publishes account hint to replica B.
	require.NoError(t, wrapperA.UpdateAccountPeers(ctx, "acc-1", types.UpdateReason{
		Resource:  types.UpdateResourcePolicy,
		Operation: types.UpdateOperationUpdate,
	}))
	require.Eventually(t, func() bool {
		return rebuilderB.rebuildCount() == 2
	}, 2*time.Second, 10*time.Millisecond)

	// Stale session disconnect must NOT unregister the newer session on replica A.
	session2, err := wrapperA.OnPeerConnected(ctx, "acc-1", "peer-local")
	require.NoError(t, err)
	assert.False(t, wrapperA.OnPeerDisconnected(ctx, "acc-1", "peer-local", session1))
	assert.True(t, coordA.HasLocalPeer("peer-local"))
	assert.True(t, wrapperA.OnPeerDisconnected(ctx, "acc-1", "peer-local", session2))
	assert.False(t, coordA.HasLocalPeer("peer-local"))
}
