package fanout

import (
	"context"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// ControllerWrapper wraps a network_map.Controller to track locally connected peers
// and publish cross-instance NATS Core change hints in HA mode while preserving
// local update behavior.
type ControllerWrapper struct {
	inner       network_map.Controller
	coordinator *Coordinator
}

var _ network_map.Controller = (*ControllerWrapper)(nil)

// NewControllerWrapper returns a network_map.Controller that delegates local work to
// inner and coordinates cross-replica change hints through coordinator.
func NewControllerWrapper(inner network_map.Controller, coordinator *Coordinator) *ControllerWrapper {
	return &ControllerWrapper{
		inner:       inner,
		coordinator: coordinator,
	}
}

func (w *ControllerWrapper) UpdateAccountPeers(ctx context.Context, accountID string, reason types.UpdateReason) error {
	err := w.inner.UpdateAccountPeers(ctx, accountID, reason)
	w.coordinator.PublishAccountUpdated(ctx, AccountID(accountID), string(reason.Resource), string(reason.Operation))
	return err
}

func (w *ControllerWrapper) UpdateAffectedPeers(ctx context.Context, accountID string, peerIDs []string, reason types.UpdateReason) error {
	err := w.inner.UpdateAffectedPeers(ctx, accountID, peerIDs, reason)
	w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), toPeerIDs(peerIDs), string(reason.Resource), string(reason.Operation))
	return err
}

func (w *ControllerWrapper) BufferUpdateAffectedPeers(ctx context.Context, accountID string, peerIDs []string, reason types.UpdateReason) error {
	err := w.inner.BufferUpdateAffectedPeers(ctx, accountID, peerIDs, reason)
	w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), toPeerIDs(peerIDs), string(reason.Resource), string(reason.Operation))
	return err
}

func (w *ControllerWrapper) UpdateAccountPeer(ctx context.Context, accountID string, peerID string) error {
	var err error
	if w.coordinator.HasLocalPeer(PeerID(peerID)) {
		err = w.inner.UpdateAccountPeer(ctx, accountID, peerID)
	}
	w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), []PeerID{PeerID(peerID)},
		string(types.UpdateResourcePeer), string(types.UpdateOperationUpdate))
	return err
}

func (w *ControllerWrapper) BufferUpdateAccountPeers(ctx context.Context, accountID string, reason types.UpdateReason) error {
	err := w.inner.BufferUpdateAccountPeers(ctx, accountID, reason)
	w.coordinator.PublishAccountUpdated(ctx, AccountID(accountID), string(reason.Resource), string(reason.Operation))
	return err
}

func (w *ControllerWrapper) GetValidatedPeerWithMap(ctx context.Context, isRequiresApproval bool, accountID string, peerID string) (*types.NetworkMap, []*nmdata.PostureChecks, int64, error) {
	return w.inner.GetValidatedPeerWithMap(ctx, isRequiresApproval, accountID, peerID)
}

func (w *ControllerWrapper) GetValidatedPeerWithComponents(ctx context.Context, isRequiresApproval bool, accountID string, p *nbpeer.Peer) (*nbpeer.Peer, *types.NetworkMapComponents, []*nmdata.PostureChecks, int64, error) {
	return w.inner.GetValidatedPeerWithComponents(ctx, isRequiresApproval, accountID, p)
}

func (w *ControllerWrapper) GetValidatedPeerWithNetworkMapData(ctx context.Context, isRequiresApproval bool, accountID string, peer *nbpeer.Peer) (*nbpeer.Peer, *networkmap.NetworkMapData, []*nmdata.PostureChecks, int64, error) {
	return w.inner.GetValidatedPeerWithNetworkMapData(ctx, isRequiresApproval, accountID, peer)
}

func (w *ControllerWrapper) GetDNSDomain(settings *types.Settings) string {
	return w.inner.GetDNSDomain(settings)
}

func (w *ControllerWrapper) StartWarmup(ctx context.Context) {
	w.inner.StartWarmup(ctx)
}

func (w *ControllerWrapper) CountStreams() int {
	return w.inner.CountStreams()
}

func (w *ControllerWrapper) OnPeersUpdated(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error {
	err := w.inner.OnPeersUpdated(ctx, accountID, peerIDs, affectedPeerIDs)
	w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), toPeerIDs(affectedPeerIDs),
		string(types.UpdateResourcePeer), string(types.UpdateOperationUpdate))
	return err
}

func (w *ControllerWrapper) OnPeersAdded(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error {
	err := w.inner.OnPeersAdded(ctx, accountID, peerIDs, affectedPeerIDs)
	w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), toPeerIDs(affectedPeerIDs),
		string(types.UpdateResourcePeer), string(types.UpdateOperationCreate))
	return err
}

func (w *ControllerWrapper) OnPeersDeleted(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error {
	err := w.inner.OnPeersDeleted(ctx, accountID, peerIDs, affectedPeerIDs)
	if len(peerIDs) > 0 {
		w.coordinator.PublishPeersDeleted(ctx, AccountID(accountID), toPeerIDs(peerIDs))
		for _, pid := range peerIDs {
			w.coordinator.UnregisterLocalPeer(PeerID(pid))
		}
	}
	if len(affectedPeerIDs) > 0 {
		w.coordinator.PublishPeersUpdated(ctx, AccountID(accountID), toPeerIDs(affectedPeerIDs),
			string(types.UpdateResourcePeer), string(types.UpdateOperationDelete))
	}
	return err
}

func (w *ControllerWrapper) DisconnectPeers(ctx context.Context, accountID string, peerIDs []string) {
	w.inner.DisconnectPeers(ctx, accountID, peerIDs)
	if len(peerIDs) > 0 {
		w.coordinator.PublishPeersDisconnected(ctx, AccountID(accountID), toPeerIDs(peerIDs))
		for _, pid := range peerIDs {
			w.coordinator.UnregisterLocalPeer(PeerID(pid))
		}
	}
}

func (w *ControllerWrapper) OnPeerConnected(ctx context.Context, accountID string, peerID string) (chan *network_map.UpdateMessage, error) {
	ch, err := w.inner.OnPeerConnected(ctx, accountID, peerID)
	if err != nil {
		return nil, err
	}
	w.coordinator.RegisterLocalPeer(AccountID(accountID), PeerID(peerID))
	return ch, nil
}

func (w *ControllerWrapper) OnPeerDisconnected(ctx context.Context, accountID string, peerID string, session chan *network_map.UpdateMessage) bool {
	closed := w.inner.OnPeerDisconnected(ctx, accountID, peerID, session)
	if closed {
		w.coordinator.UnregisterLocalPeer(PeerID(peerID))
	}
	return closed
}

func (w *ControllerWrapper) TrackEphemeralPeer(ctx context.Context, peer *nbpeer.Peer) {
	w.inner.TrackEphemeralPeer(ctx, peer)
}
