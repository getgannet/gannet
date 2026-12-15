package validator

import (
	"context"

	cachestore "github.com/eko/gocache/lib/v4/store"

	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

type IntegratedValidatorImpl struct{}

func NewIntegratedValidator(_ context.Context, _ peers.Manager, _ settings.Manager, _ activity.Store, _ cachestore.StoreInterface) (*IntegratedValidatorImpl, error) {
	return &IntegratedValidatorImpl{}, nil
}

func (v *IntegratedValidatorImpl) ValidateExtraSettings(context.Context, *types.ExtraSettings, *types.ExtraSettings, string, string) error {
	return nil
}

func (v *IntegratedValidatorImpl) ValidatePeer(_ context.Context, update *nbpeer.Peer, _ *nbpeer.Peer, _ string, _ string, _ string, _ []string, extraSettings *types.ExtraSettings) (*nbpeer.Peer, bool, error) {
	// Reject while disabled so no peer is left pending under a setting that
	// does not enforce approval.
	if updateRequestsApproval(update) && !peerApprovalEnabled(extraSettings) {
		return nil, false, status.Errorf(status.PreconditionFailed, "peer approval is not enabled for the account")
	}
	return update, false, nil
}

func (v *IntegratedValidatorImpl) PreparePeer(_ context.Context, _ string, peer *nbpeer.Peer, _ []string, extraSettings *types.ExtraSettings, _ bool) *nbpeer.Peer {
	prepared := peer.Copy()
	if !peerApprovalEnabled(extraSettings) {
		return prepared
	}
	if prepared.Status == nil {
		prepared.Status = &nbpeer.PeerStatus{}
	}
	prepared.Status.RequiresApproval = true
	return prepared
}

func (v *IntegratedValidatorImpl) IsNotValidPeer(_ context.Context, _ string, peer *nbpeer.Peer, _ []string, extraSettings *types.ExtraSettings) (bool, bool, error) {
	if peerApprovalEnabled(extraSettings) && peerRequiresApproval(peer) {
		return true, false, nil
	}
	return false, false, nil
}

func (v *IntegratedValidatorImpl) GetValidatedPeers(_ context.Context, _ string, _ []*nmdata.Group, peers []*nmdata.Peer, extraSettings *types.ExtraSettings) (map[string]struct{}, error) {
	validatedPeers := make(map[string]struct{})
	approvalEnabled := peerApprovalEnabled(extraSettings)
	for _, p := range peers {
		if approvalEnabled && p.RequiresApproval {
			continue
		}
		validatedPeers[p.ID] = struct{}{}
	}
	return validatedPeers, nil
}

func (v *IntegratedValidatorImpl) GetInvalidPeers(_ context.Context, _ string, _ *types.ExtraSettings) (map[string]string, error) {
	return make(map[string]string), nil
}

func (v *IntegratedValidatorImpl) PeerDeleted(_ context.Context, _, _ string, _ *types.ExtraSettings) error {
	return nil
}

func (v *IntegratedValidatorImpl) SetPeerInvalidationListener(_ func(accountID string, peerIDs []string)) {
}

func (v *IntegratedValidatorImpl) SetPeerValidationChangeListener(_ func(accountID string, peerIDs []string)) {
}

func (v *IntegratedValidatorImpl) Stop(_ context.Context) {
}

func (v *IntegratedValidatorImpl) ValidateFlowResponse(_ context.Context, _ string, flowResponse *proto.PKCEAuthorizationFlow) *proto.PKCEAuthorizationFlow {
	return flowResponse
}

func peerApprovalEnabled(extraSettings *types.ExtraSettings) bool {
	return extraSettings != nil && extraSettings.PeerApprovalEnabled
}

func updateRequestsApproval(update *nbpeer.Peer) bool {
	return update != nil && update.Status != nil && update.Status.RequiresApproval
}

func peerRequiresApproval(peer *nbpeer.Peer) bool {
	return peer != nil && peer.Status != nil && peer.Status.RequiresApproval
}
