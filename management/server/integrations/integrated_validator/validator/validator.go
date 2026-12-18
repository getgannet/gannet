package validator

import (
	"context"
	"sync"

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

// EDRValidator evaluates EDR/MDM compliance for accounts and peers.
type EDRValidator interface {
	HasActiveIntegration(ctx context.Context, accountID string) (bool, error)
	IsPeerNonCompliant(ctx context.Context, accountID string, peer *nbpeer.Peer, peerGroups []string) (bool, string, error)
	EvaluateAccountPeers(ctx context.Context, accountID string, groups []*nmdata.Group, peers []*nmdata.Peer) (map[string]string, error)
	GetInvalidPeers(ctx context.Context, accountID string) (map[string]string, error)
	PeerDeleted(ctx context.Context, accountID, peerID string) error
	Stop()
}

// IntegratedValidatorImpl composes built-in Peer Approval with optional EDR/MDM compliance validation.
type IntegratedValidatorImpl struct {
	mu                       sync.RWMutex
	edrValidator             EDRValidator
	invalidationListener     func(accountID string, peerIDs []string)
	validationChangeListener func(accountID string, peerIDs []string)
}

// NewIntegratedValidator constructs an IntegratedValidatorImpl.
func NewIntegratedValidator(_ context.Context, _ peers.Manager, _ settings.Manager, _ activity.Store, _ cachestore.StoreInterface) (*IntegratedValidatorImpl, error) {
	return &IntegratedValidatorImpl{}, nil
}

// SetEDRValidator attaches an EDR compliance provider to the integrated validator.
func (v *IntegratedValidatorImpl) SetEDRValidator(edrValidator EDRValidator) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.edrValidator = edrValidator
}

func (v *IntegratedValidatorImpl) getEDRValidator() EDRValidator {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.edrValidator
}

// ValidateExtraSettings enforces mutual exclusion between enabling Peer Approval and an active EDR integration.
func (v *IntegratedValidatorImpl) ValidateExtraSettings(ctx context.Context, newExtraSettings *types.ExtraSettings, _ *types.ExtraSettings, _ string, accountID string) error {
	if !peerApprovalEnabled(newExtraSettings) {
		return nil
	}
	edrVal := v.getEDRValidator()
	if edrVal == nil {
		return nil
	}
	active, err := edrVal.HasActiveIntegration(ctx, accountID)
	if err != nil {
		return status.Errorf(status.Internal, "failed to check active EDR integrations")
	}
	if active {
		return status.Errorf(status.InvalidArgument, "cannot enable peer approval while an EDR integration is active; disable the active EDR integration first")
	}
	return nil
}

// ValidatePeer returns the peer update unchanged.
func (v *IntegratedValidatorImpl) ValidatePeer(_ context.Context, update *nbpeer.Peer, _ *nbpeer.Peer, _ string, _ string, _ string, _ []string, _ *types.ExtraSettings) (*nbpeer.Peer, bool, error) {
	return update, false, nil
}

// PreparePeer applies initial approval state to a newly added peer when peer approval is enabled.
func (v *IntegratedValidatorImpl) PreparePeer(_ context.Context, _ string, peer *nbpeer.Peer, _ []string, extraSettings *types.ExtraSettings, temporary bool) *nbpeer.Peer {
	prepared := peer.Copy()
	if temporary || isEmbeddedPeer(prepared) || !peerApprovalEnabled(extraSettings) {
		return prepared
	}
	if prepared.Status == nil {
		prepared.Status = &nbpeer.PeerStatus{}
	}
	prepared.Status.RequiresApproval = true
	return prepared
}

// IsNotValidPeer checks both Peer Approval (when enabled) and active EDR compliance (when configured).
// A peer must satisfy every active validation policy to be considered valid.
func (v *IntegratedValidatorImpl) IsNotValidPeer(ctx context.Context, accountID string, peer *nbpeer.Peer, peersGroup []string, extraSettings *types.ExtraSettings) (bool, bool, error) {
	if isEmbeddedPeer(peer) {
		return false, false, nil
	}
	if peerApprovalEnabled(extraSettings) && peerRequiresApproval(peer) {
		return true, false, nil
	}
	if edrVal := v.getEDRValidator(); edrVal != nil {
		nonCompliant, _, err := edrVal.IsPeerNonCompliant(ctx, accountID, peer, peersGroup)
		if err != nil {
			return true, false, err
		}
		if nonCompliant {
			return true, false, nil
		}
	}
	return false, false, nil
}

// GetValidatedPeers returns the set of peers that satisfy both Peer Approval and active EDR compliance.
func (v *IntegratedValidatorImpl) GetValidatedPeers(ctx context.Context, accountID string, groups []*nmdata.Group, peers []*nmdata.Peer, extraSettings *types.ExtraSettings) (map[string]struct{}, error) {
	var edrInvalid map[string]string
	if edrVal := v.getEDRValidator(); edrVal != nil {
		var err error
		edrInvalid, err = edrVal.EvaluateAccountPeers(ctx, accountID, groups, peers)
		if err != nil {
			return nil, err
		}
	}

	validatedPeers := make(map[string]struct{}, len(peers))
	approvalEnabled := peerApprovalEnabled(extraSettings)
	for _, p := range peers {
		if p == nil {
			continue
		}
		if p.ProxyMeta.Embedded {
			validatedPeers[p.ID] = struct{}{}
			continue
		}
		if approvalEnabled && p.RequiresApproval {
			continue
		}
		if _, nonCompliant := edrInvalid[p.ID]; nonCompliant {
			continue
		}
		validatedPeers[p.ID] = struct{}{}
	}
	return validatedPeers, nil
}

// GetInvalidPeers returns disapproval reasons for EDR-non-compliant peers in accountID.
func (v *IntegratedValidatorImpl) GetInvalidPeers(ctx context.Context, accountID string, _ *types.ExtraSettings) (map[string]string, error) {
	if edrVal := v.getEDRValidator(); edrVal != nil {
		return edrVal.GetInvalidPeers(ctx, accountID)
	}
	return make(map[string]string), nil
}

// PeerDeleted cleans up validator state associated with a deleted peer.
func (v *IntegratedValidatorImpl) PeerDeleted(ctx context.Context, accountID, peerID string, _ *types.ExtraSettings) error {
	if edrVal := v.getEDRValidator(); edrVal != nil {
		return edrVal.PeerDeleted(ctx, accountID, peerID)
	}
	return nil
}

// SetPeerInvalidationListener registers fn to be invoked when peers are invalidated.
func (v *IntegratedValidatorImpl) SetPeerInvalidationListener(fn func(accountID string, peerIDs []string)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.invalidationListener = fn
}

// SetPeerValidationChangeListener registers fn to be invoked when peer validation status changes.
func (v *IntegratedValidatorImpl) SetPeerValidationChangeListener(fn func(accountID string, peerIDs []string)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.validationChangeListener = fn
}

// NotifyPeersInvalidated invokes the registered peer invalidation listener if set.
func (v *IntegratedValidatorImpl) NotifyPeersInvalidated(accountID string, peerIDs []string) {
	if len(peerIDs) == 0 {
		return
	}
	v.mu.RLock()
	fn := v.invalidationListener
	v.mu.RUnlock()
	if fn != nil {
		fn(accountID, peerIDs)
	}
}

// NotifyPeerValidationChanged invokes the registered validation change listener if set.
func (v *IntegratedValidatorImpl) NotifyPeerValidationChanged(accountID string, peerIDs []string) {
	if len(peerIDs) == 0 {
		return
	}
	v.mu.RLock()
	fn := v.validationChangeListener
	v.mu.RUnlock()
	if fn != nil {
		fn(accountID, peerIDs)
	}
}

// Stop releases any background resources owned by attached validators.
func (v *IntegratedValidatorImpl) Stop(_ context.Context) {
	if edrVal := v.getEDRValidator(); edrVal != nil {
		edrVal.Stop()
	}
}

// ValidateFlowResponse returns flowResponse unchanged.
func (v *IntegratedValidatorImpl) ValidateFlowResponse(_ context.Context, _ string, flowResponse *proto.PKCEAuthorizationFlow) *proto.PKCEAuthorizationFlow {
	return flowResponse
}

func peerApprovalEnabled(extraSettings *types.ExtraSettings) bool {
	return extraSettings != nil && extraSettings.PeerApprovalEnabled
}

func peerRequiresApproval(peer *nbpeer.Peer) bool {
	return peer != nil && peer.Status != nil && peer.Status.RequiresApproval
}

func isEmbeddedPeer(peer *nbpeer.Peer) bool {
	return peer != nil && peer.ProxyMeta.Embedded
}
