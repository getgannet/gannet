package validator

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func TestPreparePeerPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	peer := &nbpeer.Peer{
		ID:     "peer-1",
		Status: &nbpeer.PeerStatus{Connected: true},
	}

	prepared := v.PreparePeer(context.Background(), "account-1", peer, nil, &types.ExtraSettings{PeerApprovalEnabled: true}, false)
	require.NotSame(t, peer, prepared, "PreparePeer must return a copy")
	assert.True(t, prepared.Status.RequiresApproval, "new peer must require approval when peer approval is enabled")
	assert.False(t, peer.Status.RequiresApproval, "PreparePeer must not mutate the caller's peer")

	prepared = v.PreparePeer(context.Background(), "account-1", peer, nil, &types.ExtraSettings{PeerApprovalEnabled: false}, false)
	assert.False(t, prepared.Status.RequiresApproval, "new peer must be approved when peer approval is disabled")

	temporaryPeer := &nbpeer.Peer{
		ID:     "peer-temp",
		Status: &nbpeer.PeerStatus{Connected: true},
	}
	prepared = v.PreparePeer(context.Background(), "account-1", temporaryPeer, nil, &types.ExtraSettings{PeerApprovalEnabled: true}, true)
	assert.False(t, prepared.Status.RequiresApproval, "temporary peer must not require approval")
	assert.False(t, temporaryPeer.Status.RequiresApproval, "PreparePeer must not mutate a temporary peer")

	embeddedPeer := &nbpeer.Peer{
		ID:        "peer-embedded",
		Status:    &nbpeer.PeerStatus{Connected: true},
		ProxyMeta: nbpeer.ProxyMeta{Embedded: true},
	}
	prepared = v.PreparePeer(context.Background(), "account-1", embeddedPeer, nil, &types.ExtraSettings{PeerApprovalEnabled: true}, false)
	assert.False(t, prepared.Status.RequiresApproval, "embedded proxy peer must not require approval")
	assert.False(t, embeddedPeer.Status.RequiresApproval, "PreparePeer must not mutate an embedded peer")

	peer.Status = nil
	prepared = v.PreparePeer(context.Background(), "account-1", peer, nil, &types.ExtraSettings{PeerApprovalEnabled: true}, false)
	require.NotNil(t, prepared.Status)
	assert.True(t, prepared.Status.RequiresApproval, "pending state must be applied when the peer starts without a status")
}

func TestIsNotValidPeerPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	pending := &nbpeer.Peer{ID: "pending", Status: &nbpeer.PeerStatus{RequiresApproval: true}}
	approved := &nbpeer.Peer{ID: "approved", Status: &nbpeer.PeerStatus{}}
	embeddedPending := &nbpeer.Peer{
		ID:        "embedded-pending",
		Status:    &nbpeer.PeerStatus{RequiresApproval: true},
		ProxyMeta: nbpeer.ProxyMeta{Embedded: true},
	}

	enabled := &types.ExtraSettings{PeerApprovalEnabled: true}
	disabled := &types.ExtraSettings{PeerApprovalEnabled: false}

	notValid, statusChanged, err := v.IsNotValidPeer(context.Background(), "account-1", pending, nil, enabled)
	require.NoError(t, err)
	assert.True(t, notValid, "pending peer must be rejected when approval is enabled")
	assert.False(t, statusChanged, "approval check must not report a status transition")

	notValid, _, err = v.IsNotValidPeer(context.Background(), "account-1", approved, nil, enabled)
	require.NoError(t, err)
	assert.False(t, notValid, "approved peer must be valid")

	notValid, _, err = v.IsNotValidPeer(context.Background(), "account-1", pending, nil, disabled)
	require.NoError(t, err)
	assert.False(t, notValid, "peer approval must not block peers while the setting is disabled")

	notValid, _, err = v.IsNotValidPeer(context.Background(), "account-1", embeddedPending, nil, enabled)
	require.NoError(t, err)
	assert.False(t, notValid, "embedded proxy peer must stay valid even with the approval flag set")
}

func TestGetValidatedPeersPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	peers := []*nmdata.Peer{
		{ID: "approved", RequiresApproval: false},
		{ID: "pending", RequiresApproval: true},
		{ID: "embedded-pending", RequiresApproval: true, ProxyMeta: nmdata.ProxyMeta{Embedded: true}},
	}

	validated, err := v.GetValidatedPeers(context.Background(), "account-1", nil, peers, &types.ExtraSettings{PeerApprovalEnabled: true})
	require.NoError(t, err)
	assert.Contains(t, validated, "approved", "approved peer must be in the validated set")
	assert.NotContains(t, validated, "pending", "pending peer must be filtered out of other peers' maps")
	assert.Contains(t, validated, "embedded-pending", "embedded proxy peer must stay validated even with the approval flag set")

	validated, err = v.GetValidatedPeers(context.Background(), "account-1", nil, peers, &types.ExtraSettings{PeerApprovalEnabled: false})
	require.NoError(t, err)
	assert.Contains(t, validated, "pending", "pending flag must not filter peers while the setting is disabled")
}

func TestValidatePeerApprovalDuringUpdate(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	update := &nbpeer.Peer{ID: "peer-1", Status: &nbpeer.PeerStatus{RequiresApproval: true}}
	enabled := &types.ExtraSettings{PeerApprovalEnabled: true}
	disabled := &types.ExtraSettings{PeerApprovalEnabled: false}

	got, changed, err := v.ValidatePeer(context.Background(), update, &nbpeer.Peer{ID: "peer-1"}, "user-1", "account-1", "", nil, enabled)
	require.NoError(t, err)
	assert.Same(t, update, got)
	assert.False(t, changed)

	got, changed, err = v.ValidatePeer(context.Background(), update, &nbpeer.Peer{ID: "peer-1"}, "user-1", "account-1", "", nil, disabled)
	require.NoError(t, err, "approval updates must persist even while the setting is disabled")
	assert.Same(t, update, got)
	assert.False(t, changed)
}

func TestGetInvalidPeersPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}

	invalid, err := v.GetInvalidPeers(context.Background(), "account-1", &types.ExtraSettings{PeerApprovalEnabled: true})
	require.NoError(t, err)
	assert.Empty(t, invalid)
}

type stubEDRValidator struct {
	active       bool
	nonCompliant map[string]string
	deletedPeers []string
	stopped      bool
}

func (s *stubEDRValidator) HasActiveIntegration(_ context.Context, _ string) (bool, error) {
	return s.active, nil
}

func (s *stubEDRValidator) IsPeerNonCompliant(_ context.Context, _ string, peer *nbpeer.Peer, _ []string) (bool, string, error) {
	if reason, ok := s.nonCompliant[peer.ID]; ok {
		return true, reason, nil
	}
	return false, "", nil
}

func (s *stubEDRValidator) EvaluateAccountPeers(_ context.Context, _ string, _ []*nmdata.Group, peers []*nmdata.Peer) (map[string]string, error) {
	out := make(map[string]string)
	for _, p := range peers {
		if reason, ok := s.nonCompliant[p.ID]; ok {
			out[p.ID] = reason
		}
	}
	return out, nil
}

func (s *stubEDRValidator) GetInvalidPeers(_ context.Context, _ string) (map[string]string, error) {
	out := make(map[string]string, len(s.nonCompliant))
	for k, v := range s.nonCompliant {
		out[k] = v
	}
	return out, nil
}

func (s *stubEDRValidator) PeerDeleted(_ context.Context, _, peerID string) error {
	s.deletedPeers = append(s.deletedPeers, peerID)
	return nil
}

func (s *stubEDRValidator) Stop() {
	s.stopped = true
}

func TestIntegratedValidator_ComposesPeerApprovalAndEDR(t *testing.T) {
	ctx := context.Background()
	edrStub := &stubEDRValidator{
		active: true,
		nonCompliant: map[string]string{
			"peer-edr-bad":  "Device not found in Microsoft Intune",
			"peer-both-bad": "Microsoft Intune: compliance state is noncompliant",
		},
	}

	v := &IntegratedValidatorImpl{}
	v.SetEDRValidator(edrStub)

	// Mutual exclusion: enabling peer approval while EDR is active is rejected.
	err := v.ValidateExtraSettings(ctx, &types.ExtraSettings{PeerApprovalEnabled: true}, nil, "user-1", "account-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "EDR integration is active")

	// Disabling peer approval while EDR is active is allowed.
	require.NoError(t, v.ValidateExtraSettings(ctx, &types.ExtraSettings{PeerApprovalEnabled: false}, nil, "user-1", "account-1"))

	// Enabling peer approval when no EDR integration is active is allowed.
	edrStub.active = false
	require.NoError(t, v.ValidateExtraSettings(ctx, &types.ExtraSettings{PeerApprovalEnabled: true}, nil, "user-1", "account-1"))
	edrStub.active = true

	// Composition: peer must satisfy BOTH Peer Approval and EDR compliance.
	bothEnabled := &types.ExtraSettings{PeerApprovalEnabled: true}
	nmPeers := []*nmdata.Peer{
		{ID: "peer-good", RequiresApproval: false},
		{ID: "peer-approval-bad", RequiresApproval: true},
		{ID: "peer-edr-bad", RequiresApproval: false},
		{ID: "peer-both-bad", RequiresApproval: true},
		{ID: "peer-embedded", RequiresApproval: true, ProxyMeta: nmdata.ProxyMeta{Embedded: true}},
	}
	validated, err := v.GetValidatedPeers(ctx, "account-1", nil, nmPeers, bothEnabled)
	require.NoError(t, err)
	assert.Contains(t, validated, "peer-good")
	assert.NotContains(t, validated, "peer-approval-bad")
	assert.NotContains(t, validated, "peer-edr-bad")
	assert.NotContains(t, validated, "peer-both-bad")
	assert.Contains(t, validated, "peer-embedded")

	// IsNotValidPeer checks both.
	notValid, _, err := v.IsNotValidPeer(ctx, "account-1", &nbpeer.Peer{ID: "peer-edr-bad", Status: &nbpeer.PeerStatus{}}, nil, bothEnabled)
	require.NoError(t, err)
	assert.True(t, notValid)

	notValid, _, err = v.IsNotValidPeer(ctx, "account-1", &nbpeer.Peer{ID: "peer-approval-bad", Status: &nbpeer.PeerStatus{RequiresApproval: true}}, nil, bothEnabled)
	require.NoError(t, err)
	assert.True(t, notValid)

	notValid, _, err = v.IsNotValidPeer(ctx, "account-1", &nbpeer.Peer{ID: "peer-good", Status: &nbpeer.PeerStatus{}}, nil, bothEnabled)
	require.NoError(t, err)
	assert.False(t, notValid)

	// GetInvalidPeers returns EDR disapproval reasons.
	invalid, err := v.GetInvalidPeers(ctx, "account-1", bothEnabled)
	require.NoError(t, err)
	assert.Equal(t, "Device not found in Microsoft Intune", invalid["peer-edr-bad"])

	// PeerDeleted forwards to EDR validator.
	require.NoError(t, v.PeerDeleted(ctx, "account-1", "peer-edr-bad", bothEnabled))
	assert.Equal(t, []string{"peer-edr-bad"}, edrStub.deletedPeers)

	// Listeners receive notifications.
	var gotInvalidated, gotChanged []string
	v.SetPeerInvalidationListener(func(_ string, peerIDs []string) { gotInvalidated = peerIDs })
	v.SetPeerValidationChangeListener(func(_ string, peerIDs []string) { gotChanged = peerIDs })
	v.NotifyPeersInvalidated("account-1", []string{"peer-edr-bad"})
	v.NotifyPeerValidationChanged("account-1", []string{"peer-good"})
	assert.Equal(t, []string{"peer-edr-bad"}, gotInvalidated)
	assert.Equal(t, []string{"peer-good"}, gotChanged)

	// Stop forwards to EDR validator.
	v.Stop(ctx)
	assert.True(t, edrStub.stopped)
}
