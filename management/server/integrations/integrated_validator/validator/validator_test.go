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
