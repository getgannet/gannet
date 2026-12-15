package validator

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/status"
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

	peer.Status = nil
	prepared = v.PreparePeer(context.Background(), "account-1", peer, nil, &types.ExtraSettings{PeerApprovalEnabled: true}, false)
	require.NotNil(t, prepared.Status)
	assert.True(t, prepared.Status.RequiresApproval, "pending state must be applied when the peer starts without a status")
}

func TestIsNotValidPeerPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	pending := &nbpeer.Peer{ID: "pending", Status: &nbpeer.PeerStatus{RequiresApproval: true}}
	approved := &nbpeer.Peer{ID: "approved", Status: &nbpeer.PeerStatus{}}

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
}

func TestGetValidatedPeersPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}
	peers := []*nmdata.Peer{
		{ID: "approved", RequiresApproval: false},
		{ID: "pending", RequiresApproval: true},
	}

	validated, err := v.GetValidatedPeers(context.Background(), "account-1", nil, peers, &types.ExtraSettings{PeerApprovalEnabled: true})
	require.NoError(t, err)
	assert.Contains(t, validated, "approved", "approved peer must be in the validated set")
	assert.NotContains(t, validated, "pending", "pending peer must be filtered out of other peers' maps")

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

	_, _, err = v.ValidatePeer(context.Background(), update, &nbpeer.Peer{ID: "peer-1"}, "user-1", "account-1", "", nil, disabled)
	require.Error(t, err)
	statusErr, ok := status.FromError(err)
	require.True(t, ok, "approval change while disabled must return a status error")
	assert.Equal(t, status.PreconditionFailed, statusErr.Type())

	clearUpdate := &nbpeer.Peer{ID: "peer-1", Status: &nbpeer.PeerStatus{RequiresApproval: false}}
	_, _, err = v.ValidatePeer(context.Background(), clearUpdate, &nbpeer.Peer{ID: "peer-1"}, "user-1", "account-1", "", nil, disabled)
	require.NoError(t, err, "clearing approval must stay allowed while the setting is disabled")
}

func TestGetInvalidPeersPeerApproval(t *testing.T) {
	v := &IntegratedValidatorImpl{}

	invalid, err := v.GetInvalidPeers(context.Background(), "account-1", &types.ExtraSettings{PeerApprovalEnabled: true})
	require.NoError(t, err)
	assert.Empty(t, invalid)
}
