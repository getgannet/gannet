package edr

import (
	"context"
	"errors"
	"time"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/status"
)

// ErrNoActiveIntegration indicates that an account has no enabled EDR integration.
var ErrNoActiveIntegration = errors.New("no active EDR integration")

// NewIntegrationNotFoundError returns a NotFound status error for a missing vendor integration.
func NewIntegrationNotFoundError(vendor Vendor) error {
	return status.Errorf(status.NotFound, "EDR %s integration not found", vendor)
}

// NewIntegrationAlreadyExistsError returns an AlreadyExists status error for a duplicate vendor integration.
func NewIntegrationAlreadyExistsError(vendor Vendor) error {
	return status.Errorf(status.AlreadyExists, "EDR %s integration already exists", vendor)
}

// NewBypassNotFoundError returns a NotFound status error for a missing peer bypass.
func NewBypassNotFoundError(peerID PeerID) error {
	return status.Errorf(status.NotFound, "EDR compliance bypass not found for peer %s", peerID)
}

// Repository manages persistent EDR integrations, synced devices, and peer bypasses.
type Repository interface {
	GetIntegration(ctx context.Context, accountID AccountID, vendor Vendor) (*Integration, error)
	GetIntegrationMeta(ctx context.Context, accountID AccountID, vendor Vendor) (*Integration, error)
	GetActiveIntegration(ctx context.Context, accountID AccountID) (*Integration, error)
	GetActiveIntegrationMeta(ctx context.Context, accountID AccountID) (*Integration, error)
	ListAllEnabledIntegrations(ctx context.Context) ([]*Integration, error)
	CreateIntegration(ctx context.Context, integration *Integration) error
	UpdateIntegration(ctx context.Context, integration *Integration) error
	UpdateLastSyncedAt(ctx context.Context, accountID AccountID, vendor Vendor, syncedAt time.Time) error
	DeleteIntegration(ctx context.Context, accountID AccountID, vendor Vendor) error

	ReplaceVendorDevices(ctx context.Context, accountID AccountID, vendor Vendor, devices []*Device) error
	ListDevices(ctx context.Context, accountID AccountID, vendor Vendor) ([]*Device, error)

	CreatePeerBypass(ctx context.Context, bypass *PeerBypass) error
	DeletePeerBypass(ctx context.Context, accountID AccountID, peerID PeerID) error
	DeletePeerBypasses(ctx context.Context, accountID AccountID, peerIDs []PeerID) error
	ListPeerBypasses(ctx context.Context, accountID AccountID) ([]*PeerBypass, error)
	IsPeerBypassed(ctx context.Context, accountID AccountID, peerID PeerID) (bool, error)

	DeleteByAccount(ctx context.Context, accountID AccountID) error
}

// Manager coordinates EDR integration lifecycle, syncing, bypasses, and peer compliance checks.
type Manager interface {
	GetIntegration(ctx context.Context, accountID, userID string, vendor Vendor) (*Integration, []api.Group, error)
	CreateIntegration(ctx context.Context, accountID, userID string, integration *Integration) (*Integration, []api.Group, error)
	UpdateIntegration(ctx context.Context, accountID, userID string, integration *Integration) (*Integration, []api.Group, error)
	DeleteIntegration(ctx context.Context, accountID, userID string, vendor Vendor) error

	ListBypassedPeers(ctx context.Context, accountID, userID string) ([]*PeerBypass, error)
	BypassPeerCompliance(ctx context.Context, accountID, userID, peerID string) (*PeerBypass, error)
	RevokePeerBypass(ctx context.Context, accountID, userID, peerID string) error

	SyncNow(ctx context.Context, accountID AccountID, vendor Vendor) error
	DeleteAccountData(ctx context.Context, accountID string) error
	Stop()

	// Validator integration methods.
	HasActiveIntegration(ctx context.Context, accountID string) (bool, error)
	IsPeerNonCompliant(ctx context.Context, accountID string, peer *nbpeer.Peer, peerGroups []string) (bool, string, error)
	EvaluateAccountPeers(ctx context.Context, accountID string, groups []*nmdata.Group, peers []*nmdata.Peer) (map[string]string, error)
	GetInvalidPeers(ctx context.Context, accountID string) (map[string]string, error)
	PeerDeleted(ctx context.Context, accountID, peerID string) error
}
