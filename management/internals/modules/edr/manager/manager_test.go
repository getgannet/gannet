package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

type stubVendorClient struct {
	mu      sync.Mutex
	devices []*edr.Device
	calls   atomic.Int32
	err     error
}

func (s *stubVendorClient) setDevices(devices []*edr.Device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices = devices
}

func (s *stubVendorClient) FetchDevices(_ context.Context, _ *edr.Integration) ([]*edr.Device, error) {
	s.calls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*edr.Device, len(s.devices))
	copy(out, s.devices)
	return out, nil
}

func TestManager_SyncReconcilesComplianceAutoClearsBypassAndNotifies(t *testing.T) {
	vendorClient := &stubVendorClient{}
	h := newAPITestHarness(t, VendorRegistry{
		edr.VendorIntune: vendorClient,
	})

	ctx := context.Background()
	var (
		mu              sync.Mutex
		changedCalls    [][]string
		invalidatedCall [][]string
	)
	h.mgr.SetPeerValidationChangeNotifier(func(_ string, peerIDs []string) {
		mu.Lock()
		changedCalls = append(changedCalls, peerIDs)
		mu.Unlock()
	})
	h.mgr.SetPeerInvalidationNotifier(func(_ string, peerIDs []string) {
		mu.Lock()
		invalidatedCall = append(invalidatedCall, peerIDs)
		mu.Unlock()
	})

	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorIntune,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		ClientID:           "cid",
		TenantID:           "tid",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{Secret: "sec"},
	})
	require.NoError(t, err)

	// 1. First sync with empty devices -> peer is non-compliant and reported in GetInvalidPeers.
	require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))
	invalid, err := h.mgr.GetInvalidPeers(ctx, h.accountID)
	require.NoError(t, err)
	assert.Contains(t, invalid, h.peerID)

	// Admin grants a bypass -> peer becomes compliant in EvaluateAccountPeers.
	_, err = h.mgr.BypassPeerCompliance(ctx, h.accountID, h.ownerID, h.peerID)
	require.NoError(t, err)

	evalInvalid, err := h.mgr.EvaluateAccountPeers(ctx, h.accountID, []*nmdata.Group{
		{ID: h.groupID, Peers: []string{h.peerID}},
	}, []*nmdata.Peer{
		{ID: h.peerID},
	})
	require.NoError(t, err)
	assert.Empty(t, evalInvalid)

	// 2. Second sync reports the device naturally compliant -> bypass MUST be auto-cleared!
	now := time.Now().UTC()
	compliantDev := &edr.Device{
		AccountID:    edr.AccountID(h.accountID),
		Vendor:       edr.VendorIntune,
		DeviceID:     "intune-dev-1",
		SerialNumber: "SN-TEST-001",
		Compliant:    true,
		ZtaScore:     -1,
		LastSeen:     &now,
		SyncedAt:     now,
	}
	require.NoError(t, compliantDev.SetAttributes(edr.DeviceAttributes{ComplianceState: "compliant"}))
	vendorClient.setDevices([]*edr.Device{compliantDev})

	require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))

	bypassed, err := h.repo.IsPeerBypassed(ctx, edr.AccountID(h.accountID), edr.PeerID(h.peerID))
	require.NoError(t, err)
	assert.False(t, bypassed, "bypass must be automatically cleared when device becomes naturally compliant")

	// 3. Third sync reports device non-compliant -> invalidation and validation change callbacks fire.
	nonCompliantDev := *compliantDev
	nonCompliantDev.Compliant = false
	require.NoError(t, nonCompliantDev.SetAttributes(edr.DeviceAttributes{ComplianceState: "noncompliant"}))
	vendorClient.setDevices([]*edr.Device{&nonCompliantDev})

	require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))

	mu.Lock()
	assert.NotEmpty(t, invalidatedCall, "transition from compliant to non-compliant must fire invalidation listener")
	assert.NotEmpty(t, changedCalls)
	mu.Unlock()
}

func TestSyncScheduler_TriggersPeriodicSyncAndStopsCleanly(t *testing.T) {
	vendorClient := &stubVendorClient{}
	h := newAPITestHarness(t, VendorRegistry{
		edr.VendorHuntress: vendorClient,
	})

	sched := NewSyncScheduler(h.repo, h.mgr.SyncNow, 25*time.Millisecond, 2)
	h.mgr.scheduler = sched

	ctx := context.Background()
	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorHuntress,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		LastSyncedInterval: 24,
		SyncInterval:       1,
		Credentials:        &edr.Credentials{APIKey: "hk", APISecret: "hs"},
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return vendorClient.calls.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond, "initial sync must run after creating integration")

	// Idempotent Stop must terminate cleanly without races.
	h.mgr.Stop()
	h.mgr.Stop()
}
