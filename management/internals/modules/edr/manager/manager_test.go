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

type hookVendorClient struct {
	fetchFn func(ctx context.Context, integ *edr.Integration) ([]*edr.Device, error)
}

func (c *hookVendorClient) FetchDevices(ctx context.Context, integ *edr.Integration) ([]*edr.Device, error) {
	return c.fetchFn(ctx, integ)
}

func TestManager_SyncNowAbortsIfDeletedDisabledOrEndpointChangedMidSync(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	dev := &edr.Device{
		DeviceID:     "d-1",
		SerialNumber: "SN-TEST-001",
		Compliant:    true,
		ZtaScore:     -1,
		LastSeen:     &now,
		SyncedAt:     now,
	}

	t.Run("deleted mid-sync does not write orphaned devices", func(t *testing.T) {
		var h *apiTestHarness
		client := &hookVendorClient{
			fetchFn: func(ctx context.Context, _ *edr.Integration) ([]*edr.Device, error) {
				require.NoError(t, h.mgr.DeleteIntegration(ctx, h.accountID, h.ownerID, edr.VendorIntune))
				return []*edr.Device{dev}, nil
			},
		}
		h = newAPITestHarness(t, VendorRegistry{edr.VendorIntune: client})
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

		require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))
		devices, err := h.repo.ListDevices(ctx, edr.AccountID(h.accountID), edr.VendorIntune)
		require.NoError(t, err)
		assert.Empty(t, devices, "mid-sync delete must not leave orphaned devices behind")
	})

	t.Run("disabled mid-sync skips writing devices", func(t *testing.T) {
		var h *apiTestHarness
		client := &hookVendorClient{
			fetchFn: func(ctx context.Context, _ *edr.Integration) ([]*edr.Device, error) {
				_, _, err := h.mgr.UpdateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
					Vendor:             edr.VendorIntune,
					Enabled:            false,
					Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
					ClientID:           "cid",
					TenantID:           "tid",
					LastSyncedInterval: 24,
				})
				require.NoError(t, err)
				return []*edr.Device{dev}, nil
			},
		}
		h = newAPITestHarness(t, VendorRegistry{edr.VendorIntune: client})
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

		require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))
		devices, err := h.repo.ListDevices(ctx, edr.AccountID(h.accountID), edr.VendorIntune)
		require.NoError(t, err)
		assert.Empty(t, devices)
	})

	t.Run("endpoint changed mid-sync discards stale fetch", func(t *testing.T) {
		var h *apiTestHarness
		client := &hookVendorClient{
			fetchFn: func(ctx context.Context, _ *edr.Integration) ([]*edr.Device, error) {
				_, _, err := h.mgr.UpdateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
					Vendor:             edr.VendorFleetDM,
					Enabled:            true,
					Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
					APIURL:             "https://fleet-b.example.com",
					LastSyncedInterval: 24,
					Credentials:        &edr.Credentials{APIToken: "tok-b"},
				})
				require.NoError(t, err)
				return []*edr.Device{dev}, nil
			},
		}
		h = newAPITestHarness(t, VendorRegistry{edr.VendorFleetDM: client})
		_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
			Vendor:             edr.VendorFleetDM,
			Enabled:            true,
			Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
			APIURL:             "https://fleet-a.example.com",
			LastSyncedInterval: 24,
			Credentials:        &edr.Credentials{APIToken: "tok-a"},
		})
		require.NoError(t, err)

		require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorFleetDM))
		devices, err := h.repo.ListDevices(ctx, edr.AccountID(h.accountID), edr.VendorFleetDM)
		require.NoError(t, err)
		assert.Empty(t, devices)
	})
}

func TestSyncScheduler_ConcurrentStopWaitsForInFlightSync(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool

	sched := NewSyncScheduler(nil, func(_ context.Context, _ edr.AccountID, _ edr.Vendor) error {
		close(started)
		<-release
		finished.Store(true)
		return nil
	}, time.Hour, 1)

	sched.TriggerSync("acc-1", edr.VendorFalcon)
	<-started

	var stopWG sync.WaitGroup
	stopDone := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		stopWG.Add(1)
		go func() {
			defer stopWG.Done()
			sched.Stop()
			assert.True(t, finished.Load(), "Stop must not return before in-flight sync finishes")
			stopDone <- struct{}{}
		}()
	}

	// Give both Stop callers a moment to enter stopOnce.Do, then release the sync.
	time.Sleep(30 * time.Millisecond)
	assert.Empty(t, stopDone, "neither Stop caller may return before sync completes")
	close(release)
	stopWG.Wait()
	assert.Len(t, stopDone, 2)
}
