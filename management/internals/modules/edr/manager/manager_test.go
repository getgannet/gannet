package manager

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/util/crypt"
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

	// 3. Third sync reports device non-compliant -> validation change callback fires
	// without firing invalidationNotifier (which would expire SSO logins).
	nonCompliantDev := *compliantDev
	nonCompliantDev.Compliant = false
	require.NoError(t, nonCompliantDev.SetAttributes(edr.DeviceAttributes{ComplianceState: "noncompliant"}))
	vendorClient.setDevices([]*edr.Device{&nonCompliantDev})

	require.NoError(t, h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorIntune))

	mu.Lock()
	assert.Empty(t, invalidatedCall, "EDR compliance transitions must not expire SSO logins via invalidation listener")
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

func TestManager_UndecryptableCredentialsDoNotBrickComplianceOrRecovery(t *testing.T) {
	h := newAPITestHarness(t, nil)
	ctx := context.Background()

	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "initial-secret"},
	})
	require.NoError(t, err)

	// Simulate an encryption key change on restart by constructing a new repository/manager
	// with a different FieldEncrypt key over the same SQLite DB.
	otherKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	otherEnc, err := crypt.NewFieldEncrypt(otherKey)
	require.NoError(t, err)
	rotatedRepo := NewRepository(h.sqlStore.Conn(), otherEnc)
	rotatedMgr := NewManagerWithOptions(rotatedRepo, h.sqlStore, h.mgr.permissionsManager, nil, time.Hour, false)

	// Read-only metadata & compliance checks must still succeed instead of bricking the account.
	got, _, err := rotatedMgr.GetIntegration(ctx, h.accountID, h.ownerID, edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Equal(t, "https://fleet.example.com", got.APIURL)

	active, err := rotatedMgr.HasActiveIntegration(ctx, h.accountID)
	require.NoError(t, err)
	assert.True(t, active)

	peerObj, err := h.sqlStore.GetPeerByID(ctx, store.LockingStrengthNone, h.accountID, h.peerID)
	require.NoError(t, err)
	nonCompliant, _, err := rotatedMgr.IsPeerNonCompliant(ctx, h.accountID, peerObj, []string{h.groupID})
	require.NoError(t, err)
	assert.True(t, nonCompliant)

	// Supplying fresh non-masked credentials via PUT must recover cleanly.
	_, _, err = rotatedMgr.UpdateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "rotated-secret"},
	})
	require.NoError(t, err)

	loaded, err := rotatedRepo.GetIntegration(ctx, edr.AccountID(h.accountID), edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Equal(t, "rotated-secret", loaded.Credentials.APIToken)

	// Deleting an integration encrypted under an old key must also succeed.
	thirdKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	thirdEnc, err := crypt.NewFieldEncrypt(thirdKey)
	require.NoError(t, err)
	deleteRepo := NewRepository(h.sqlStore.Conn(), thirdEnc)
	deleteMgr := NewManagerWithOptions(deleteRepo, h.sqlStore, h.mgr.permissionsManager, nil, time.Hour, false)
	require.NoError(t, deleteMgr.DeleteIntegration(ctx, h.accountID, h.ownerID, edr.VendorFleetDM))
}

func TestManager_ExemptsTemporaryWASMBrowserPeers(t *testing.T) {
	h := newAPITestHarness(t, nil)
	ctx := context.Background()

	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "tok"},
	})
	require.NoError(t, err)

	wasmPeer := &nbpeer.Peer{
		ID:        "wasm-peer-1",
		AccountID: h.accountID,
		Ephemeral: true,
		Meta: nbpeer.PeerSystemMeta{
			GoOS:          "js",
			KernelVersion: "wasm",
		},
	}
	nonCompliant, reason, err := h.mgr.IsPeerNonCompliant(ctx, h.accountID, wasmPeer, []string{h.groupID})
	require.NoError(t, err)
	assert.False(t, nonCompliant, "temporary WASM browser peers must be exempt from EDR device matching")
	assert.Empty(t, reason)
}

func TestManager_DisableIntegrationClearsStateAndHidesBypasses(t *testing.T) {
	h := newAPITestHarness(t, nil)
	ctx := context.Background()

	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "tok"},
	})
	require.NoError(t, err)

	_, err = h.mgr.BypassPeerCompliance(ctx, h.accountID, h.ownerID, h.peerID)
	require.NoError(t, err)

	bypassed, err := h.mgr.ListBypassedPeers(ctx, h.accountID, h.ownerID)
	require.NoError(t, err)
	require.Len(t, bypassed, 1)

	_, _, err = h.mgr.UpdateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            false,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: edr.MaskValue},
	})
	require.NoError(t, err)

	bypassedAfterDisable, err := h.mgr.ListBypassedPeers(ctx, h.accountID, h.ownerID)
	require.NoError(t, err)
	assert.Empty(t, bypassedAfterDisable, "disabled EDR integration must not expose stale bypasses")
}

func TestManager_RunSchedulerExternallyManaged(t *testing.T) {
	vendorClient := &stubVendorClient{}
	h := newAPITestHarness(t, VendorRegistry{edr.VendorFleetDM: vendorClient})
	ctx := context.Background()

	// Construct a manager with startScheduler=false (HA mode) and short tick interval.
	mgr := NewManagerWithOptions(
		h.mgr.repo,
		h.sqlStore,
		h.mgr.permissionsManager,
		VendorRegistry{edr.VendorFleetDM: vendorClient},
		20*time.Millisecond,
		false,
	)
	t.Cleanup(mgr.Stop)

	_, _, err := mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "tok"},
	})
	require.NoError(t, err)

	// Without RunScheduler active, no background sync runs.
	time.Sleep(60 * time.Millisecond)
	assert.Equal(t, int32(0), vendorClient.calls.Load(), "disabled local scheduler must not poll vendor API")

	// Start RunScheduler under a lease-like context; it should poll due integrations and exit cleanly on cancel.
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.RunScheduler(runCtx)
	}()

	require.Eventually(t, func() bool {
		return vendorClient.calls.Load() >= 1
	}, 2*time.Second, 15*time.Millisecond, "RunScheduler should dispatch due EDR sync")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunScheduler did not exit after context cancellation")
	}
}

func TestManager_SyncNowEmitsTokenExpiredNotificationOnAuthError(t *testing.T) {
	vendorClient := &stubVendorClient{
		err: errors.New("fleetdm hosts: HTTP status 401"),
	}
	h := newAPITestHarness(t, VendorRegistry{edr.VendorFleetDM: vendorClient})
	ctx := context.Background()

	notified := make(chan *activity.Event, 1)
	h.mgr.SetTokenExpiredNotifier(func(ev *activity.Event) {
		notified <- ev
	})

	_, _, err := h.mgr.CreateIntegration(ctx, h.accountID, h.ownerID, &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{edr.GroupID(h.groupID)},
		APIURL:             "https://fleet.example.com",
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "tok"},
	})
	require.NoError(t, err)

	err = h.mgr.SyncNow(ctx, edr.AccountID(h.accountID), edr.VendorFleetDM)
	require.Error(t, err)

	select {
	case ev := <-notified:
		assert.Equal(t, h.accountID, ev.AccountID)
		assert.Equal(t, "edr.sync.token.expire", ev.Meta["notification_event"])
		assert.Equal(t, string(edr.VendorFleetDM), ev.Meta["vendor"])
	case <-time.After(time.Second):
		t.Fatal("expected edr.sync.token.expire notification on HTTP 401")
	}
}
