package edr

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func TestNormalizeSerialAndUUID(t *testing.T) {
	assert.Equal(t, "C02XJ0J0JGH7", NormalizeSerial("  c02xj0j0jgh7 "))
	assert.Equal(t, "", NormalizeSerial("To Be Filled By O.E.M."))
	assert.Equal(t, "", NormalizeSerial("Default string"))
	assert.Equal(t, "", NormalizeSerial("00000000"))

	assert.Equal(t, "4C4C4544-0042-3510-8051-B4C04F4E3332", NormalizeUUID(" 4c4c4544-0042-3510-8051-b4c04f4e3332 "))
	assert.Equal(t, "", NormalizeUUID("00000000-0000-0000-0000-000000000000"))
	assert.Equal(t, "", NormalizeUUID("ffffffff-ffff-ffff-ffff-ffffffffffff"))
}

func TestEvaluatePeer_VendorComplianceAndExemptions(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-2 * time.Hour)

	peer := PeerIdentity{
		ID:           "peer-1",
		SerialNumber: "sn-abc-123",
		HardwareUUID: "4c4c4544-0042-3510-8051-b4c04f4e3332",
		CreatedAt:    now.Add(-48 * time.Hour),
	}

	t.Run("peer outside target groups is compliant", func(t *testing.T) {
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorFalcon,
			Enabled:            true,
			Groups:             []GroupID{"grp-prod"},
			LastSyncedInterval: 24,
			ZtaScoreThreshold:  80,
		}
		res := EvaluatePeer(integ, peer, []GroupID{"grp-other"}, NewDeviceIndex(nil), false, NewGraceTracker(), now)
		assert.True(t, res.Compliant)
	})

	t.Run("embedded peers are exempt", func(t *testing.T) {
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorIntune,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
		}
		emb := peer
		emb.Embedded = true
		assert.True(t, EvaluatePeer(integ, emb, []GroupID{"grp-all"}, NewDeviceIndex(nil), false, NewGraceTracker(), now).Compliant)
	})

	t.Run("falcon zta score threshold and containment", func(t *testing.T) {
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorFalcon,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
			ZtaScoreThreshold:  70,
		}
		lowScore := &Device{
			Vendor:       VendorFalcon,
			DeviceID:     "d1",
			SerialNumber: "SN-ABC-123",
			Compliant:    true,
			ZtaScore:     55,
			LastSeen:     &fresh,
		}
		res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{lowScore}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "ZTA score 55")

		highScore := *lowScore
		highScore.ZtaScore = 85
		res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{&highScore}), false, NewGraceTracker(), now)
		assert.True(t, res.Compliant)
		assert.True(t, res.NaturallyCompliant)

		contained := highScore
		contained.RawStatus = "contained"
		res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{&contained}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "contained")
	})

	t.Run("intune compliance state", func(t *testing.T) {
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorIntune,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
		}
		dev := &Device{
			Vendor:       VendorIntune,
			DeviceID:     "intune-1",
			SerialNumber: "SN-ABC-123",
			Compliant:    false,
			LastSeen:     &fresh,
		}
		require.NoError(t, dev.SetAttributes(DeviceAttributes{ComplianceState: "noncompliant"}))
		res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "noncompliant")

		require.NoError(t, dev.SetAttributes(DeviceAttributes{ComplianceState: "compliant"}))
		dev.Compliant = true
		res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.True(t, res.Compliant)
		assert.True(t, res.NaturallyCompliant)
	})

	t.Run("sentinelone match attributes", func(t *testing.T) {
		maxThreats := 0
		boolTrue := true
		boolFalse := false
		netConn := api.SentinelOneMatchAttributesNetworkStatus("connected")
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorSentinelOne,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
			MatchAttributes: &MatchAttributes{
				SentinelOne: &api.SentinelOneMatchAttributes{
					ActiveThreats:         &maxThreats,
					EncryptedApplications: &boolTrue,
					FirewallEnabled:       &boolTrue,
					Infected:              &boolFalse,
					IsActive:              &boolTrue,
					NetworkStatus:         &netConn,
				},
			},
		}
		dev := &Device{
			Vendor:       VendorSentinelOne,
			DeviceID:     "s1-1",
			HardwareUUID: NormalizeUUID(peer.HardwareUUID),
			LastSeen:     &fresh,
		}
		require.NoError(t, dev.SetAttributes(DeviceAttributes{
			ActiveThreats:         1,
			EncryptedApplications: true,
			FirewallEnabled:       true,
			Infected:              false,
			IsActive:              true,
			NetworkStatus:         "connected",
		}))
		res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "active threats")

		require.NoError(t, dev.SetAttributes(DeviceAttributes{
			ActiveThreats:         0,
			EncryptedApplications: true,
			FirewallEnabled:       true,
			Infected:              false,
			IsActive:              true,
			NetworkStatus:         "connected",
		}))
		res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.True(t, res.Compliant)
	})

	t.Run("huntress match attributes", func(t *testing.T) {
		policy := "Compliant"
		statusVal := "Protected"
		fw := "Enabled"
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorHuntress,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
			MatchAttributes: &MatchAttributes{
				Huntress: &api.HuntressMatchAttributes{
					DefenderPolicyStatus: &policy,
					DefenderStatus:       &statusVal,
					FirewallStatus:       &fw,
				},
			},
		}
		dev := &Device{
			Vendor:       VendorHuntress,
			DeviceID:     "h-1",
			SerialNumber: "SN-ABC-123",
			LastSeen:     &fresh,
		}
		require.NoError(t, dev.SetAttributes(DeviceAttributes{
			DefenderPolicyStatus: "Compliant",
			DefenderStatus:       "Protected",
			FirewallStatus:       "Disabled",
		}))
		res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "firewall status")
	})

	t.Run("fleetdm match attributes and required policies", func(t *testing.T) {
		boolTrue := true
		zero := 0
		reqPolicies := []int{1, 5}
		integ := &Integration{
			AccountID:          "acc-1",
			Vendor:             VendorFleetDM,
			Enabled:            true,
			Groups:             []GroupID{"grp-all"},
			LastSyncedInterval: 24,
			MatchAttributes: &MatchAttributes{
				FleetDM: &api.FleetDMMatchAttributes{
					DiskEncryptionEnabled:   &boolTrue,
					StatusOnline:            &boolTrue,
					FailingPoliciesCountMax: &zero,
					RequiredPolicies:        &reqPolicies,
				},
			},
		}
		dev := &Device{
			Vendor:       VendorFleetDM,
			DeviceID:     "f-1",
			HardwareUUID: NormalizeUUID(peer.HardwareUUID),
			LastSeen:     &fresh,
		}
		require.NoError(t, dev.SetAttributes(DeviceAttributes{
			DiskEncryptionEnabled: true,
			Status:                "online",
			FailingPoliciesCount:  0,
			PassingPolicyIDs:      []int{1},
		}))
		res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.False(t, res.Compliant)
		assert.Contains(t, res.Reason, "required policy 5")

		require.NoError(t, dev.SetAttributes(DeviceAttributes{
			DiskEncryptionEnabled: true,
			Status:                "online",
			FailingPoliciesCount:  0,
			PassingPolicyIDs:      []int{1, 5, 12},
		}))
		res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, NewGraceTracker(), now)
		assert.True(t, res.Compliant)
	})

	t.Run("intune accepts compliant and inGracePeriod states", func(t *testing.T) {
		assert.True(t, IsIntuneComplianceStateAccepted("compliant"))
		assert.True(t, IsIntuneComplianceStateAccepted("Compliant"))
		assert.True(t, IsIntuneComplianceStateAccepted("inGracePeriod"))
		assert.True(t, IsIntuneComplianceStateAccepted("ingraceperiod"))
		assert.False(t, IsIntuneComplianceStateAccepted("noncompliant"))
		assert.False(t, IsIntuneComplianceStateAccepted("unknown"))
		assert.False(t, IsIntuneComplianceStateAccepted(""))
	})
}

func TestEvaluatePeer_GracePeriodAndBypass(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fresh := base.Add(-1 * time.Hour)
	stale := base.Add(-30 * time.Hour)

	integ := &Integration{
		AccountID:          "acc-1",
		Vendor:             VendorIntune,
		Enabled:            true,
		Groups:             []GroupID{"grp-all"},
		LastSyncedInterval: 24,
		StaleGraceMinutes:  30,
		StaleGraceNewPeers: false,
	}

	peer := PeerIdentity{
		ID:           "peer-1",
		SerialNumber: "SN-GRACE-1",
		CreatedAt:    base.Add(-10 * time.Minute),
	}

	dev := &Device{
		Vendor:       VendorIntune,
		DeviceID:     "intune-grace-1",
		SerialNumber: "SN-GRACE-1",
		Compliant:    true,
		LastSeen:     &fresh,
	}
	require.NoError(t, dev.SetAttributes(DeviceAttributes{ComplianceState: "compliant"}))

	grace := NewGraceTracker()

	// 1. Peer is initially compliant -> marks everCompliant.
	res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, grace, base)
	require.True(t, res.Compliant)
	require.True(t, res.NaturallyCompliant)

	// 2. Device becomes stale -> keeps access within 30 minute grace window.
	dev.LastSeen = &stale
	res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, grace, base.Add(10*time.Minute))
	assert.True(t, res.Compliant)
	assert.True(t, res.InGracePeriod)
	assert.False(t, res.NaturallyCompliant)

	// 3. After 31 minutes past grace start -> denied.
	res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, grace, base.Add(41*time.Minute))
	assert.False(t, res.Compliant)
	assert.Contains(t, res.Reason, "exceeded 24h sync window")

	// 4. Bypass allows non-compliant peer.
	res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), true, grace, base.Add(41*time.Minute))
	assert.True(t, res.Compliant)
	assert.True(t, res.Bypassed)
	assert.False(t, res.NaturallyCompliant)

	// 5. Explicit non-compliance never receives grace period.
	require.NoError(t, dev.SetAttributes(DeviceAttributes{ComplianceState: "noncompliant"}))
	dev.Compliant = false
	dev.LastSeen = &fresh
	res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{dev}), false, grace, base.Add(15*time.Minute))
	assert.False(t, res.Compliant)
	assert.False(t, res.InGracePeriod)

	// 6. New peer grace when StaleGraceNewPeers is enabled.
	newPeer := PeerIdentity{
		ID:           "peer-new",
		SerialNumber: "SN-NOT-ENROLLED-YET",
		CreatedAt:    base.Add(-10 * time.Minute),
	}
	res = EvaluatePeer(integ, newPeer, []GroupID{"grp-all"}, NewDeviceIndex(nil), false, grace, base)
	assert.False(t, res.Compliant, "new peer denied when stale_grace_new_peers is false")

	integWithNewPeers := integ.Copy()
	integWithNewPeers.StaleGraceNewPeers = true
	res = EvaluatePeer(integWithNewPeers, newPeer, []GroupID{"grp-all"}, NewDeviceIndex(nil), false, grace, base)
	assert.True(t, res.Compliant, "new peer within 30m grace allowed when stale_grace_new_peers is true")
	assert.True(t, res.InGracePeriod)

	res = EvaluatePeer(integWithNewPeers, newPeer, []GroupID{"grp-all"}, NewDeviceIndex(nil), false, grace, base.Add(25*time.Minute))
	assert.False(t, res.Compliant, "new peer denied after 30m grace expires")
}

func TestEvaluatePeer_MissingOrZeroLastSeenFailsClosedAndGraceTrackerMemory(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	integ := &Integration{
		AccountID:          "acc-1",
		Vendor:             VendorIntune,
		Enabled:            true,
		Groups:             []GroupID{"grp-all"},
		LastSyncedInterval: 24,
		StaleGraceMinutes:  30,
		StaleGraceNewPeers: false,
	}
	peer := PeerIdentity{
		ID:           "peer-no-ts",
		SerialNumber: "SN-NO-TS",
		CreatedAt:    now.Add(-2 * time.Hour),
	}

	// Nil LastSeen fails closed as stale.
	devNil := &Device{
		Vendor:       VendorIntune,
		DeviceID:     "d-nil",
		SerialNumber: "SN-NO-TS",
		Compliant:    true,
		LastSeen:     nil,
	}
	require.NoError(t, devNil.SetAttributes(DeviceAttributes{ComplianceState: "compliant"}))

	grace := NewGraceTracker()
	res := EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{devNil}), false, grace, now)
	assert.False(t, res.Compliant)
	assert.Contains(t, res.Reason, "check-in timestamp is unavailable")

	// Ineligible peer must not allocate an entry in GraceTracker.
	grace.mu.Lock()
	assert.Empty(t, grace.states, "ineligible peer must not allocate grace tracker state")
	grace.mu.Unlock()

	// Zero time LastSeen also fails closed, but receives stale grace when previously compliant.
	grace.MarkCompliant("acc-1", "peer-no-ts")
	zero := time.Time{}
	devZero := *devNil
	devZero.LastSeen = &zero
	res = EvaluatePeer(integ, peer, []GroupID{"grp-all"}, NewDeviceIndex([]*Device{&devZero}), false, grace, now)
	assert.True(t, res.Compliant)
	assert.True(t, res.InGracePeriod)

	// Clear removes all tracked state.
	grace.Clear()
	grace.mu.Lock()
	assert.Empty(t, grace.states)
	grace.mu.Unlock()
}
