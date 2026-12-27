package edr

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var ignoredSerialNumbers = map[string]struct{}{
	"":                         {},
	"0":                        {},
	"00000000":                 {},
	"0000000000":               {},
	"NONE":                     {},
	"N/A":                      {},
	"NA":                       {},
	"UNKNOWN":                  {},
	"DEFAULT STRING":           {},
	"NOT SPECIFIED":            {},
	"SYSTEM SERIAL NUMBER":     {},
	"TO BE FILLED BY O.E.M.":   {},
	"CHASSIS SERIAL NUMBER":    {},
	"BASE BOARD SERIAL NUMBER": {},
}

var ignoredHardwareUUIDs = map[string]struct{}{
	"":                                     {},
	"00000000-0000-0000-0000-000000000000": {},
	"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF": {},
	"03000200-0400-0500-0006-000700080009": {},
	"NONE":                                 {},
	"N/A":                                  {},
	"UNKNOWN":                              {},
	"NOT SETTABLE":                         {},
	"NOT PRESENT":                          {},
}

// NormalizeSerial trims and uppercases a hardware serial number, discarding known placeholder values.
func NormalizeSerial(serial string) string {
	normalized := strings.ToUpper(strings.TrimSpace(serial))
	if _, ignored := ignoredSerialNumbers[normalized]; ignored {
		return ""
	}
	return normalized
}

// NormalizeUUID trims and uppercases a hardware UUID, discarding nil and placeholder UUIDs.
func NormalizeUUID(uuid string) string {
	normalized := strings.ToUpper(strings.TrimSpace(uuid))
	if _, ignored := ignoredHardwareUUIDs[normalized]; ignored {
		return ""
	}
	return normalized
}

// PeerIdentity carries the peer attributes needed for EDR compliance evaluation.
type PeerIdentity struct {
	ID               PeerID
	SerialNumber     string
	HardwareUUID     string
	CreatedAt        time.Time
	Embedded         bool
	TemporaryBrowser bool
}

// EvaluationResult describes the outcome of evaluating a peer against an EDR integration.
type EvaluationResult struct {
	Compliant          bool
	NaturallyCompliant bool
	InGracePeriod      bool
	Bypassed           bool
	Reason             string
}

type peerGraceState struct {
	everCompliant  bool
	graceStartedAt *time.Time
}

// GraceTracker tracks per-peer historical compliance and active stale-check-in grace windows.
type GraceTracker struct {
	mu     sync.Mutex
	states map[AccountID]map[PeerID]*peerGraceState
}

// NewGraceTracker creates an empty thread-safe GraceTracker.
func NewGraceTracker() *GraceTracker {
	return &GraceTracker{
		states: make(map[AccountID]map[PeerID]*peerGraceState),
	}
}

func (g *GraceTracker) getOrCreateLocked(accountID AccountID, peerID PeerID) *peerGraceState {
	accountStates, ok := g.states[accountID]
	if !ok {
		accountStates = make(map[PeerID]*peerGraceState)
		g.states[accountID] = accountStates
	}
	st, ok := accountStates[peerID]
	if !ok {
		st = &peerGraceState{}
		accountStates[peerID] = st
	}
	return st
}

// MarkCompliant marks a peer as previously compliant and clears any active grace timer.
func (g *GraceTracker) MarkCompliant(accountID AccountID, peerID PeerID) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.getOrCreateLocked(accountID, peerID)
	st.everCompliant = true
	st.graceStartedAt = nil
}

// ClearGrace removes any active grace window for a peer without forgetting prior compliance.
func (g *GraceTracker) ClearGrace(accountID AccountID, peerID PeerID) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if accountStates, ok := g.states[accountID]; ok {
		if st, ok := accountStates[peerID]; ok {
			st.graceStartedAt = nil
		}
	}
}

// AllowStaleGrace reports whether peerID is within the configured stale check-in grace window.
func (g *GraceTracker) AllowStaleGrace(accountID AccountID, peerID PeerID, graceDuration time.Duration, allowNewPeers bool, now time.Time) bool {
	if graceDuration <= 0 {
		return false
	}
	if g == nil {
		return allowNewPeers
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	var st *peerGraceState
	if accountStates, ok := g.states[accountID]; ok {
		st = accountStates[peerID]
	}
	if (st == nil || !st.everCompliant) && !allowNewPeers {
		return false
	}
	if st == nil {
		st = g.getOrCreateLocked(accountID, peerID)
	}
	if st.graceStartedAt == nil {
		started := now
		st.graceStartedAt = &started
		return true
	}
	return now.Sub(*st.graceStartedAt) <= graceDuration
}

// AllowNewPeerGrace reports whether a peer not yet present in the EDR vendor is within its
// initial onboarding grace window.
func (g *GraceTracker) AllowNewPeerGrace(accountID AccountID, peerID PeerID, createdAt time.Time, graceDuration time.Duration, now time.Time) bool {
	if graceDuration <= 0 {
		return false
	}
	if !createdAt.IsZero() {
		return now.Sub(createdAt) <= graceDuration
	}
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.getOrCreateLocked(accountID, peerID)
	if st.graceStartedAt == nil {
		started := now
		st.graceStartedAt = &started
		return true
	}
	return now.Sub(*st.graceStartedAt) <= graceDuration
}

// DeletePeer removes tracked grace state for a deleted peer.
func (g *GraceTracker) DeletePeer(accountID AccountID, peerID PeerID) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if accountStates, ok := g.states[accountID]; ok {
		delete(accountStates, peerID)
		if len(accountStates) == 0 {
			delete(g.states, accountID)
		}
	}
}

// DeleteAccount removes all tracked grace state for accountID.
func (g *GraceTracker) DeleteAccount(accountID AccountID) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.states, accountID)
}

// Clear removes all tracked grace state across all accounts.
func (g *GraceTracker) Clear() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.states)
}

// DeviceIndex provides O(1) lookup of synced EDR devices by hardware UUID or serial number.
type DeviceIndex struct {
	byUUID   map[string]*Device
	bySerial map[string]*Device
}

// NewDeviceIndex indexes devices by normalized hardware UUID and serial number.
func NewDeviceIndex(devices []*Device) *DeviceIndex {
	idx := &DeviceIndex{
		byUUID:   make(map[string]*Device, len(devices)),
		bySerial: make(map[string]*Device, len(devices)),
	}
	for _, dev := range devices {
		if dev == nil {
			continue
		}
		if uuid := NormalizeUUID(dev.HardwareUUID); uuid != "" {
			if prev, ok := idx.byUUID[uuid]; !ok || preferDevice(dev, prev) {
				idx.byUUID[uuid] = dev
			}
		}
		if serial := NormalizeSerial(dev.SerialNumber); serial != "" {
			if prev, ok := idx.bySerial[serial]; !ok || preferDevice(dev, prev) {
				idx.bySerial[serial] = dev
			}
		}
	}
	return idx
}

func preferDevice(candidate, existing *Device) bool {
	if candidate.LastSeen != nil && existing.LastSeen != nil {
		return candidate.LastSeen.After(*existing.LastSeen)
	}
	if candidate.LastSeen != nil && existing.LastSeen == nil {
		return true
	}
	return candidate.SyncedAt.After(existing.SyncedAt)
}

// Match returns the device matching peer by hardware UUID (preferred) or serial number.
func (idx *DeviceIndex) Match(peer PeerIdentity) *Device {
	if idx == nil {
		return nil
	}
	if uuid := NormalizeUUID(peer.HardwareUUID); uuid != "" {
		if dev, ok := idx.byUUID[uuid]; ok {
			return dev
		}
	}
	if serial := NormalizeSerial(peer.SerialNumber); serial != "" {
		if dev, ok := idx.bySerial[serial]; ok {
			return dev
		}
	}
	return nil
}

// PeerInTargetGroups reports whether any of peerGroups overlaps integration.Groups.
func PeerInTargetGroups(integration *Integration, peerGroups []GroupID) bool {
	if integration == nil || len(integration.Groups) == 0 || len(peerGroups) == 0 {
		return false
	}
	for _, pg := range peerGroups {
		if slices.Contains(integration.Groups, pg) {
			return true
		}
	}
	return false
}

// EvaluatePeer determines whether peer is compliant with an active EDR integration.
func EvaluatePeer(
	integration *Integration,
	peer PeerIdentity,
	peerGroups []GroupID,
	devices *DeviceIndex,
	bypassed bool,
	grace *GraceTracker,
	now time.Time,
) EvaluationResult {
	if integration == nil || !integration.Enabled {
		return EvaluationResult{Compliant: true}
	}
	if peer.Embedded || peer.TemporaryBrowser {
		return EvaluationResult{Compliant: true}
	}
	if !PeerInTargetGroups(integration, peerGroups) {
		return EvaluationResult{Compliant: true}
	}

	graceDuration := time.Duration(integration.StaleGraceMinutes) * time.Minute
	dev := devices.Match(peer)
	if dev == nil {
		if bypassed {
			return EvaluationResult{Compliant: true, Bypassed: true}
		}
		if integration.StaleGraceNewPeers && grace.AllowNewPeerGrace(integration.AccountID, peer.ID, peer.CreatedAt, graceDuration, now) {
			return EvaluationResult{Compliant: true, InGracePeriod: true}
		}
		return EvaluationResult{
			Compliant: false,
			Reason:    fmt.Sprintf("Device not found in %s", integration.Vendor.DisplayName()),
		}
	}

	compliant, stale, reason := EvaluateDeviceCompliance(integration, dev, now)
	if compliant {
		grace.MarkCompliant(integration.AccountID, peer.ID)
		return EvaluationResult{
			Compliant:          true,
			NaturallyCompliant: true,
		}
	}

	if stale {
		if bypassed {
			return EvaluationResult{Compliant: true, Bypassed: true}
		}
		if grace.AllowStaleGrace(integration.AccountID, peer.ID, graceDuration, integration.StaleGraceNewPeers, now) {
			return EvaluationResult{Compliant: true, InGracePeriod: true}
		}
		return EvaluationResult{
			Compliant: false,
			Reason:    reason,
		}
	}

	// Explicit non-compliance (e.g. infected, low ZTA score, failing policies) never receives stale grace.
	grace.ClearGrace(integration.AccountID, peer.ID)
	if bypassed {
		return EvaluationResult{Compliant: true, Bypassed: true}
	}
	return EvaluationResult{
		Compliant: false,
		Reason:    reason,
	}
}

// EvaluateDeviceCompliance evaluates a matched vendor device against integration rules.
// It returns (compliant, staleOnly, reason).
func EvaluateDeviceCompliance(integration *Integration, dev *Device, now time.Time) (bool, bool, string) {
	if integration == nil || dev == nil {
		return false, false, "Device compliance could not be verified"
	}

	vendorName := integration.Vendor.DisplayName()

	switch integration.Vendor {
	case VendorFalcon:
		rawStatus := strings.ToLower(strings.TrimSpace(dev.RawStatus))
		if rawStatus == "contained" || rawStatus == "containment_pending" {
			return false, false, fmt.Sprintf("%s: device is contained", vendorName)
		}
		if integration.ZtaScoreThreshold > 0 {
			if dev.ZtaScore < 0 {
				return false, false, fmt.Sprintf("%s: Zero Trust Assessment score is unavailable", vendorName)
			}
			if dev.ZtaScore < integration.ZtaScoreThreshold {
				return false, false, fmt.Sprintf("%s: ZTA score %d is below threshold %d", vendorName, dev.ZtaScore, integration.ZtaScoreThreshold)
			}
		}

	case VendorIntune:
		attrs, hasAttrs := dev.ParseAttributes()
		if hasAttrs && attrs.ComplianceState != "" {
			if !IsIntuneComplianceStateAccepted(attrs.ComplianceState) {
				return false, false, fmt.Sprintf("%s: compliance state is %s", vendorName, attrs.ComplianceState)
			}
		} else if !dev.Compliant {
			return false, false, fmt.Sprintf("%s: device is not compliant", vendorName)
		}

	case VendorSentinelOne:
		if reason := evaluateSentinelOneAttributes(integration, dev); reason != "" {
			return false, false, fmt.Sprintf("%s: %s", vendorName, reason)
		}

	case VendorHuntress:
		if reason := evaluateHuntressAttributes(integration, dev); reason != "" {
			return false, false, fmt.Sprintf("%s: %s", vendorName, reason)
		}

	case VendorFleetDM:
		if reason := evaluateFleetDMAttributes(integration, dev); reason != "" {
			return false, false, fmt.Sprintf("%s: %s", vendorName, reason)
		}

	default:
		return false, false, fmt.Sprintf("Unsupported EDR vendor %q", integration.Vendor)
	}

	// Check device check-in freshness window. Fail closed when LastSeen is missing or zero.
	intervalHours := integration.LastSyncedInterval
	if intervalHours <= 0 {
		intervalHours = DefaultLastSyncedIntervalHours
	}
	if dev.LastSeen == nil || dev.LastSeen.IsZero() {
		return false, true, fmt.Sprintf("%s: device check-in timestamp is unavailable", vendorName)
	}
	maxAge := time.Duration(intervalHours) * time.Hour
	if now.Sub(*dev.LastSeen) > maxAge {
		return false, true, fmt.Sprintf("%s: device last check-in exceeded %dh sync window", vendorName, intervalHours)
	}

	return true, false, ""
}

// IsIntuneComplianceStateAccepted reports whether a Microsoft Intune complianceState
// value satisfies device compliance (Compliant or InGracePeriod).
func IsIntuneComplianceStateAccepted(state string) bool {
	trimmed := strings.TrimSpace(state)
	return strings.EqualFold(trimmed, "compliant") || strings.EqualFold(trimmed, "inGracePeriod")
}

func evaluateSentinelOneAttributes(integration *Integration, dev *Device) string {
	attrs, hasAttrs := dev.ParseAttributes()
	if !hasAttrs {
		if !dev.Compliant {
			return "device is not compliant"
		}
		return ""
	}
	if integration.MatchAttributes == nil || integration.MatchAttributes.SentinelOne == nil {
		return ""
	}
	req := integration.MatchAttributes.SentinelOne
	if req.ActiveThreats != nil && attrs.ActiveThreats > *req.ActiveThreats {
		return fmt.Sprintf("device has %d active threats (max %d)", attrs.ActiveThreats, *req.ActiveThreats)
	}
	if req.EncryptedApplications != nil && attrs.EncryptedApplications != *req.EncryptedApplications {
		return "disk encryption requirement not met"
	}
	if req.FirewallEnabled != nil && attrs.FirewallEnabled != *req.FirewallEnabled {
		return "firewall requirement not met"
	}
	if req.Infected != nil && attrs.Infected != *req.Infected {
		return "device is flagged as infected"
	}
	if req.IsActive != nil && attrs.IsActive != *req.IsActive {
		return "agent is not active"
	}
	if req.IsUpToDate != nil && attrs.IsUpToDate != *req.IsUpToDate {
		return "agent is not up to date"
	}
	if req.NetworkStatus != nil && !strings.EqualFold(attrs.NetworkStatus, string(*req.NetworkStatus)) {
		return fmt.Sprintf("network status is %q (expected %q)", attrs.NetworkStatus, *req.NetworkStatus)
	}
	if req.OperationalState != nil && *req.OperationalState != "" && !strings.EqualFold(attrs.OperationalState, *req.OperationalState) {
		return fmt.Sprintf("operational state is %q (expected %q)", attrs.OperationalState, *req.OperationalState)
	}
	return ""
}

func evaluateHuntressAttributes(integration *Integration, dev *Device) string {
	attrs, hasAttrs := dev.ParseAttributes()
	if !hasAttrs {
		if !dev.Compliant {
			return "device is not compliant"
		}
		return ""
	}
	if integration.MatchAttributes == nil || integration.MatchAttributes.Huntress == nil {
		return ""
	}
	req := integration.MatchAttributes.Huntress
	if req.DefenderPolicyStatus != nil && *req.DefenderPolicyStatus != "" && !strings.EqualFold(attrs.DefenderPolicyStatus, *req.DefenderPolicyStatus) {
		return fmt.Sprintf("Defender policy status is %q (expected %q)", attrs.DefenderPolicyStatus, *req.DefenderPolicyStatus)
	}
	if req.DefenderStatus != nil && *req.DefenderStatus != "" && !strings.EqualFold(attrs.DefenderStatus, *req.DefenderStatus) {
		return fmt.Sprintf("Defender status is %q (expected %q)", attrs.DefenderStatus, *req.DefenderStatus)
	}
	if req.DefenderSubstatus != nil && *req.DefenderSubstatus != "" && !strings.EqualFold(attrs.DefenderSubstatus, *req.DefenderSubstatus) {
		return fmt.Sprintf("Defender substatus is %q (expected %q)", attrs.DefenderSubstatus, *req.DefenderSubstatus)
	}
	if req.FirewallStatus != nil && *req.FirewallStatus != "" && !strings.EqualFold(attrs.FirewallStatus, *req.FirewallStatus) {
		return fmt.Sprintf("firewall status is %q (expected %q)", attrs.FirewallStatus, *req.FirewallStatus)
	}
	return ""
}

func evaluateFleetDMAttributes(integration *Integration, dev *Device) string {
	attrs, hasAttrs := dev.ParseAttributes()
	if !hasAttrs {
		if !dev.Compliant {
			return "device is not compliant"
		}
		return ""
	}
	if integration.MatchAttributes == nil || integration.MatchAttributes.FleetDM == nil {
		return ""
	}
	req := integration.MatchAttributes.FleetDM
	if req.DiskEncryptionEnabled != nil && *req.DiskEncryptionEnabled && !attrs.DiskEncryptionEnabled {
		return "disk encryption is not enabled"
	}
	if req.StatusOnline != nil && *req.StatusOnline && !strings.EqualFold(attrs.Status, "online") {
		return fmt.Sprintf("host status is %q (expected online)", attrs.Status)
	}
	if req.FailingPoliciesCountMax != nil && attrs.FailingPoliciesCount > *req.FailingPoliciesCountMax {
		return fmt.Sprintf("host has %d failing policies (max %d)", attrs.FailingPoliciesCount, *req.FailingPoliciesCountMax)
	}
	if req.VulnerableSoftwareCountMax != nil && attrs.VulnerableSoftwareCount > *req.VulnerableSoftwareCountMax {
		return fmt.Sprintf("host has %d vulnerable software items (max %d)", attrs.VulnerableSoftwareCount, *req.VulnerableSoftwareCountMax)
	}
	if req.RequiredPolicies != nil && len(*req.RequiredPolicies) > 0 {
		for _, policyID := range *req.RequiredPolicies {
			if slices.Contains(attrs.FailingPolicyIDs, policyID) || !slices.Contains(attrs.PassingPolicyIDs, policyID) {
				return fmt.Sprintf("required policy %d is not passing", policyID)
			}
		}
	}
	return ""
}
