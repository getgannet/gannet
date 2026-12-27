package manager

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/status"
)

// PeerValidationNotifier notifies listeners when peers' validation states change.
type PeerValidationNotifier func(accountID string, peerIDs []string)

// Impl coordinates EDR integrations, syncing, peer bypasses, and compliance checks.
type Impl struct {
	repo               edr.Repository
	store              store.Store
	permissionsManager permissions.Manager
	vendors            VendorRegistry
	grace              *edr.GraceTracker
	tickInterval       time.Duration

	mu                       sync.RWMutex
	scheduler                *SyncScheduler
	accountManager           account.Manager
	validationChangeNotifier PeerValidationNotifier
	tokenExpiredNotifier     func(*activity.Event)
	nowFunc                  func() time.Time
	lastNonCompliant         map[edr.AccountID]map[edr.PeerID]struct{}
}

// NewManager creates an EDR manager with the default vendor API clients and background scheduler.
func NewManager(
	repo edr.Repository,
	st store.Store,
	permissionsManager permissions.Manager,
) *Impl {
	return NewManagerWithSchedulerEnabled(repo, st, permissionsManager, true)
}

// NewManagerWithSchedulerEnabled creates an EDR manager with the default vendor API clients,
// starting the local background sync scheduler only when startScheduler is true.
func NewManagerWithSchedulerEnabled(
	repo edr.Repository,
	st store.Store,
	permissionsManager permissions.Manager,
	startScheduler bool,
) *Impl {
	return NewManagerWithOptions(repo, st, permissionsManager, NewDefaultVendorRegistry(nil), defaultSchedulerTickInterval, startScheduler)
}

// NewManagerWithOptions creates an EDR manager with custom vendor clients and scheduler settings.
func NewManagerWithOptions(
	repo edr.Repository,
	st store.Store,
	permissionsManager permissions.Manager,
	vendors VendorRegistry,
	tickInterval time.Duration,
	startScheduler bool,
) *Impl {
	if vendors == nil {
		vendors = NewDefaultVendorRegistry(nil)
	}
	if tickInterval <= 0 {
		tickInterval = defaultSchedulerTickInterval
	}
	m := &Impl{
		repo:               repo,
		store:              st,
		permissionsManager: permissionsManager,
		vendors:            vendors,
		grace:              edr.NewGraceTracker(),
		tickInterval:       tickInterval,
		nowFunc:            func() time.Time { return time.Now().UTC() },
		lastNonCompliant:   make(map[edr.AccountID]map[edr.PeerID]struct{}),
	}
	if startScheduler {
		m.scheduler = NewSyncScheduler(repo, m.SyncNow, tickInterval, defaultMaxConcurrentSyncs)
	}
	return m
}

// RunScheduler runs the periodic EDR sync scheduler until ctx is cancelled,
// waiting for any in-flight syncs to finish before returning. Intended for
// externally managed execution such as an HA leased singleton worker.
func (m *Impl) RunScheduler(ctx context.Context) {
	sched := newSyncScheduler(ctx, m.repo, m.SyncNow, m.tickInterval, defaultMaxConcurrentSyncs)

	m.mu.Lock()
	m.scheduler = sched
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		if m.scheduler == sched {
			m.scheduler = nil
		}
		m.mu.Unlock()
		sched.Stop()
	}()

	sched.runLoop(sched.ctx)
}

func (m *Impl) triggerSync(accountID edr.AccountID, vendor edr.Vendor) {
	m.mu.RLock()
	sched := m.scheduler
	m.mu.RUnlock()
	if sched != nil {
		sched.TriggerSync(accountID, vendor)
	}
}

// SetAccountManager wires the account manager for audit event emission and peer updates.
func (m *Impl) SetAccountManager(am account.Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.accountManager = am
}

// SetPeerValidationChangeNotifier registers a callback invoked when peers change compliance state.
func (m *Impl) SetPeerValidationChangeNotifier(fn PeerValidationNotifier) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.validationChangeNotifier = fn
}

// SetTokenExpiredNotifier registers a callback invoked when EDR vendor credentials fail authentication.
func (m *Impl) SetTokenExpiredNotifier(fn func(*activity.Event)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokenExpiredNotifier = fn
}

// SetPeerInvalidationNotifier is retained for compatibility with integrated validator wiring.
// EDR compliance transitions enforce access via restricted network maps through
// validationChangeNotifier rather than expiring SSO logins, so compliance recovery and
// admin bypass restore connectivity without manual re-authentication.
func (m *Impl) SetPeerInvalidationNotifier(_ PeerValidationNotifier) {}

// SetNowFunc overrides the clock used for freshness and grace period checks (primarily for testing).
func (m *Impl) SetNowFunc(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.nowFunc = func() time.Time { return time.Now().UTC() }
		return
	}
	m.nowFunc = fn
}

func (m *Impl) now() time.Time {
	m.mu.RLock()
	fn := m.nowFunc
	m.mu.RUnlock()
	return fn()
}

// Stop halts the background sync scheduler cleanly and releases in-memory tracking state.
func (m *Impl) Stop() {
	m.mu.Lock()
	sched := m.scheduler
	m.scheduler = nil
	clear(m.lastNonCompliant)
	m.mu.Unlock()
	if sched != nil {
		sched.Stop()
	}
	m.grace.Clear()
}

// GetIntegration retrieves the configured EDR integration for vendor without exposing secrets.
func (m *Impl) GetIntegration(ctx context.Context, accountID, userID string, vendor edr.Vendor) (*edr.Integration, []api.Group, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Read)
	if err != nil {
		return nil, nil, err
	}
	if !vendor.Valid() {
		return nil, nil, status.Errorf(status.InvalidArgument, "unsupported EDR vendor %q", vendor)
	}

	integ, err := m.repo.GetIntegrationMeta(ctx, edr.AccountID(accountID), vendor)
	if err != nil {
		return nil, nil, err
	}
	groups, err := m.resolveAPIGroups(ctx, accountID, integ.Groups)
	if err != nil {
		return nil, nil, err
	}
	return integ, groups, nil
}

// CreateIntegration validates, persists, and starts syncing a new EDR vendor integration.
func (m *Impl) CreateIntegration(ctx context.Context, accountID, userID string, integration *edr.Integration) (*edr.Integration, []api.Group, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Create)
	if err != nil {
		return nil, nil, err
	}
	if integration == nil {
		return nil, nil, status.Errorf(status.InvalidArgument, "EDR integration payload is required")
	}

	integ := integration.Copy()
	integ.AccountID = edr.AccountID(accountID)
	integ.CreatedBy = userID

	if err := integ.Validate(); err != nil {
		return nil, nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	if err := m.validateGroupsExist(ctx, accountID, integ.Groups); err != nil {
		return nil, nil, err
	}
	if integ.Enabled {
		if err := m.ensurePeerApprovalDisabled(ctx, accountID); err != nil {
			return nil, nil, err
		}
		if err := m.ensureNoOtherActiveVendor(ctx, edr.AccountID(accountID), integ.Vendor); err != nil {
			return nil, nil, err
		}
	}

	if err := m.repo.CreateIntegration(ctx, integ); err != nil {
		return nil, nil, err
	}

	m.storeEvent(ctx, userID, fmt.Sprintf("%s:%s", accountID, integ.Vendor), accountID, activity.IntegrationCreated, integ.EventMeta())

	if integ.Enabled {
		m.triggerSync(integ.AccountID, integ.Vendor)
		m.notifyAccountPeersChanged(ctx, accountID)
	}

	groups, err := m.resolveAPIGroups(ctx, accountID, integ.Groups)
	if err != nil {
		return nil, nil, err
	}
	return integ, groups, nil
}

// UpdateIntegration updates an existing EDR integration, preserving stored secrets only when
// the target endpoint/region/tenant has not changed.
func (m *Impl) UpdateIntegration(ctx context.Context, accountID, userID string, integration *edr.Integration) (*edr.Integration, []api.Group, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Update)
	if err != nil {
		return nil, nil, err
	}
	if integration == nil {
		return nil, nil, status.Errorf(status.InvalidArgument, "EDR integration payload is required")
	}

	existing, err := m.repo.GetIntegrationMeta(ctx, edr.AccountID(accountID), integration.Vendor)
	if err != nil {
		return nil, nil, err
	}

	integ := integration.Copy()
	integ.ID = existing.ID
	integ.AccountID = edr.AccountID(accountID)
	integ.CreatedBy = existing.CreatedBy
	integ.CreatedAt = existing.CreatedAt
	integ.LastSyncedAt = existing.LastSyncedAt

	if integ.LastSyncedInterval == 0 {
		integ.LastSyncedInterval = existing.LastSyncedInterval
	}
	if integ.SyncInterval == 0 {
		integ.SyncInterval = existing.SyncInterval
	}

	// Only decrypt stored credentials when the update payload masks or omits secrets,
	// so replacing credentials recovers cleanly after an encryption key rotation.
	if integ.NeedsStoredCredentials() {
		existingWithCreds, credErr := m.repo.GetIntegration(ctx, edr.AccountID(accountID), integration.Vendor)
		if credErr != nil {
			return nil, nil, credErr
		}
		existing = existingWithCreds
	}

	if err := integ.MergeSecretsFrom(existing); err != nil {
		return nil, nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	if err := integ.Validate(); err != nil {
		return nil, nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	if err := m.validateGroupsExist(ctx, accountID, integ.Groups); err != nil {
		return nil, nil, err
	}
	if integ.Enabled {
		if err := m.ensurePeerApprovalDisabled(ctx, accountID); err != nil {
			return nil, nil, err
		}
		if err := m.ensureNoOtherActiveVendor(ctx, edr.AccountID(accountID), integ.Vendor); err != nil {
			return nil, nil, err
		}
	}

	if err := m.repo.UpdateIntegration(ctx, integ); err != nil {
		return nil, nil, err
	}

	if existing.Enabled && !integ.Enabled {
		m.grace.DeleteAccount(integ.AccountID)
		m.clearAccountComplianceCache(integ.AccountID)
	}

	m.storeEvent(ctx, userID, fmt.Sprintf("%s:%s", accountID, integ.Vendor), accountID, activity.IntegrationUpdated, integ.EventMeta())

	if integ.Enabled {
		m.triggerSync(integ.AccountID, integ.Vendor)
	}
	m.notifyAccountPeersChanged(ctx, accountID)

	groups, err := m.resolveAPIGroups(ctx, accountID, integ.Groups)
	if err != nil {
		return nil, nil, err
	}
	return integ, groups, nil
}

// DeleteIntegration removes an EDR vendor integration and its cached device records.
func (m *Impl) DeleteIntegration(ctx context.Context, accountID, userID string, vendor edr.Vendor) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Delete)
	if err != nil {
		return err
	}
	if !vendor.Valid() {
		return status.Errorf(status.InvalidArgument, "unsupported EDR vendor %q", vendor)
	}

	existing, err := m.repo.GetIntegrationMeta(ctx, edr.AccountID(accountID), vendor)
	if err != nil {
		return err
	}

	if err := m.repo.DeleteIntegration(ctx, edr.AccountID(accountID), vendor); err != nil {
		return err
	}

	hasActive, activeErr := m.HasActiveIntegration(ctx, accountID)
	if existing.Enabled || (activeErr == nil && !hasActive) {
		m.grace.DeleteAccount(edr.AccountID(accountID))
		m.clearAccountComplianceCache(edr.AccountID(accountID))
	}
	m.storeEvent(ctx, userID, fmt.Sprintf("%s:%s", accountID, vendor), accountID, activity.IntegrationDeleted, existing.EventMeta())
	if existing.Enabled {
		m.notifyAccountPeersChanged(ctx, accountID)
	}
	return nil
}

// ListBypassedPeers returns all peers currently bypassed from EDR compliance in accountID.
// When no EDR integration is active, it returns an empty slice so disabled integrations
// do not leave stale bypass indicators in the UI.
func (m *Impl) ListBypassedPeers(ctx context.Context, accountID, userID string) ([]*edr.PeerBypass, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Read)
	if err != nil {
		return nil, err
	}
	hasActive, err := m.HasActiveIntegration(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if !hasActive {
		return []*edr.PeerBypass{}, nil
	}
	return m.repo.ListPeerBypasses(ctx, edr.AccountID(accountID))
}

// BypassPeerCompliance grants an administrator bypass for a non-compliant peer.
func (m *Impl) BypassPeerCompliance(ctx context.Context, accountID, userID, peerID string) (*edr.PeerBypass, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Update)
	if err != nil {
		return nil, err
	}
	ctx, err = m.validatePermission(ctx, accountID, userID, modules.Peers, operations.Update)
	if err != nil {
		return nil, err
	}
	if peerID == "" {
		return nil, status.Errorf(status.InvalidArgument, "peer ID is required")
	}

	peerObj, peerGroupIDs, err := m.getPeerAndGroups(ctx, accountID, peerID)
	if err != nil {
		return nil, err
	}

	alreadyBypassed, err := m.repo.IsPeerBypassed(ctx, edr.AccountID(accountID), edr.PeerID(peerID))
	if err != nil {
		return nil, status.Errorf(status.Internal, "failed to check peer bypass status")
	}

	if !alreadyBypassed {
		nonCompliant, _, err := m.IsPeerNonCompliant(ctx, accountID, peerObj, peerGroupIDs)
		if err != nil {
			return nil, err
		}
		if !nonCompliant {
			return nil, status.Errorf(status.BadRequest, "peer is not in a non-compliant state")
		}
	}

	bypass := &edr.PeerBypass{
		AccountID:  edr.AccountID(accountID),
		PeerID:     edr.PeerID(peerID),
		BypassedBy: userID,
	}
	if err := m.repo.CreatePeerBypass(ctx, bypass); err != nil {
		return nil, err
	}

	m.storeEvent(ctx, userID, peerID, accountID, activity.IntegrationUpdated, map[string]any{
		"integration_type": "edr",
		"action":           "peer_bypass_created",
		"peer_id":          peerID,
	})
	m.notifyPeersValidationChanged(accountID, []string{peerID})
	return bypass, nil
}

// RevokePeerBypass removes an administrator compliance bypass for a peer.
func (m *Impl) RevokePeerBypass(ctx context.Context, accountID, userID, peerID string) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, modules.Edr, operations.Update)
	if err != nil {
		return err
	}
	ctx, err = m.validatePermission(ctx, accountID, userID, modules.Peers, operations.Update)
	if err != nil {
		return err
	}
	if peerID == "" {
		return status.Errorf(status.InvalidArgument, "peer ID is required")
	}

	if err := m.repo.DeletePeerBypass(ctx, edr.AccountID(accountID), edr.PeerID(peerID)); err != nil {
		return err
	}

	m.storeEvent(ctx, userID, peerID, accountID, activity.IntegrationUpdated, map[string]any{
		"integration_type": "edr",
		"action":           "peer_bypass_revoked",
		"peer_id":          peerID,
	})
	m.notifyPeersValidationChanged(accountID, []string{peerID})
	return nil
}

// SyncNow fetches devices from the configured vendor API, replaces the cached compliance
// records, auto-revokes bypasses for newly compliant devices, and notifies listeners if any
// peer's compliance status changed.
func (m *Impl) SyncNow(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) error {
	integ, err := m.repo.GetIntegration(ctx, accountID, vendor)
	if err != nil {
		return err
	}
	if !integ.Enabled {
		return nil
	}

	client, ok := m.vendors[vendor]
	if !ok || client == nil {
		return fmt.Errorf("no vendor client configured for %q", vendor)
	}

	devices, err := client.FetchDevices(ctx, integ)
	if err != nil {
		if isEDRAuthFailure(err) {
			m.notifyTokenExpired(accountID, vendor, err)
		}
		return fmt.Errorf("fetch %s devices: %w", vendor, err)
	}

	// Re-check persisted state after the network fetch so a mid-sync delete, disable,
	// or endpoint/tenant change never writes stale devices or reconciles outdated rules.
	current, err := m.repo.GetIntegrationMeta(ctx, accountID, vendor)
	if err != nil {
		if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
			return nil
		}
		return err
	}
	if !current.Enabled || integrationEndpointChanged(integ, current) {
		return nil
	}

	if err := m.repo.ReplaceVendorDevices(ctx, accountID, vendor, devices); err != nil {
		return fmt.Errorf("store %s devices: %w", vendor, err)
	}
	syncedAt := m.now()
	if err := m.repo.UpdateLastSyncedAt(ctx, accountID, vendor, syncedAt); err != nil {
		return err
	}

	m.reconcileAccountAfterSync(ctx, current, devices)
	return nil
}

func (m *Impl) reconcileAccountAfterSync(ctx context.Context, integ *edr.Integration, devices []*edr.Device) {
	if m.store == nil {
		return
	}
	accountID := string(integ.AccountID)
	peers, err := m.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("load peers after EDR sync: %v", err)
		return
	}
	groups, err := m.store.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("load groups after EDR sync: %v", err)
		return
	}
	bypasses, err := m.repo.ListPeerBypasses(ctx, integ.AccountID)
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("load bypasses after EDR sync: %v", err)
		return
	}

	peerGroupsMap := buildPeerGroupsMap(groups)
	bypassSet := buildBypassSet(bypasses)
	deviceIdx := edr.NewDeviceIndex(devices)
	now := m.now()

	currentNonCompliant := make(map[edr.PeerID]struct{})
	var autoClearBypasses []edr.PeerID

	for _, p := range peers {
		pid := edr.PeerID(p.ID)
		_, bypassed := bypassSet[pid]
		res := edr.EvaluatePeer(integ, peerToIdentity(p), peerGroupsMap[pid], deviceIdx, bypassed, m.grace, now)
		if res.NaturallyCompliant && bypassed {
			autoClearBypasses = append(autoClearBypasses, pid)
		}
		if !res.Compliant {
			currentNonCompliant[pid] = struct{}{}
		}
	}

	if len(autoClearBypasses) > 0 {
		if err := m.repo.DeletePeerBypasses(ctx, integ.AccountID, autoClearBypasses); err != nil {
			log.WithContext(ctx).WithField("account_id", accountID).Errorf("clear naturally compliant peer bypasses: %v", err)
		}
	}

	// Notify peers whose compliance changed so restricted/full network maps are pushed
	// without expiring SSO logins, allowing automatic recovery and admin bypass to work
	// immediately without requiring manual re-authentication.
	changedIDs, _ := m.diffNonCompliantSet(integ.AccountID, currentNonCompliant)
	if len(changedIDs) > 0 {
		m.notifyPeersValidationChanged(accountID, changedIDs)
	}
}

func (m *Impl) diffNonCompliantSet(accountID edr.AccountID, current map[edr.PeerID]struct{}) (changed, newlyInvalid []string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	prev, hadPrev := m.lastNonCompliant[accountID]
	m.lastNonCompliant[accountID] = current

	if !hadPrev {
		// First sync after startup/creation: notify all currently non-compliant peers so their maps update.
		for pid := range current {
			id := string(pid)
			changed = append(changed, id)
		}
		return changed, nil
	}

	for pid := range current {
		if _, wasInvalid := prev[pid]; !wasInvalid {
			id := string(pid)
			changed = append(changed, id)
			newlyInvalid = append(newlyInvalid, id)
		}
	}
	for pid := range prev {
		if _, stillInvalid := current[pid]; !stillInvalid {
			changed = append(changed, string(pid))
		}
	}
	return changed, newlyInvalid
}

func (m *Impl) clearAccountComplianceCache(accountID edr.AccountID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.lastNonCompliant, accountID)
}

func isEDRAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "status 401") ||
		strings.Contains(msg, "status 403") ||
		strings.Contains(msg, "invalid_client") ||
		strings.Contains(msg, "invalid_grant") ||
		strings.Contains(msg, "unauthorized")
}

func (m *Impl) notifyTokenExpired(accountID edr.AccountID, vendor edr.Vendor, fetchErr error) {
	m.mu.RLock()
	hook := m.tokenExpiredNotifier
	m.mu.RUnlock()
	if hook == nil {
		return
	}
	hook(&activity.Event{
		Timestamp:   m.now().UTC(),
		AccountID:   string(accountID),
		InitiatorID: activity.SystemInitiator,
		TargetID:    fmt.Sprintf("%s:%s", accountID, vendor),
		Meta: map[string]any{
			notifications.MetaKeyNotificationEvent: string(notifications.EventEdrSyncTokenExpire),
			"vendor":                               string(vendor),
			"error":                                fetchErr.Error(),
		},
	})
}

// DeleteAccountData removes all EDR integrations, synced devices, bypasses, and in-memory state
// owned by accountID.
func (m *Impl) DeleteAccountData(ctx context.Context, accountID string) error {
	accID := edr.AccountID(accountID)
	m.grace.DeleteAccount(accID)
	m.clearAccountComplianceCache(accID)
	return m.repo.DeleteByAccount(ctx, accID)
}

// HasActiveIntegration reports whether accountID currently has an enabled EDR integration.
func (m *Impl) HasActiveIntegration(ctx context.Context, accountID string) (bool, error) {
	integ, err := m.repo.GetActiveIntegrationMeta(ctx, edr.AccountID(accountID))
	if errors.Is(err, edr.ErrNoActiveIntegration) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return integ != nil && integ.Enabled, nil
}

// IsPeerNonCompliant evaluates a single peer against the account's active EDR integration.
func (m *Impl) IsPeerNonCompliant(ctx context.Context, accountID string, peer *nbpeer.Peer, peerGroups []string) (bool, string, error) {
	if peer == nil || peer.ProxyMeta.Embedded || isTemporaryBrowserPeer(peer) {
		return false, "", nil
	}
	integ, err := m.repo.GetActiveIntegrationMeta(ctx, edr.AccountID(accountID))
	if errors.Is(err, edr.ErrNoActiveIntegration) {
		return false, "", nil
	}
	if err != nil {
		return true, "EDR compliance check unavailable", err
	}
	if integ == nil || !integ.Enabled {
		return false, "", nil
	}

	groupIDs := toGroupIDs(peerGroups)
	if !edr.PeerInTargetGroups(integ, groupIDs) {
		return false, "", nil
	}

	devices, err := m.repo.ListDevices(ctx, integ.AccountID, integ.Vendor)
	if err != nil {
		return true, "EDR compliance check unavailable", err
	}
	bypassed, err := m.repo.IsPeerBypassed(ctx, integ.AccountID, edr.PeerID(peer.ID))
	if err != nil {
		return true, "EDR compliance check unavailable", err
	}

	res := edr.EvaluatePeer(integ, peerToIdentity(peer), groupIDs, edr.NewDeviceIndex(devices), bypassed, m.grace, m.now())
	if !res.Compliant {
		return true, res.Reason, nil
	}
	return false, "", nil
}

// EvaluateAccountPeers evaluates all peers in an account against its active EDR integration
// and returns a map of non-compliant peerID -> disapproval reason.
func (m *Impl) EvaluateAccountPeers(ctx context.Context, accountID string, groups []*nmdata.Group, peers []*nmdata.Peer) (map[string]string, error) {
	invalid := make(map[string]string)
	integ, err := m.repo.GetActiveIntegrationMeta(ctx, edr.AccountID(accountID))
	if errors.Is(err, edr.ErrNoActiveIntegration) {
		return invalid, nil
	}
	if err != nil {
		return nil, err
	}
	if integ == nil || !integ.Enabled {
		return invalid, nil
	}

	devices, err := m.repo.ListDevices(ctx, integ.AccountID, integ.Vendor)
	if err != nil {
		return nil, err
	}
	bypasses, err := m.repo.ListPeerBypasses(ctx, integ.AccountID)
	if err != nil {
		return nil, err
	}

	peerIdentities, err := m.loadPeerIdentities(ctx, accountID)
	if err != nil {
		return nil, err
	}

	peerGroupsMap := buildNMDataPeerGroupsMap(groups)
	bypassSet := buildBypassSet(bypasses)
	deviceIdx := edr.NewDeviceIndex(devices)
	now := m.now()

	for _, p := range peers {
		if p == nil || p.ProxyMeta.Embedded {
			continue
		}
		pid := edr.PeerID(p.ID)
		ident, ok := peerIdentities[pid]
		if !ok {
			ident = edr.PeerIdentity{ID: pid, Embedded: p.ProxyMeta.Embedded}
		}
		_, bypassed := bypassSet[pid]
		res := edr.EvaluatePeer(integ, ident, peerGroupsMap[pid], deviceIdx, bypassed, m.grace, now)
		if !res.Compliant {
			invalid[p.ID] = res.Reason
		}
	}

	return invalid, nil
}

// GetInvalidPeers returns a map of EDR-non-compliant peerID -> disapproval reason for accountID.
func (m *Impl) GetInvalidPeers(ctx context.Context, accountID string) (map[string]string, error) {
	invalid := make(map[string]string)
	integ, err := m.repo.GetActiveIntegrationMeta(ctx, edr.AccountID(accountID))
	if errors.Is(err, edr.ErrNoActiveIntegration) {
		return invalid, nil
	}
	if err != nil {
		return nil, err
	}
	if integ == nil || !integ.Enabled {
		return invalid, nil
	}
	if m.store == nil {
		return invalid, nil
	}

	peers, err := m.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		return nil, err
	}
	groups, err := m.store.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}
	devices, err := m.repo.ListDevices(ctx, integ.AccountID, integ.Vendor)
	if err != nil {
		return nil, err
	}
	bypasses, err := m.repo.ListPeerBypasses(ctx, integ.AccountID)
	if err != nil {
		return nil, err
	}

	peerGroupsMap := buildPeerGroupsMap(groups)
	bypassSet := buildBypassSet(bypasses)
	deviceIdx := edr.NewDeviceIndex(devices)
	now := m.now()

	for _, p := range peers {
		if p == nil || p.ProxyMeta.Embedded || isTemporaryBrowserPeer(p) {
			continue
		}
		pid := edr.PeerID(p.ID)
		_, bypassed := bypassSet[pid]
		res := edr.EvaluatePeer(integ, peerToIdentity(p), peerGroupsMap[pid], deviceIdx, bypassed, m.grace, now)
		if !res.Compliant {
			invalid[p.ID] = res.Reason
		}
	}

	return invalid, nil
}

// PeerDeleted cleans up any compliance bypass and grace state for a deleted peer.
func (m *Impl) PeerDeleted(ctx context.Context, accountID, peerID string) error {
	accID := edr.AccountID(accountID)
	pid := edr.PeerID(peerID)
	m.grace.DeletePeer(accID, pid)

	m.mu.Lock()
	if prev, ok := m.lastNonCompliant[accID]; ok {
		delete(prev, pid)
	}
	m.mu.Unlock()

	return m.repo.DeletePeerBypasses(ctx, accID, []edr.PeerID{pid})
}

func (m *Impl) validatePermission(ctx context.Context, accountID, userID string, mod modules.Module, op operations.Operation) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	allowed, ctx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, mod, op)
	if err != nil {
		return ctx, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return ctx, status.NewPermissionDeniedError()
	}
	return ctx, nil
}

func (m *Impl) validateGroupsExist(ctx context.Context, accountID string, groupIDs []edr.GroupID) error {
	if m.store == nil {
		return nil
	}
	for _, gid := range groupIDs {
		if _, err := m.store.GetGroupByID(ctx, store.LockingStrengthNone, accountID, string(gid)); err != nil {
			if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
				return status.Errorf(status.InvalidArgument, "group %s not found", gid)
			}
			return err
		}
	}
	return nil
}

func (m *Impl) ensurePeerApprovalDisabled(ctx context.Context, accountID string) error {
	if m.store == nil {
		return nil
	}
	settings, err := m.store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return status.Errorf(status.Internal, "failed to check account settings")
	}
	if settings != nil && settings.Extra != nil && settings.Extra.PeerApprovalEnabled {
		return status.Errorf(status.InvalidArgument, "cannot enable EDR integration while peer approval is enabled; disable peer approval first")
	}
	return nil
}

func integrationEndpointChanged(before, after *edr.Integration) bool {
	if before == nil || after == nil {
		return true
	}
	return before.APIURL != after.APIURL ||
		before.CloudID != after.CloudID ||
		before.TenantID != after.TenantID ||
		before.ClientID != after.ClientID
}

func (m *Impl) ensureNoOtherActiveVendor(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) error {
	active, err := m.repo.GetActiveIntegrationMeta(ctx, accountID)
	if errors.Is(err, edr.ErrNoActiveIntegration) {
		return nil
	}
	if err != nil {
		return err
	}
	if active != nil && active.Vendor != vendor {
		return status.Errorf(status.InvalidArgument, "another EDR integration (%s) is already enabled; disable it first", active.Vendor.DisplayName())
	}
	return nil
}

func (m *Impl) resolveAPIGroups(ctx context.Context, accountID string, groupIDs []edr.GroupID) ([]api.Group, error) {
	result := make([]api.Group, 0, len(groupIDs))
	if len(groupIDs) == 0 {
		return result, nil
	}
	if m.store == nil {
		for _, gid := range groupIDs {
			result = append(result, api.Group{
				Id:        string(gid),
				Peers:     []api.PeerMinimum{},
				Resources: []api.Resource{},
			})
		}
		return result, nil
	}

	allGroups, err := m.store.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, status.Errorf(status.Internal, "failed to load groups")
	}
	byID := make(map[edr.GroupID]*types.Group, len(allGroups))
	for _, g := range allGroups {
		byID[edr.GroupID(g.ID)] = g
	}

	for _, gid := range groupIDs {
		g, ok := byID[gid]
		if !ok {
			continue
		}
		var issued *api.GroupIssued
		if g.Issued != "" {
			v := api.GroupIssued(g.Issued)
			issued = &v
		}
		result = append(result, api.Group{
			Id:             g.ID,
			Name:           g.Name,
			Issued:         issued,
			Peers:          []api.PeerMinimum{},
			PeersCount:     len(g.Peers),
			Resources:      []api.Resource{},
			ResourcesCount: len(g.Resources),
		})
	}
	return result, nil
}

func (m *Impl) getPeerAndGroups(ctx context.Context, accountID, peerID string) (*nbpeer.Peer, []string, error) {
	if m.store == nil {
		return nil, nil, status.Errorf(status.Internal, "store is not configured")
	}
	peerObj, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, nil, err
	}
	groups, err := m.store.GetPeerGroups(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, nil, err
	}
	groupIDs := make([]string, 0, len(groups))
	for _, g := range groups {
		groupIDs = append(groupIDs, g.ID)
	}
	return peerObj, groupIDs, nil
}

func (m *Impl) loadPeerIdentities(ctx context.Context, accountID string) (map[edr.PeerID]edr.PeerIdentity, error) {
	result := make(map[edr.PeerID]edr.PeerIdentity)
	if m.store == nil {
		return result, nil
	}
	peers, err := m.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		return nil, err
	}
	for _, p := range peers {
		if p == nil {
			continue
		}
		result[edr.PeerID(p.ID)] = peerToIdentity(p)
	}
	return result, nil
}

func (m *Impl) storeEvent(ctx context.Context, initiatorID, targetID, accountID string, activityCode activity.Activity, meta map[string]any) {
	m.mu.RLock()
	am := m.accountManager
	m.mu.RUnlock()
	if am != nil {
		am.StoreEvent(ctx, initiatorID, targetID, accountID, activityCode, meta)
	}
}

func (m *Impl) notifyAccountPeersChanged(ctx context.Context, accountID string) {
	m.mu.RLock()
	am := m.accountManager
	m.mu.RUnlock()
	if am != nil {
		am.UpdateAccountPeers(ctx, accountID, types.UpdateReason{
			Resource:  types.UpdateResourcePeer,
			Operation: types.UpdateOperationUpdate,
		})
	}
}

func (m *Impl) notifyPeersValidationChanged(accountID string, peerIDs []string) {
	if len(peerIDs) == 0 {
		return
	}
	m.mu.RLock()
	fn := m.validationChangeNotifier
	m.mu.RUnlock()
	if fn != nil {
		fn(accountID, slices.Clone(peerIDs))
	}
}

func isTemporaryBrowserPeer(p *nbpeer.Peer) bool {
	return p != nil && p.Ephemeral && p.Meta.GoOS == "js" && p.Meta.KernelVersion == "wasm"
}

func peerToIdentity(p *nbpeer.Peer) edr.PeerIdentity {
	return edr.PeerIdentity{
		ID:               edr.PeerID(p.ID),
		SerialNumber:     p.Meta.SystemSerialNumber,
		HardwareUUID:     p.Meta.SystemHardwareUUID,
		CreatedAt:        p.CreatedAt,
		Embedded:         p.ProxyMeta.Embedded,
		TemporaryBrowser: isTemporaryBrowserPeer(p),
	}
}

func toGroupIDs(ids []string) []edr.GroupID {
	out := make([]edr.GroupID, 0, len(ids))
	for _, id := range ids {
		out = append(out, edr.GroupID(id))
	}
	return out
}

func buildPeerGroupsMap(groups []*types.Group) map[edr.PeerID][]edr.GroupID {
	out := make(map[edr.PeerID][]edr.GroupID)
	for _, g := range groups {
		gid := edr.GroupID(g.ID)
		for _, pid := range g.Peers {
			out[edr.PeerID(pid)] = append(out[edr.PeerID(pid)], gid)
		}
	}
	return out
}

func buildNMDataPeerGroupsMap(groups []*nmdata.Group) map[edr.PeerID][]edr.GroupID {
	out := make(map[edr.PeerID][]edr.GroupID)
	for _, g := range groups {
		gid := edr.GroupID(g.ID)
		for _, pid := range g.Peers {
			out[edr.PeerID(pid)] = append(out[edr.PeerID(pid)], gid)
		}
	}
	return out
}

func buildBypassSet(bypasses []*edr.PeerBypass) map[edr.PeerID]struct{} {
	out := make(map[edr.PeerID]struct{}, len(bypasses))
	for _, b := range bypasses {
		out[b.PeerID] = struct{}{}
	}
	return out
}
