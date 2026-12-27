package manager

import (
	"context"
	"crypto/subtle"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/integration_reference"
	"github.com/netbirdio/netbird/shared/management/status"
)

type syncStats struct {
	usersSynced    int
	usersOffboard  int
	groupsSynced   int
	groupsRemoved  int
	ownersSkipped  int
	groupsRetained int
}

func (m *managerImpl) syncIntegration(
	ctx context.Context,
	accountID string,
	id idppull.IntegrationID,
	provider idppull.Provider,
	nonBlocking bool,
) error {
	sem := m.getIntegrationSem(accountID, id)
	if nonBlocking {
		select {
		case sem <- struct{}{}:
		default:
			return nil
		}
	} else {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		case <-m.rootCtx.Done():
			return status.Errorf(status.Internal, "IdP sync manager is shutting down")
		}
	}
	defer func() { <-sem }()

	accountCtx := m.getAccountContext(accountID)
	if accountCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted or sync manager stopped")
	}

	syncCtx, cancel := context.WithTimeout(ctx, m.syncTimeout)
	defer cancel()

	// Tie syncCtx to account deletion and manager shutdown without leaking goroutines.
	stopAccountWatch := context.AfterFunc(accountCtx, cancel)
	defer stopAccountWatch()

	snap, err := m.repo.GetIntegrationWithCredential(syncCtx, accountID, id, provider)
	if err != nil {
		return err
	}
	if !snap.Enabled {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "integration is disabled")
	}

	remoteSnap, fetchErr := m.fetchRemoteDirectory(syncCtx, snap)
	if fetchErr != nil {
		return m.handleSyncFetchError(syncCtx, accountCtx, snap, fetchErr, nonBlocking)
	}

	if accountCtx.Err() != nil || m.rootCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted during synchronization")
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	if accountCtx.Err() != nil || m.rootCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted during synchronization")
	}

	fresh, err := m.repo.GetIntegrationWithCredential(syncCtx, accountID, id, provider)
	if err != nil {
		// Integration was deleted while remote fetch was in flight.
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "integration was removed during synchronization")
	}
	if !fresh.Enabled {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "integration was disabled during synchronization")
	}
	if !sameSyncSnapshot(snap, fresh) {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "integration configuration changed during synchronization")
	}

	stats, err := m.reconcileSnapshot(syncCtx, fresh, remoteSnap)
	if accountCtx.Err() != nil || m.rootCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted or sync manager stopped during synchronization")
	}
	if err != nil {
		m.recordFailureBackoff(fresh.AccountID, fresh.ID, fresh.SyncInterval)
		sanitized := idppull.SanitizeError(err)
		m.recordSyncLog(syncCtx, fresh, idppull.LogLevelError, fmt.Sprintf("synchronization failed: %s", sanitized), false)
		return status.Errorf(status.Internal, "synchronization failed: %s", sanitized)
	}

	m.clearBackoff(fresh.ID)
	msg := fmt.Sprintf(
		"synchronized %d users (%d offboarded) and %d groups (%d removed)",
		stats.usersSynced, stats.usersOffboard, stats.groupsSynced, stats.groupsRemoved,
	)
	m.recordSyncLog(syncCtx, fresh, idppull.LogLevelInfo, msg, true)
	return nil
}

func (m *managerImpl) fetchRemoteDirectory(ctx context.Context, integration *idppull.Integration) (*idppull.RemoteDirectorySnapshot, error) {
	switch integration.Provider {
	case idppull.ProviderGoogle:
		return m.fetcher.FetchGoogle(ctx, idppull.GoogleFetchConfig{
			CustomerID:        integration.CustomerID,
			ServiceAccountKey: integration.Credential,
			GroupPrefixes:     append([]string(nil), integration.GroupPrefixes...),
			UserGroupPrefixes: append([]string(nil), integration.UserGroupPrefixes...),
		})
	case idppull.ProviderAzure:
		return m.fetcher.FetchAzure(ctx, idppull.AzureFetchConfig{
			TenantID:          integration.TenantID,
			ClientID:          integration.ClientID,
			ClientSecret:      integration.Credential,
			Host:              integration.Host,
			GroupPrefixes:     append([]string(nil), integration.GroupPrefixes...),
			UserGroupPrefixes: append([]string(nil), integration.UserGroupPrefixes...),
		})
	default:
		return nil, fmt.Errorf("unsupported provider %q", integration.Provider)
	}
}

func (m *managerImpl) handleSyncFetchError(ctx, accountCtx context.Context, snap *idppull.Integration, fetchErr error, nonBlocking bool) error {
	// Return before touching per-account locks or storage if the account is deleting or shutting down.
	if accountCtx.Err() != nil || m.rootCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted or sync manager stopped during synchronization")
	}

	unlock := m.lockAccount(snap.AccountID)
	defer unlock()

	if accountCtx.Err() != nil || m.rootCtx.Err() != nil {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "account was deleted or sync manager stopped during synchronization")
	}

	checkCtx := ctx
	if checkCtx.Err() != nil {
		checkCtx = accountCtx
	}
	fresh, err := m.repo.GetIntegrationWithCredential(checkCtx, snap.AccountID, snap.ID, snap.Provider)
	if err != nil || !fresh.Enabled || !sameSyncSnapshot(snap, fresh) {
		if nonBlocking {
			return nil
		}
		return status.Errorf(status.PreconditionFailed, "integration changed or was removed during synchronization")
	}

	m.recordFailureBackoff(fresh.AccountID, fresh.ID, fresh.SyncInterval)
	sanitized := idppull.SanitizeError(fetchErr)
	m.recordSyncLog(checkCtx, fresh, idppull.LogLevelError, fmt.Sprintf("synchronization failed: %s", sanitized), false)
	if isIdPAuthFailure(fetchErr) {
		m.notifyTokenExpired(fresh, sanitized)
	}
	return status.Errorf(status.Internal, "synchronization failed: %s", sanitized)
}

func isIdPAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "status 401") ||
		strings.Contains(msg, "status 403") ||
		strings.Contains(msg, "invalid_grant") ||
		strings.Contains(msg, "invalid_client") ||
		strings.Contains(msg, "unauthorized")
}

func (m *managerImpl) notifyTokenExpired(integ *idppull.Integration, sanitizedErr string) {
	m.mu.Lock()
	hook := m.tokenExpiredHook
	m.mu.Unlock()
	if hook == nil || integ == nil {
		return
	}
	hook(&activity.Event{
		Timestamp:   m.now().UTC(),
		AccountID:   integ.AccountID,
		InitiatorID: activity.SystemInitiator,
		TargetID:    strconv.FormatInt(int64(integ.ID), 10),
		Meta: map[string]any{
			notifications.MetaKeyNotificationEvent: string(notifications.EventIdpSyncTokenExpire),
			"provider":                             string(integ.Provider),
			"integration_id":                       int64(integ.ID),
			"error":                                sanitizedErr,
		},
	})
}

func sameSyncSnapshot(a, b *idppull.Integration) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Provider != b.Provider ||
		a.CustomerID != b.CustomerID ||
		a.TenantID != b.TenantID ||
		a.ClientID != b.ClientID ||
		a.Host != b.Host ||
		a.ConnectorID != b.ConnectorID {
		return false
	}
	if !slices.Equal(a.GroupPrefixes, b.GroupPrefixes) || !slices.Equal(a.UserGroupPrefixes, b.UserGroupPrefixes) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a.Credential), []byte(b.Credential)) == 1
}

type groupReconcileResult struct {
	groupIDByExtID  map[string]string
	managedGroupIDs map[string]struct{}
	removedGroups   []removedGroupEntry
	syncedCount     int
}

type removedGroupEntry struct {
	groupID     string
	displayName string
}

func (m *managerImpl) reconcileSnapshot(
	ctx context.Context,
	integration *idppull.Integration,
	snapshot *idppull.RemoteDirectorySnapshot,
) (syncStats, error) {
	var stats syncStats
	if snapshot == nil {
		snapshot = &idppull.RemoteDirectorySnapshot{}
	}

	ref := integration_reference.IntegrationReference{
		ID:              int(integration.ID),
		IntegrationType: integration.IntegrationRefType(),
	}

	groupRes, err := m.reconcileGroups(ctx, integration, snapshot.Groups, ref)
	if err != nil {
		return stats, err
	}
	stats.groupsSynced = groupRes.syncedCount
	stats.groupsRemoved = len(groupRes.removedGroups)

	userStats, err := m.reconcileUsers(ctx, integration, snapshot, groupRes, ref)
	if err != nil {
		return stats, err
	}
	stats.usersSynced = userStats.usersSynced
	stats.usersOffboard = userStats.usersOffboard
	stats.ownersSkipped = userStats.ownersSkipped

	for _, removed := range groupRes.removedGroups {
		if kept := m.deleteGannetGroupBestEffort(ctx, integration, removed.groupID, removed.displayName, ref); kept {
			stats.groupsRetained++
		}
	}

	return stats, nil
}

func (m *managerImpl) reconcileGroups(
	ctx context.Context,
	integration *idppull.Integration,
	remoteGroups []idppull.RemoteGroup,
	ref integration_reference.IntegrationReference,
) (*groupReconcileResult, error) {
	existingMappings, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, err
	}
	mappingsByExtID := make(map[string]*idppull.GroupMapping, len(existingMappings))
	for _, mapping := range existingMappings {
		mappingsByExtID[mapping.ExternalID] = mapping
	}

	res := &groupReconcileResult{
		groupIDByExtID:  make(map[string]string),
		managedGroupIDs: make(map[string]struct{}),
	}

	seenMatchedExtIDs := make(map[string]struct{})
	now := m.now().UTC()

	for _, rg := range remoteGroups {
		extID := strings.TrimSpace(rg.ExternalID)
		name := strings.TrimSpace(rg.Name)
		if extID == "" || name == "" {
			continue
		}
		if strings.EqualFold(name, types.GroupAllName) {
			continue
		}
		if !integration.MatchesGroupPrefix(name) {
			continue
		}
		if _, dup := seenMatchedExtIDs[extID]; dup {
			continue
		}
		seenMatchedExtIDs[extID] = struct{}{}

		mapping, exists := mappingsByExtID[extID]
		if exists {
			groupID, err := m.ensureMappedGroup(ctx, integration, mapping, name, ref)
			if err != nil {
				return nil, err
			}
			res.groupIDByExtID[extID] = groupID
			res.managedGroupIDs[groupID] = struct{}{}
			if mapping.GroupID != groupID || mapping.DisplayName != name {
				mapping.GroupID = groupID
				mapping.DisplayName = name
				mapping.UpdatedAt = now
				if err := m.repo.UpdateGroupMapping(ctx, mapping); err != nil {
					return nil, err
				}
			}
			res.syncedCount++
			continue
		}

		gannetGroup := &types.Group{
			ID:                   xid.New().String(),
			Name:                 name,
			Issued:               types.GroupIssuedIntegration,
			IntegrationReference: ref,
		}
		if err := m.accountManager.CreateGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup); err != nil {
			return nil, fmt.Errorf("create group %q: %w", name, err)
		}

		newMapping := &idppull.GroupMapping{
			ID:            xid.New().String(),
			IntegrationID: integration.ID,
			AccountID:     integration.AccountID,
			ExternalID:    extID,
			GroupID:       gannetGroup.ID,
			DisplayName:   name,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := m.repo.CreateGroupMapping(ctx, newMapping); err != nil {
			_ = m.accountManager.DeleteGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup.ID)
			return nil, err
		}

		mappingsByExtID[extID] = newMapping
		res.groupIDByExtID[extID] = gannetGroup.ID
		res.managedGroupIDs[gannetGroup.ID] = struct{}{}
		res.syncedCount++
	}

	for _, mapping := range existingMappings {
		if _, kept := seenMatchedExtIDs[mapping.ExternalID]; kept {
			continue
		}
		if err := m.repo.DeleteGroupMapping(ctx, integration.AccountID, integration.ID, mapping.ID); err != nil {
			return nil, err
		}
		if mapping.GroupID != "" {
			res.managedGroupIDs[mapping.GroupID] = struct{}{}
			res.removedGroups = append(res.removedGroups, removedGroupEntry{
				groupID:     mapping.GroupID,
				displayName: mapping.DisplayName,
			})
		}
	}

	return res, nil
}

func (m *managerImpl) ensureMappedGroup(
	ctx context.Context,
	integration *idppull.Integration,
	mapping *idppull.GroupMapping,
	desiredName string,
	ref integration_reference.IntegrationReference,
) (string, error) {
	existing, err := m.store.GetGroupByID(ctx, store.LockingStrengthNone, integration.AccountID, mapping.GroupID)
	if isNotFoundError(err) {
		gannetGroup := &types.Group{
			ID:                   xid.New().String(),
			Name:                 desiredName,
			Issued:               types.GroupIssuedIntegration,
			IntegrationReference: ref,
		}
		if createErr := m.accountManager.CreateGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup); createErr != nil {
			return "", fmt.Errorf("recreate group %q: %w", desiredName, createErr)
		}
		return gannetGroup.ID, nil
	}
	if err != nil {
		return "", err
	}

	if existing.Name != desiredName {
		updated := existing.Copy()
		updated.Name = desiredName
		if err := m.accountManager.UpdateGroup(ctx, integration.AccountID, activity.SystemInitiator, updated); err != nil {
			return "", fmt.Errorf("rename group %q: %w", desiredName, err)
		}
	}
	return existing.ID, nil
}

func (m *managerImpl) reconcileUsers(
	ctx context.Context,
	integration *idppull.Integration,
	snapshot *idppull.RemoteDirectorySnapshot,
	groupRes *groupReconcileResult,
	ref integration_reference.IntegrationReference,
) (syncStats, error) {
	var stats syncStats

	// Index memberships: remoteUserExtID -> qualifying + synced Gannet group IDs.
	userQualifies := make(map[string]bool)
	userDesiredGroups := make(map[string][]string)

	for _, rg := range snapshot.Groups {
		extGroupID := strings.TrimSpace(rg.ExternalID)
		groupName := strings.TrimSpace(rg.Name)
		if extGroupID == "" || groupName == "" {
			continue
		}
		qualifiesGroup := len(integration.UserGroupPrefixes) > 0 && integration.MatchesUserGroupPrefix(groupName)
		syncedGroupID := groupRes.groupIDByExtID[extGroupID]

		for _, memberExtID := range rg.MemberExternalIDs {
			memberExtID = strings.TrimSpace(memberExtID)
			if memberExtID == "" {
				continue
			}
			if qualifiesGroup {
				userQualifies[memberExtID] = true
			}
			if syncedGroupID != "" {
				userDesiredGroups[memberExtID] = append(userDesiredGroups[memberExtID], syncedGroupID)
			}
		}
	}

	existingMappings, err := m.repo.ListUserMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return stats, err
	}
	mappingsByExtID := make(map[string]*idppull.UserMapping, len(existingMappings))
	for _, mapping := range existingMappings {
		mappingsByExtID[mapping.ExternalID] = mapping
	}

	accountUsers, err := m.store.GetAccountUsers(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return stats, err
	}
	usersByID := make(map[string]*types.User, len(accountUsers))
	usersByEmail := make(map[string]*types.User, len(accountUsers))
	for _, u := range accountUsers {
		usersByID[u.Id] = u
		if !u.IsServiceUser && strings.TrimSpace(u.Email) != "" {
			usersByEmail[strings.ToLower(strings.TrimSpace(u.Email))] = u
		}
	}

	type pendingUserMappingOp struct {
		create  bool
		mapping *idppull.UserMapping
	}

	activeMappedExtIDs := make(map[string]struct{})
	activeUserIDs := make(map[string]struct{})
	pendingUpserts := make([]*types.User, 0)
	pendingMappingOps := make([]pendingUserMappingOp, 0)
	now := m.now().UTC()

	for _, ru := range snapshot.Users {
		extID := strings.TrimSpace(ru.ExternalID)
		email := strings.TrimSpace(ru.Email)
		if extID == "" || email == "" {
			continue
		}
		name := strings.TrimSpace(ru.Name)
		if name == "" {
			name = email
		}

		qualifies := len(integration.UserGroupPrefixes) == 0 || userQualifies[extID]
		if !qualifies {
			continue
		}
		if _, dup := activeMappedExtIDs[extID]; dup {
			continue
		}

		mapping := mappingsByExtID[extID]
		targetUserID, existingUser, skipProtected, err := m.resolveTargetUser(ctx, integration, mapping, extID, email, usersByID, usersByEmail, activeUserIDs)
		if err != nil {
			return stats, err
		}
		if skipProtected {
			if existingUser != nil && existingUser.Role == types.UserRoleOwner {
				if relErr := m.releaseDanglingOwnerOwnership(ctx, integration, existingUser, ref); relErr != nil {
					return stats, relErr
				}
			}
			stats.ownersSkipped++
			continue
		}

		activeMappedExtIDs[extID] = struct{}{}
		activeUserIDs[targetUserID] = struct{}{}

		preservedGroups := make([]string, 0)
		role := types.UserRoleUser
		if existingUser != nil {
			role = existingUser.Role
			for _, gid := range existingUser.AutoGroups {
				if _, isManaged := groupRes.managedGroupIDs[gid]; !isManaged {
					preservedGroups = append(preservedGroups, gid)
				}
			}
		}

		desiredGroups := dedupeStrings(userDesiredGroups[extID])
		blocked := !ru.Active
		finalAutoGroups := unionStrings(preservedGroups, desiredGroups)
		if blocked {
			finalAutoGroups = dedupeStrings(preservedGroups)
		}

		userUpdate := &types.User{
			Id:                   targetUserID,
			AccountID:            integration.AccountID,
			Role:                 role,
			Blocked:              blocked,
			AutoGroups:           finalAutoGroups,
			Issued:               types.UserIssuedIntegration,
			IntegrationReference: ref,
			Email:                email,
			Name:                 name,
		}

		if userNeedsUpdate(existingUser, userUpdate) {
			pendingUpserts = append(pendingUpserts, userUpdate)
		}

		if existingUser != nil {
			oldEmailKey := strings.ToLower(strings.TrimSpace(existingUser.Email))
			newEmailKey := strings.ToLower(email)
			if oldEmailKey != "" && oldEmailKey != newEmailKey {
				if indexed := usersByEmail[oldEmailKey]; indexed != nil && indexed.Id == targetUserID {
					delete(usersByEmail, oldEmailKey)
				}
			}
		}
		usersByID[targetUserID] = userUpdate
		usersByEmail[strings.ToLower(email)] = userUpdate

		if mapping == nil {
			newMapping := &idppull.UserMapping{
				ID:            xid.New().String(),
				IntegrationID: integration.ID,
				AccountID:     integration.AccountID,
				ExternalID:    extID,
				UserID:        targetUserID,
				Email:         email,
				Name:          name,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			pendingMappingOps = append(pendingMappingOps, pendingUserMappingOp{create: true, mapping: newMapping})
			mappingsByExtID[extID] = newMapping
		} else if mapping.UserID != targetUserID || mapping.Email != email || mapping.Name != name {
			mapping.UserID = targetUserID
			mapping.Email = email
			mapping.Name = name
			mapping.UpdatedAt = now
			pendingMappingOps = append(pendingMappingOps, pendingUserMappingOp{create: false, mapping: mapping})
		}
		stats.usersSynced++
	}

	if len(pendingUpserts) > 0 {
		if _, err := m.accountManager.SaveOrAddUsers(ctx, integration.AccountID, activity.SystemInitiator, pendingUpserts, true); err != nil {
			return stats, fmt.Errorf("sync users: %w", err)
		}
	}

	for _, op := range pendingMappingOps {
		if op.create {
			if err := m.repo.CreateUserMapping(ctx, op.mapping); err != nil {
				return stats, err
			}
			continue
		}
		if err := m.repo.UpdateUserMapping(ctx, op.mapping); err != nil {
			return stats, err
		}
	}

	// Offboard users previously synced by this integration that are no longer present or no longer qualify.
	pendingOffboards := make([]*types.User, 0)
	pendingDeleteMappings := make([]*idppull.UserMapping, 0)
	for _, mapping := range existingMappings {
		if _, kept := activeMappedExtIDs[mapping.ExternalID]; kept {
			continue
		}
		if _, stillActive := activeUserIDs[mapping.UserID]; stillActive {
			// User was re-linked under a new external ID in this snapshot; drop only the stale mapping.
			if err := m.repo.DeleteUserMapping(ctx, integration.AccountID, integration.ID, mapping.ID); err != nil {
				return stats, err
			}
			continue
		}
		offboardUpdate, err := m.prepareOffboardMappedUser(ctx, integration, mapping, usersByID[mapping.UserID], groupRes.managedGroupIDs, ref)
		if err != nil {
			return stats, err
		}
		if offboardUpdate != nil {
			pendingOffboards = append(pendingOffboards, offboardUpdate)
		}
		pendingDeleteMappings = append(pendingDeleteMappings, mapping)
	}

	if len(pendingOffboards) > 0 {
		if _, err := m.accountManager.SaveOrAddUsers(ctx, integration.AccountID, activity.SystemInitiator, pendingOffboards, false); err != nil {
			return stats, fmt.Errorf("offboard users: %w", err)
		}
		stats.usersOffboard += len(pendingOffboards)
	}

	for _, mapping := range pendingDeleteMappings {
		if err := m.repo.DeleteUserMapping(ctx, integration.AccountID, integration.ID, mapping.ID); err != nil {
			return stats, err
		}
	}

	return stats, nil
}

func userNeedsUpdate(existing, desired *types.User) bool {
	if existing == nil {
		return true
	}
	if existing.Role != desired.Role ||
		existing.Blocked != desired.Blocked ||
		existing.Issued != desired.Issued ||
		existing.IntegrationReference != desired.IntegrationReference ||
		existing.Email != desired.Email ||
		existing.Name != desired.Name {
		return true
	}
	return !slices.Equal(dedupeStrings(existing.AutoGroups), desired.AutoGroups)
}

func (m *managerImpl) resolveTargetUser(
	ctx context.Context,
	integration *idppull.Integration,
	mapping *idppull.UserMapping,
	extID string,
	email string,
	usersByID map[string]*types.User,
	usersByEmail map[string]*types.User,
	activeUserIDs map[string]struct{},
) (userID string, existing *types.User, skipProtected bool, err error) {
	if mapping != nil {
		if existingUser := usersByID[mapping.UserID]; existingUser != nil {
			if existingUser.Role == types.UserRoleOwner || existingUser.IsServiceUser {
				return existingUser.Id, existingUser, true, nil
			}
			if _, claimed := activeUserIDs[existingUser.Id]; !claimed {
				return existingUser.Id, existingUser, false, nil
			}
			return uuid.New().String(), nil, false, nil
		}
		// User was deleted out-of-band; check if another unclaimed user with the same email exists.
		if byEmail := usersByEmail[strings.ToLower(email)]; byEmail != nil {
			if byEmail.Role == types.UserRoleOwner || byEmail.IsServiceUser {
				return byEmail.Id, byEmail, true, nil
			}
			if _, claimed := activeUserIDs[byEmail.Id]; !claimed {
				return byEmail.Id, byEmail, false, nil
			}
			return uuid.New().String(), nil, false, nil
		}
		if _, claimed := activeUserIDs[mapping.UserID]; !claimed {
			return mapping.UserID, nil, false, nil
		}
		return uuid.New().String(), nil, false, nil
	}

	if byEmail := usersByEmail[strings.ToLower(email)]; byEmail != nil {
		if byEmail.Role == types.UserRoleOwner || byEmail.IsServiceUser {
			return byEmail.Id, byEmail, true, nil
		}
		if _, claimed := activeUserIDs[byEmail.Id]; !claimed {
			return byEmail.Id, byEmail, false, nil
		}
	}

	if extID != "" {
		candidate := extID
		if integration.ConnectorID != "" {
			candidate = dex.EncodeDexUserID(extID, integration.ConnectorID)
		}
		if _, claimed := activeUserIDs[candidate]; !claimed {
			found, lookupErr := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, candidate)
			if lookupErr == nil && found != nil {
				if found.AccountID != integration.AccountID || found.IsServiceUser {
					return uuid.New().String(), nil, false, nil
				}
				if found.Role == types.UserRoleOwner {
					return found.Id, found, true, nil
				}
				return found.Id, found, false, nil
			}
			if lookupErr != nil && !isNotFoundError(lookupErr) {
				return "", nil, false, lookupErr
			}
			return candidate, nil, false, nil
		}
	}

	return uuid.New().String(), nil, false, nil
}

func (m *managerImpl) releaseDanglingOwnerOwnership(
	ctx context.Context,
	integration *idppull.Integration,
	owner *types.User,
	ref integration_reference.IntegrationReference,
) error {
	if owner == nil || owner.Role != types.UserRoleOwner {
		return nil
	}
	if owner.Issued != types.UserIssuedIntegration || owner.IntegrationReference != ref {
		return nil
	}
	updated := owner.Copy()
	updated.Issued = types.UserIssuedAPI
	updated.IntegrationReference = integration_reference.IntegrationReference{}
	if _, err := m.accountManager.SaveOrAddUser(ctx, integration.AccountID, activity.SystemInitiator, updated, false); err != nil {
		return fmt.Errorf("release owner integration ownership: %w", err)
	}
	return nil
}

func (m *managerImpl) prepareOffboardMappedUser(
	ctx context.Context,
	integration *idppull.Integration,
	mapping *idppull.UserMapping,
	existingUser *types.User,
	managedGroupIDs map[string]struct{},
	ref integration_reference.IntegrationReference,
) (*types.User, error) {
	if existingUser == nil {
		loaded, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, mapping.UserID)
		if isNotFoundError(err) {
			return nil, nil //nolint:nilnil
		}
		if err != nil {
			return nil, err
		}
		existingUser = loaded
	}
	if existingUser.AccountID != integration.AccountID {
		return nil, nil //nolint:nilnil
	}
	if existingUser.Role == types.UserRoleOwner {
		if err := m.releaseDanglingOwnerOwnership(ctx, integration, existingUser, ref); err != nil {
			return nil, err
		}
		return nil, nil //nolint:nilnil
	}
	if existingUser.IsServiceUser {
		return nil, nil //nolint:nilnil
	}

	remainingGroups := make([]string, 0, len(existingUser.AutoGroups))
	for _, gid := range existingUser.AutoGroups {
		if _, managed := managedGroupIDs[gid]; !managed {
			remainingGroups = append(remainingGroups, gid)
		}
	}

	updated := existingUser.Copy()
	updated.Blocked = true
	updated.AutoGroups = remainingGroups
	updated.Issued = types.UserIssuedAPI
	updated.IntegrationReference = integration_reference.IntegrationReference{}
	return updated, nil
}

func (m *managerImpl) deleteGannetGroupBestEffort(
	ctx context.Context,
	integration *idppull.Integration,
	groupID string,
	displayName string,
	ref integration_reference.IntegrationReference,
) bool {
	err := m.accountManager.DeleteGroup(ctx, integration.AccountID, activity.SystemInitiator, groupID)
	if err == nil || isNotFoundError(err) {
		return false
	}

	// Release integration ownership on the retained group so admins can delete it after unlinking.
	existing, loadErr := m.store.GetGroupByID(ctx, store.LockingStrengthNone, integration.AccountID, groupID)
	if loadErr == nil && existing != nil && existing.Issued == types.GroupIssuedIntegration && existing.IntegrationReference == ref {
		updated := existing.Copy()
		updated.Issued = types.GroupIssuedAPI
		updated.IntegrationReference = integration_reference.IntegrationReference{}
		if updErr := m.accountManager.UpdateGroup(ctx, integration.AccountID, activity.SystemInitiator, updated); updErr != nil {
			log.WithContext(ctx).WithFields(log.Fields{
				"account_id":     integration.AccountID,
				"integration_id": integration.ID,
				"group_id":       groupID,
			}).Warnf("release ownership on retained Gannet group: %v", updErr)
		}
	}

	log.WithContext(ctx).WithFields(log.Fields{
		"account_id":     integration.AccountID,
		"integration_id": integration.ID,
		"group_id":       groupID,
	}).Warnf("could not delete Gannet group after IdP pull removal (likely still linked): %v", err)
	m.recordSyncLog(ctx, integration, idppull.LogLevelWarning, fmt.Sprintf("removed IdP group %q mapping; Gannet group kept because it is linked to account resources", displayName), false)
	return true
}

func (m *managerImpl) recordSyncLog(ctx context.Context, integration *idppull.Integration, level idppull.LogLevel, message string, touchLastSynced bool) {
	now := m.now().UTC()
	entry := &idppull.SyncLog{
		IntegrationID: integration.ID,
		AccountID:     integration.AccountID,
		Level:         level,
		Message:       message,
		Timestamp:     now,
	}
	if err := m.repo.AddSyncLog(ctx, entry, idppull.MaxSyncLogsPerIntegration); err != nil {
		log.WithContext(ctx).Warnf("record IdP pull sync log: %v", err)
	}
	if touchLastSynced {
		if err := m.repo.TouchLastSyncedAt(ctx, integration.AccountID, integration.ID, now); err != nil {
			log.WithContext(ctx).Warnf("touch IdP pull last_synced_at: %v", err)
		}
	}
}

func dedupeStrings(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func unionStrings(a, b []string) []string {
	combined := make([]string, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return dedupeStrings(combined)
}

func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	if s, ok := status.FromError(err); ok {
		return s.Type() == status.NotFound
	}
	return false
}
