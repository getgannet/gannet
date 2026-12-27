package manager

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/modules/scim"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/integration_reference"
	"github.com/netbirdio/netbird/shared/management/status"
)

type managerImpl struct {
	repo               scim.Repository
	conn               *db.Conn
	store              store.Store
	accountManager     account.Manager
	permissionsManager permissions.Manager

	externalCheckMu     sync.RWMutex
	externalActiveCheck func(ctx context.Context, accountID string) (bool, error)

	accountLocksMu sync.Mutex
	accountLocks   map[string]*sync.Mutex
}

// NewManager creates a SCIM manager backed by the given repository, store,
// account manager, and permissions manager.
func NewManager(
	repo scim.Repository,
	conn *db.Conn,
	st store.Store,
	accountManager account.Manager,
	permissionsManager permissions.Manager,
) scim.Manager {
	return &managerImpl{
		repo:               repo,
		conn:               conn,
		store:              st,
		accountManager:     accountManager,
		permissionsManager: permissionsManager,
		accountLocks:       make(map[string]*sync.Mutex),
	}
}

func (m *managerImpl) lockAccount(accountID string) func() {
	m.accountLocksMu.Lock()
	mu, ok := m.accountLocks[accountID]
	if !ok {
		mu = &sync.Mutex{}
		m.accountLocks[accountID] = mu
	}
	m.accountLocksMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

// SetExternalActiveCheck registers a callback that reports whether another IdP sync
// module (such as IdP pull sync) already has an enabled integration for accountID.
func (m *managerImpl) SetExternalActiveCheck(fn func(ctx context.Context, accountID string) (bool, error)) {
	m.externalCheckMu.Lock()
	m.externalActiveCheck = fn
	m.externalCheckMu.Unlock()
}

// HasActiveIntegration reports whether accountID currently has any enabled SCIM integration.
func (m *managerImpl) HasActiveIntegration(ctx context.Context, accountID string) (bool, error) {
	all, err := m.repo.ListIntegrations(ctx, accountID)
	if err != nil {
		return false, err
	}
	for _, item := range all {
		if item.Enabled {
			return true, nil
		}
	}
	return false, nil
}

func (m *managerImpl) ensureNoOtherActiveIdPSync(ctx context.Context, accountID string, excludeID scim.IntegrationID) error {
	all, err := m.repo.ListIntegrations(ctx, accountID)
	if err != nil {
		return err
	}
	for _, item := range all {
		if item.Enabled && item.ID != excludeID {
			return status.Errorf(status.PreconditionFailed, "another IdP sync integration is already active for this account; disable it before enabling a new one")
		}
	}
	m.externalCheckMu.RLock()
	extCheck := m.externalActiveCheck
	m.externalCheckMu.RUnlock()
	if extCheck != nil {
		active, err := extCheck(ctx, accountID)
		if err != nil {
			return err
		}
		if active {
			return status.Errorf(status.PreconditionFailed, "another IdP sync integration is already active for this account; disable it before enabling a new one")
		}
	}
	return nil
}

// OnAccountDeleted releases the per-account mutex entry after an account is deleted.
func (m *managerImpl) OnAccountDeleted(_ context.Context, accountID string) error {
	m.accountLocksMu.Lock()
	delete(m.accountLocks, accountID)
	m.accountLocksMu.Unlock()
	return nil
}

// reloadActiveIntegration re-fetches the integration under lockAccount to ensure it
// was not deleted, disabled, or had its bearer token rotated while waiting for the lock.
func (m *managerImpl) reloadActiveIntegration(ctx context.Context, presented *scim.Integration) (*scim.Integration, error) {
	if presented == nil {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "missing SCIM integration context")
	}
	fresh, err := m.repo.GetIntegration(ctx, presented.AccountID, presented.ID)
	if err != nil {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "SCIM integration is no longer valid")
	}
	if !fresh.Enabled {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "SCIM integration is disabled")
	}
	if subtle.ConstantTimeCompare([]byte(fresh.AuthTokenHash), []byte(presented.AuthTokenHash)) != 1 {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "SCIM bearer token has been rotated")
	}
	return fresh, nil
}

func (m *managerImpl) validatePermission(ctx context.Context, accountID, userID string, op operations.Operation) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	ok, enrichedCtx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Idp, op)
	if err != nil {
		return enrichedCtx, status.NewPermissionValidationError(err)
	}
	if !ok {
		return enrichedCtx, status.NewPermissionDeniedError()
	}
	return enrichedCtx, nil
}

// ListIntegrations returns SCIM integrations for the account, optionally filtered by provider.
func (m *managerImpl) ListIntegrations(ctx context.Context, accountID, userID string, providerFilter scim.Provider) ([]*scim.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	all, err := m.repo.ListIntegrations(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if providerFilter == "" {
		return all, nil
	}

	filtered := make([]*scim.Integration, 0, len(all))
	for _, item := range all {
		if item.Provider == providerFilter {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

// GetIntegration returns a single SCIM integration for the account.
func (m *managerImpl) GetIntegration(ctx context.Context, accountID, userID string, id scim.IntegrationID, providerFilter scim.Provider) (*scim.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	item, err := m.repo.GetIntegration(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	if providerFilter != "" && item.Provider != providerFilter {
		return nil, scim.NewIntegrationNotFoundError(id)
	}
	return item, nil
}

// CreateIntegration creates a new SCIM integration and returns it with its one-time plaintext bearer token.
func (m *managerImpl) CreateIntegration(ctx context.Context, accountID, userID string, input scim.CreateIntegrationInput) (*scim.Integration, string, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, "", err
	}

	provider, err := scim.NormalizeProvider(string(input.Provider))
	if err != nil {
		return nil, "", status.Errorf(status.InvalidArgument, "%s", err.Error())
	}

	prefix := strings.TrimSpace(input.Prefix)
	if utf8.RuneCountInString(prefix) > scim.MaxPrefixLength {
		return nil, "", status.Errorf(status.InvalidArgument, "prefix must be at most %d characters", scim.MaxPrefixLength)
	}
	connectorID := strings.TrimSpace(input.ConnectorID)
	if utf8.RuneCountInString(connectorID) > scim.MaxPrefixLength {
		return nil, "", status.Errorf(status.InvalidArgument, "connector_id must be at most %d characters", scim.MaxPrefixLength)
	}

	groupPrefixes, err := scim.SanitizePrefixes(input.GroupPrefixes)
	if err != nil {
		return nil, "", status.Errorf(status.InvalidArgument, "group_prefixes: %s", err.Error())
	}
	userGroupPrefixes, err := scim.SanitizePrefixes(input.UserGroupPrefixes)
	if err != nil {
		return nil, "", status.Errorf(status.InvalidArgument, "user_group_prefixes: %s", err.Error())
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, 0); err != nil {
		return nil, "", err
	}

	plainToken, tokenHash, tokenPrefix, err := scim.GenerateBearerSecret()
	if err != nil {
		return nil, "", status.Errorf(status.Internal, "failed to generate SCIM bearer token")
	}

	now := time.Now().UTC()
	integration := &scim.Integration{
		AccountID:         accountID,
		Provider:          provider,
		Prefix:            prefix,
		ConnectorID:       connectorID,
		Enabled:           true,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		AuthTokenHash:     tokenHash,
		AuthTokenPrefix:   tokenPrefix,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := m.repo.CreateIntegration(ctx, integration); err != nil {
		return nil, "", err
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(integration.ID), 10), accountID, activity.IntegrationCreated, map[string]any{
		"type":     "scim",
		"provider": string(integration.Provider),
	})

	return integration, plainToken, nil
}

// UpdateIntegration applies partial updates to an existing SCIM integration.
func (m *managerImpl) UpdateIntegration(ctx context.Context, accountID, userID string, id scim.IntegrationID, providerFilter scim.Provider, input scim.UpdateIntegrationInput) (*scim.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	current, err := m.repo.GetIntegration(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	if providerFilter != "" && current.Provider != providerFilter {
		return nil, scim.NewIntegrationNotFoundError(id)
	}

	updated := current.Copy()
	if input.Enabled != nil {
		updated.Enabled = *input.Enabled
	}
	if input.Prefix != nil {
		prefix := strings.TrimSpace(*input.Prefix)
		if utf8.RuneCountInString(prefix) > scim.MaxPrefixLength {
			return nil, status.Errorf(status.InvalidArgument, "prefix must be at most %d characters", scim.MaxPrefixLength)
		}
		updated.Prefix = prefix
	}
	if input.ConnectorID != nil {
		connID := strings.TrimSpace(*input.ConnectorID)
		if utf8.RuneCountInString(connID) > scim.MaxPrefixLength {
			return nil, status.Errorf(status.InvalidArgument, "connector_id must be at most %d characters", scim.MaxPrefixLength)
		}
		updated.ConnectorID = connID
	}
	if input.GroupPrefixes != nil {
		gp, err := scim.SanitizePrefixes(*input.GroupPrefixes)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "group_prefixes: %s", err.Error())
		}
		updated.GroupPrefixes = gp
	}
	if input.UserGroupPrefixes != nil {
		ugp, err := scim.SanitizePrefixes(*input.UserGroupPrefixes)
		if err != nil {
			return nil, status.Errorf(status.InvalidArgument, "user_group_prefixes: %s", err.Error())
		}
		updated.UserGroupPrefixes = ugp
	}
	updated.UpdatedAt = time.Now().UTC()

	if updated.Enabled && !current.Enabled {
		if err := m.ensureNoOtherActiveIdPSync(ctx, accountID, updated.ID); err != nil {
			return nil, err
		}
	}

	if err := m.repo.UpdateIntegration(ctx, updated); err != nil {
		return nil, err
	}

	prefixesChanged := !slices.Equal(current.GroupPrefixes, updated.GroupPrefixes) ||
		!slices.Equal(current.UserGroupPrefixes, updated.UserGroupPrefixes)
	if prefixesChanged && updated.Enabled {
		if err := m.reconcileIntegrationMappings(ctx, updated); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": updated.ID}).Warnf("reconcile SCIM mappings after prefix update: %v", err)
		}
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(updated.ID), 10), accountID, activity.IntegrationUpdated, map[string]any{
		"type":     "scim",
		"provider": string(updated.Provider),
		"enabled":  updated.Enabled,
	})

	return updated, nil
}

// DeleteIntegration releases integration ownership on synced Gannet users and groups
// and removes the SCIM integration along with its logs and SCIM mappings.
func (m *managerImpl) DeleteIntegration(ctx context.Context, accountID, userID string, id scim.IntegrationID, providerFilter scim.Provider) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Delete)
	if err != nil {
		return err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	current, err := m.repo.GetIntegration(ctx, accountID, id)
	if err != nil {
		return err
	}
	if providerFilter != "" && current.Provider != providerFilter {
		return scim.NewIntegrationNotFoundError(id)
	}

	if err := m.releaseIntegrationOwnership(ctx, current); err != nil {
		return err
	}

	err = m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		return m.repo.WithTx(tx).DeleteIntegration(ctx, accountID, id)
	})
	if err != nil {
		return err
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(id), 10), accountID, activity.IntegrationDeleted, map[string]any{
		"type":     "scim",
		"provider": string(current.Provider),
	})

	return nil
}

// RegenerateToken rotates the bearer token for an integration and returns the new plaintext token once.
func (m *managerImpl) RegenerateToken(ctx context.Context, accountID, userID string, id scim.IntegrationID, providerFilter scim.Provider) (string, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return "", err
	}

	unlock := m.lockAccount(accountID)
	defer unlock()

	current, err := m.repo.GetIntegration(ctx, accountID, id)
	if err != nil {
		return "", err
	}
	if providerFilter != "" && current.Provider != providerFilter {
		return "", scim.NewIntegrationNotFoundError(id)
	}

	plainToken, tokenHash, tokenPrefix, err := scim.GenerateBearerSecret()
	if err != nil {
		return "", status.Errorf(status.Internal, "failed to generate SCIM bearer token")
	}

	if err := m.repo.UpdateIntegrationToken(ctx, accountID, id, tokenHash, tokenPrefix, time.Now().UTC()); err != nil {
		return "", err
	}

	m.accountManager.StoreEvent(ctx, userID, strconv.FormatInt(int64(id), 10), accountID, activity.IntegrationUpdated, map[string]any{
		"type":     "scim",
		"provider": string(current.Provider),
		"action":   "token_regenerated",
	})

	return plainToken, nil
}

// GetSyncLogs returns recent synchronization logs for an integration.
func (m *managerImpl) GetSyncLogs(ctx context.Context, accountID, userID string, id scim.IntegrationID, providerFilter scim.Provider) ([]*scim.SyncLog, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	current, err := m.repo.GetIntegration(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	if providerFilter != "" && current.Provider != providerFilter {
		return nil, scim.NewIntegrationNotFoundError(id)
	}

	return m.repo.ListSyncLogs(ctx, accountID, id, scim.MaxSyncLogsPerIntegration)
}

// AuthenticateBearerToken validates an inbound SCIM bearer token using a
// SHA-256 lookup and constant-time comparison, failing closed on disabled or
// unknown integrations.
func (m *managerImpl) AuthenticateBearerToken(ctx context.Context, token string) (*scim.Integration, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "missing bearer token")
	}

	tokenHash := scim.HashBearerSecret(trimmed)
	integration, err := m.repo.GetIntegrationByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "invalid bearer token")
	}

	if !scim.VerifyBearerSecret(integration.AuthTokenHash, trimmed) {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "invalid bearer token")
	}

	if !integration.Enabled {
		return nil, scim.NewProtocolError(http.StatusUnauthorized, "", "SCIM integration is disabled")
	}

	return integration, nil
}

// ListSCIMUsers returns paginated, filtered SCIM User resources for the integration.
func (m *managerImpl) ListSCIMUsers(ctx context.Context, integration *scim.Integration, filterExpr string, startIndex, count int, baseURL string) (*scim.ListResponse, error) {
	filterNode, err := scim.ParseFilter(filterExpr)
	if err != nil {
		return nil, err
	}

	mappings, err := m.repo.ListUserMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	matched := make([]*scim.UserMapping, 0, len(mappings))
	for _, u := range mappings {
		if scim.MatchUser(filterNode, u) {
			matched = append(matched, u)
		}
	}

	start, end := paginateBounds(len(matched), startIndex, count)
	resources := make([]any, 0, end-start)
	for _, u := range matched[start:end] {
		resources = append(resources, scim.UserToResource(u, baseURL))
	}

	effectiveStart := startIndex
	if effectiveStart < 1 {
		effectiveStart = 1
	}

	return &scim.ListResponse{
		Schemas:      []string{scim.SchemaListResponse},
		TotalResults: len(matched),
		StartIndex:   effectiveStart,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}, nil
}

// GetSCIMUser retrieves a single SCIM User resource by ID.
func (m *managerImpl) GetSCIMUser(ctx context.Context, integration *scim.Integration, id string, baseURL string) (*scim.User, error) {
	mapping, err := m.repo.GetUserMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}
	return scim.UserToResource(mapping, baseURL), nil
}

// CreateSCIMUser creates a SCIM User resource and provisions it according to prefix rules.
func (m *managerImpl) CreateSCIMUser(ctx context.Context, integration *scim.Integration, req *scim.User, baseURL string) (*scim.User, error) {
	if req == nil {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "request body is required")
	}
	userName := strings.TrimSpace(req.UserName)
	if userName == "" {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "userName is required")
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	if existing, err := m.repo.GetUserMappingByUserName(ctx, integration.AccountID, integration.ID, userName); err == nil && existing != nil {
		return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("user with userName %q already exists", userName))
	}

	active := true
	if req.Active != nil {
		active = *req.Active
	}

	email := scim.ExtractPrimaryEmail(req)
	displayName := strings.TrimSpace(req.DisplayName)
	var givenName, familyName string
	if req.Name != nil {
		givenName = strings.TrimSpace(req.Name.GivenName)
		familyName = strings.TrimSpace(req.Name.FamilyName)
		if displayName == "" && strings.TrimSpace(req.Name.Formatted) != "" {
			displayName = strings.TrimSpace(req.Name.Formatted)
		}
	}
	if displayName == "" {
		displayName = strings.TrimSpace(givenName + " " + familyName)
	}
	externalID := strings.TrimSpace(req.ExternalID)

	targetUserID, err := m.resolveTargetUserID(ctx, integration, externalID, email)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	mapping := &scim.UserMapping{
		ID:            xid.New().String(),
		IntegrationID: integration.ID,
		AccountID:     integration.AccountID,
		UserID:        targetUserID,
		ExternalID:    externalID,
		UserName:      userName,
		DisplayName:   displayName,
		GivenName:     givenName,
		FamilyName:    familyName,
		Email:         email,
		Active:        active,
		Provisioned:   false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := m.repo.CreateUserMapping(ctx, mapping); err != nil {
		return nil, toSCIMError(err)
	}

	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		_ = m.repo.DeleteUserMapping(ctx, integration.AccountID, integration.ID, mapping.ID)
		return nil, toSCIMError(err)
	}

	if err := m.reconcileUser(ctx, integration, mapping, allGroups, nil); err != nil {
		_ = m.repo.DeleteUserMapping(ctx, integration.AccountID, integration.ID, mapping.ID)
		return nil, err
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("provisioned SCIM user %s (active=%t, synced=%t)", mapping.ID, mapping.Active, mapping.Provisioned))
	return scim.UserToResource(mapping, baseURL), nil
}

// ReplaceSCIMUser performs an RFC 7644 PUT replacement of a SCIM User resource.
func (m *managerImpl) ReplaceSCIMUser(ctx context.Context, integration *scim.Integration, id string, req *scim.User, baseURL string) (*scim.User, error) {
	if req == nil {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "request body is required")
	}
	userName := strings.TrimSpace(req.UserName)
	if userName == "" {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "userName is required")
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	mapping, err := m.repo.GetUserMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}

	if err := m.rejectIfServiceUser(ctx, integration.AccountID, mapping.UserID); err != nil {
		return nil, err
	}

	if !strings.EqualFold(mapping.UserName, userName) {
		if other, lookupErr := m.repo.GetUserMappingByUserName(ctx, integration.AccountID, integration.ID, userName); lookupErr == nil && other != nil && other.ID != mapping.ID {
			return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("user with userName %q already exists", userName))
		}
	}

	active := true
	if req.Active != nil {
		active = *req.Active
	}

	mapping.UserName = userName
	mapping.ExternalID = strings.TrimSpace(req.ExternalID)
	mapping.Email = scim.ExtractPrimaryEmail(req)
	mapping.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.Name != nil {
		mapping.GivenName = strings.TrimSpace(req.Name.GivenName)
		mapping.FamilyName = strings.TrimSpace(req.Name.FamilyName)
		if mapping.DisplayName == "" {
			mapping.DisplayName = strings.TrimSpace(req.Name.Formatted)
		}
	} else {
		mapping.GivenName = ""
		mapping.FamilyName = ""
	}
	if mapping.DisplayName == "" {
		mapping.DisplayName = strings.TrimSpace(mapping.GivenName + " " + mapping.FamilyName)
	}
	mapping.Active = active
	mapping.UpdatedAt = time.Now().UTC()

	if err := m.repo.UpdateUserMapping(ctx, mapping); err != nil {
		return nil, toSCIMError(err)
	}

	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	if err := m.reconcileUser(ctx, integration, mapping, allGroups, nil); err != nil {
		return nil, err
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("updated SCIM user %s (active=%t)", mapping.ID, mapping.Active))
	return scim.UserToResource(mapping, baseURL), nil
}

// PatchSCIMUser applies RFC 7644 PatchOp operations to a SCIM User resource.
func (m *managerImpl) PatchSCIMUser(ctx context.Context, integration *scim.Integration, id string, req *scim.PatchRequest, baseURL string) (*scim.User, error) {
	if req == nil || len(req.Operations) == 0 {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "Operations must contain at least one patch operation")
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	mapping, err := m.repo.GetUserMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}

	if err := m.rejectIfServiceUser(ctx, integration.AccountID, mapping.UserID); err != nil {
		return nil, err
	}

	origUserName := mapping.UserName
	updated := mapping.Copy()

	for _, op := range req.Operations {
		if err := applyUserPatchOp(updated, op); err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(updated.UserName) == "" {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "userName cannot be empty")
	}
	if !strings.EqualFold(origUserName, updated.UserName) {
		if other, lookupErr := m.repo.GetUserMappingByUserName(ctx, integration.AccountID, integration.ID, updated.UserName); lookupErr == nil && other != nil && other.ID != updated.ID {
			return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("user with userName %q already exists", updated.UserName))
		}
	}

	updated.UpdatedAt = time.Now().UTC()
	if err := m.repo.UpdateUserMapping(ctx, updated); err != nil {
		return nil, toSCIMError(err)
	}

	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	if err := m.reconcileUser(ctx, integration, updated, allGroups, nil); err != nil {
		return nil, err
	}

	action := "patched"
	if !updated.Active {
		action = "deactivated"
	}
	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("%s SCIM user %s (active=%t)", action, updated.ID, updated.Active))
	return scim.UserToResource(updated, baseURL), nil
}

// DeleteSCIMUser offboards a SCIM user by blocking them in Gannet, stripping
// SCIM-managed groups, and removing the SCIM mapping.
func (m *managerImpl) DeleteSCIMUser(ctx context.Context, integration *scim.Integration, id string) error {
	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return err
	}

	mapping, err := m.repo.GetUserMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return toSCIMError(err)
	}

	if err := m.rejectIfServiceUser(ctx, integration.AccountID, mapping.UserID); err != nil {
		return err
	}

	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return toSCIMError(err)
	}

	managedGroupIDs := make(map[string]struct{}, len(allGroups))
	for _, g := range allGroups {
		if g.GroupID != "" {
			managedGroupIDs[g.GroupID] = struct{}{}
		}
		if slices.Contains(g.MemberIDs, mapping.ID) {
			g.MemberIDs = removeString(g.MemberIDs, mapping.ID)
			g.UpdatedAt = time.Now().UTC()
			if err := m.repo.UpdateGroupMapping(ctx, g); err != nil {
				return toSCIMError(err)
			}
		}
	}

	if mapping.Provisioned {
		if err := m.offboardUser(ctx, integration.AccountID, mapping.UserID, managedGroupIDs); err != nil {
			return err
		}
	}

	if err := m.repo.DeleteUserMapping(ctx, integration.AccountID, integration.ID, mapping.ID); err != nil {
		return toSCIMError(err)
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("deleted and offboarded SCIM user %s", mapping.ID))
	return nil
}

// ListSCIMGroups returns paginated, filtered SCIM Group resources for the integration.
func (m *managerImpl) ListSCIMGroups(ctx context.Context, integration *scim.Integration, filterExpr string, startIndex, count int, baseURL string) (*scim.ListResponse, error) {
	filterNode, err := scim.ParseFilter(filterExpr)
	if err != nil {
		return nil, err
	}

	groups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	matched := make([]*scim.GroupMapping, 0, len(groups))
	for _, g := range groups {
		if scim.MatchGroup(filterNode, g) {
			matched = append(matched, g)
		}
	}

	usersByID, err := m.loadUserMappingsMap(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	start, end := paginateBounds(len(matched), startIndex, count)
	resources := make([]any, 0, end-start)
	for _, g := range matched[start:end] {
		resources = append(resources, scim.GroupToResource(g, usersByID, baseURL))
	}

	effectiveStart := startIndex
	if effectiveStart < 1 {
		effectiveStart = 1
	}

	return &scim.ListResponse{
		Schemas:      []string{scim.SchemaListResponse},
		TotalResults: len(matched),
		StartIndex:   effectiveStart,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}, nil
}

// GetSCIMGroup retrieves a single SCIM Group resource by ID.
func (m *managerImpl) GetSCIMGroup(ctx context.Context, integration *scim.Integration, id string, baseURL string) (*scim.Group, error) {
	mapping, err := m.repo.GetGroupMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}
	usersByID, err := m.loadUserMappingsMap(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}
	return scim.GroupToResource(mapping, usersByID, baseURL), nil
}

// CreateSCIMGroup creates a SCIM Group resource, provisions a Gannet group if it
// matches group_prefixes, and reconciles member users.
func (m *managerImpl) CreateSCIMGroup(ctx context.Context, integration *scim.Integration, req *scim.Group, baseURL string) (*scim.Group, error) {
	if req == nil {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "request body is required")
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if err := validateSCIMGroupName(displayName); err != nil {
		return nil, err
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	if existing, err := m.repo.GetGroupMappingByDisplayName(ctx, integration.AccountID, integration.ID, displayName); err == nil && existing != nil {
		return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("group with displayName %q already exists", displayName))
	}

	memberIDs := extractMemberIDs(req.Members)
	now := time.Now().UTC()
	scimGroupID := xid.New().String()

	var gannetGroupID string
	if integration.MatchesGroupPrefix(displayName) {
		gannetGroup := &types.Group{
			ID:     xid.New().String(),
			Name:   displayName,
			Issued: types.GroupIssuedIntegration,
			IntegrationReference: integration_reference.IntegrationReference{
				ID:              int(integration.ID),
				IntegrationType: integration.IntegrationRefType(),
			},
		}
		if err := m.accountManager.CreateGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup); err != nil {
			return nil, toSCIMError(err)
		}
		gannetGroupID = gannetGroup.ID
	}

	mapping := &scim.GroupMapping{
		ID:            scimGroupID,
		IntegrationID: integration.ID,
		AccountID:     integration.AccountID,
		GroupID:       gannetGroupID,
		ExternalID:    strings.TrimSpace(req.ExternalID),
		DisplayName:   displayName,
		MemberIDs:     memberIDs,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := m.repo.CreateGroupMapping(ctx, mapping); err != nil {
		if gannetGroupID != "" {
			_ = m.accountManager.DeleteGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroupID)
		}
		return nil, toSCIMError(err)
	}

	if err := m.reconcileUsersByIDs(ctx, integration, memberIDs, nil); err != nil {
		return nil, err
	}

	usersByID, err := m.loadUserMappingsMap(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("created SCIM group %q (members=%d, synced=%t)", mapping.DisplayName, len(mapping.MemberIDs), mapping.GroupID != ""))
	return scim.GroupToResource(mapping, usersByID, baseURL), nil
}

// ReplaceSCIMGroup performs an RFC 7644 PUT replacement of a SCIM Group resource.
func (m *managerImpl) ReplaceSCIMGroup(ctx context.Context, integration *scim.Integration, id string, req *scim.Group, baseURL string) (*scim.Group, error) {
	if req == nil {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "request body is required")
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if err := validateSCIMGroupName(displayName); err != nil {
		return nil, err
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	mapping, err := m.repo.GetGroupMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}

	if !strings.EqualFold(mapping.DisplayName, displayName) {
		if other, lookupErr := m.repo.GetGroupMappingByDisplayName(ctx, integration.AccountID, integration.ID, displayName); lookupErr == nil && other != nil && other.ID != mapping.ID {
			return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("group with displayName %q already exists", displayName))
		}
	}

	oldMembers := append([]string(nil), mapping.MemberIDs...)
	newMembers := extractMemberIDs(req.Members)
	mapping.DisplayName = displayName
	mapping.ExternalID = strings.TrimSpace(req.ExternalID)
	mapping.MemberIDs = newMembers
	mapping.UpdatedAt = time.Now().UTC()

	removedGroupID, err := m.reconcileGroupSyncState(ctx, integration, mapping)
	if err != nil {
		return nil, err
	}

	if err := m.repo.UpdateGroupMapping(ctx, mapping); err != nil {
		return nil, toSCIMError(err)
	}

	var extraManaged []string
	if removedGroupID != "" {
		extraManaged = append(extraManaged, removedGroupID)
	}
	if err := m.reconcileUsersByIDs(ctx, integration, unionStrings(oldMembers, newMembers), extraManaged); err != nil {
		return nil, err
	}

	if removedGroupID != "" {
		m.deleteGannetGroupBestEffort(ctx, integration, removedGroupID, mapping.DisplayName)
	}

	usersByID, err := m.loadUserMappingsMap(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("replaced SCIM group %q (members=%d)", mapping.DisplayName, len(mapping.MemberIDs)))
	return scim.GroupToResource(mapping, usersByID, baseURL), nil
}

// PatchSCIMGroup applies RFC 7644 PatchOp operations to a SCIM Group resource.
func (m *managerImpl) PatchSCIMGroup(ctx context.Context, integration *scim.Integration, id string, req *scim.PatchRequest, baseURL string) (*scim.Group, error) {
	if req == nil || len(req.Operations) == 0 {
		return nil, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "Operations must contain at least one patch operation")
	}

	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return nil, err
	}

	mapping, err := m.repo.GetGroupMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return nil, toSCIMError(err)
	}

	oldMembers := append([]string(nil), mapping.MemberIDs...)
	origName := mapping.DisplayName
	updated := mapping.Copy()

	for _, op := range req.Operations {
		if err := applyGroupPatchOp(updated, op); err != nil {
			return nil, err
		}
	}

	if err := validateSCIMGroupName(updated.DisplayName); err != nil {
		return nil, err
	}
	if !strings.EqualFold(origName, updated.DisplayName) {
		if other, lookupErr := m.repo.GetGroupMappingByDisplayName(ctx, integration.AccountID, integration.ID, updated.DisplayName); lookupErr == nil && other != nil && other.ID != updated.ID {
			return nil, scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, fmt.Sprintf("group with displayName %q already exists", updated.DisplayName))
		}
	}

	updated.UpdatedAt = time.Now().UTC()
	removedGroupID, err := m.reconcileGroupSyncState(ctx, integration, updated)
	if err != nil {
		return nil, err
	}

	if err := m.repo.UpdateGroupMapping(ctx, updated); err != nil {
		return nil, toSCIMError(err)
	}

	var extraManaged []string
	if removedGroupID != "" {
		extraManaged = append(extraManaged, removedGroupID)
	}
	if err := m.reconcileUsersByIDs(ctx, integration, unionStrings(oldMembers, updated.MemberIDs), extraManaged); err != nil {
		return nil, err
	}

	if removedGroupID != "" {
		m.deleteGannetGroupBestEffort(ctx, integration, removedGroupID, updated.DisplayName)
	}

	usersByID, err := m.loadUserMappingsMap(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return nil, toSCIMError(err)
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("patched SCIM group %q (members=%d)", updated.DisplayName, len(updated.MemberIDs)))
	return scim.GroupToResource(updated, usersByID, baseURL), nil
}

// DeleteSCIMGroup removes a SCIM Group resource, removes it from synced users,
// re-evaluates user_group_prefixes, and deletes the underlying Gannet group.
func (m *managerImpl) DeleteSCIMGroup(ctx context.Context, integration *scim.Integration, id string) error {
	unlock := m.lockAccount(integration.AccountID)
	defer unlock()

	integration, err := m.reloadActiveIntegration(ctx, integration)
	if err != nil {
		return err
	}

	mapping, err := m.repo.GetGroupMapping(ctx, integration.AccountID, integration.ID, id)
	if err != nil {
		return toSCIMError(err)
	}

	oldGroupID := mapping.GroupID
	oldMembers := append([]string(nil), mapping.MemberIDs...)

	if err := m.repo.DeleteGroupMapping(ctx, integration.AccountID, integration.ID, mapping.ID); err != nil {
		return toSCIMError(err)
	}

	var extraManaged []string
	if oldGroupID != "" {
		extraManaged = append(extraManaged, oldGroupID)
	}
	if err := m.reconcileUsersByIDs(ctx, integration, oldMembers, extraManaged); err != nil {
		return err
	}

	if oldGroupID != "" {
		m.deleteGannetGroupBestEffort(ctx, integration, oldGroupID, mapping.DisplayName)
	}

	m.recordSync(ctx, integration, scim.LogLevelInfo, fmt.Sprintf("deleted SCIM group %q", mapping.DisplayName))
	return nil
}

func (m *managerImpl) resolveTargetUserID(ctx context.Context, integration *scim.Integration, externalID, email string) (string, error) {
	accountUsers, err := m.store.GetAccountUsers(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return "", toSCIMError(err)
	}

	// Match existing non-service user in this account by email.
	// Account owners are matched cleanly so IdP provisioning does not fail with 403;
	// reconcileUser preserves the owner's role and active status.
	if email != "" {
		for _, u := range accountUsers {
			if u.IsServiceUser {
				continue
			}
			if strings.EqualFold(u.Email, email) {
				return u.Id, nil
			}
		}
	}

	candidate := ""
	switch {
	case integration.ConnectorID != "" && externalID != "":
		candidate = dex.EncodeDexUserID(externalID, integration.ConnectorID)
	case integration.Prefix != "" && externalID != "":
		candidate = integration.Prefix + "|" + externalID
	case externalID != "":
		candidate = externalID
	}

	if candidate != "" {
		existing, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, candidate)
		if err == nil && existing != nil {
			if existing.AccountID != integration.AccountID || existing.IsServiceUser {
				// Prevent cross-account or service-user ID collision by falling back to a fresh UUID.
				return uuid.New().String(), nil
			}
			return existing.Id, nil
		}
		if !isNotFoundError(err) {
			return "", toSCIMError(err)
		}
		return candidate, nil
	}

	return uuid.New().String(), nil
}

func (m *managerImpl) rejectIfServiceUser(ctx context.Context, accountID, userID string) error {
	existing, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if isNotFoundError(err) {
		return nil
	}
	if err != nil {
		return toSCIMError(err)
	}
	if existing.AccountID == accountID && existing.IsServiceUser {
		return scim.NewProtocolError(http.StatusForbidden, scim.ErrorTypeMutability, "cannot modify or delete service user via SCIM")
	}
	return nil
}

// reconcileGroupSyncState aligns a SCIM group's Gannet group presence with group_prefixes.
// If a previously synced Gannet group must be unprovisioned or replaced, its old Gannet
// GroupID is returned so callers can remove it from users' AutoGroups before deleting it.
func (m *managerImpl) reconcileGroupSyncState(ctx context.Context, integration *scim.Integration, mapping *scim.GroupMapping) (string, error) {
	shouldSync := integration.MatchesGroupPrefix(mapping.DisplayName)

	switch {
	case shouldSync && mapping.GroupID == "":
		gannetGroup := &types.Group{
			ID:     xid.New().String(),
			Name:   mapping.DisplayName,
			Issued: types.GroupIssuedIntegration,
			IntegrationReference: integration_reference.IntegrationReference{
				ID:              int(integration.ID),
				IntegrationType: integration.IntegrationRefType(),
			},
		}
		if err := m.accountManager.CreateGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup); err != nil {
			return "", toSCIMError(err)
		}
		mapping.GroupID = gannetGroup.ID
		return "", nil

	case shouldSync && mapping.GroupID != "":
		existing, err := m.store.GetGroupByID(ctx, store.LockingStrengthNone, integration.AccountID, mapping.GroupID)
		if isNotFoundError(err) {
			oldID := mapping.GroupID
			gannetGroup := &types.Group{
				ID:     xid.New().String(),
				Name:   mapping.DisplayName,
				Issued: types.GroupIssuedIntegration,
				IntegrationReference: integration_reference.IntegrationReference{
					ID:              int(integration.ID),
					IntegrationType: integration.IntegrationRefType(),
				},
			}
			if createErr := m.accountManager.CreateGroup(ctx, integration.AccountID, activity.SystemInitiator, gannetGroup); createErr != nil {
				return "", toSCIMError(createErr)
			}
			mapping.GroupID = gannetGroup.ID
			return oldID, nil
		}
		if err != nil {
			return "", toSCIMError(err)
		}
		if existing.Name != mapping.DisplayName {
			updated := existing.Copy()
			updated.Name = mapping.DisplayName
			if err := m.accountManager.UpdateGroup(ctx, integration.AccountID, activity.SystemInitiator, updated); err != nil {
				return "", toSCIMError(err)
			}
		}
		return "", nil

	case !shouldSync && mapping.GroupID != "":
		oldID := mapping.GroupID
		mapping.GroupID = ""
		return oldID, nil

	default:
		return "", nil
	}
}

func (m *managerImpl) reconcileIntegrationMappings(ctx context.Context, integration *scim.Integration) error {
	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return err
	}

	type removedGroup struct {
		groupID     string
		displayName string
	}
	var removed []removedGroup
	var removedIDs []string

	for _, g := range allGroups {
		origGroupID := g.GroupID
		removedID, err := m.reconcileGroupSyncState(ctx, integration, g)
		if err != nil {
			return err
		}
		if removedID != "" {
			removed = append(removed, removedGroup{groupID: removedID, displayName: g.DisplayName})
			removedIDs = append(removedIDs, removedID)
		}
		if g.GroupID != origGroupID {
			g.UpdatedAt = time.Now().UTC()
			if err := m.repo.UpdateGroupMapping(ctx, g); err != nil {
				return err
			}
		}
	}

	allUsers, err := m.repo.ListUserMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return err
	}
	for _, u := range allUsers {
		if err := m.reconcileUser(ctx, integration, u, allGroups, removedIDs); err != nil {
			return err
		}
	}

	for _, item := range removed {
		m.deleteGannetGroupBestEffort(ctx, integration, item.groupID, item.displayName)
	}
	return nil
}

func (m *managerImpl) releaseIntegrationOwnership(ctx context.Context, integration *scim.Integration) error {
	ref := integration_reference.IntegrationReference{
		ID:              int(integration.ID),
		IntegrationType: integration.IntegrationRefType(),
	}

	accountUsers, err := m.store.GetAccountUsers(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return err
	}
	for _, u := range accountUsers {
		if u.IsServiceUser || u.Role == types.UserRoleOwner {
			continue
		}
		if u.Issued == types.UserIssuedIntegration && u.IntegrationReference == ref {
			updated := u.Copy()
			updated.Issued = types.UserIssuedAPI
			updated.IntegrationReference = integration_reference.IntegrationReference{}
			if _, err := m.accountManager.SaveOrAddUser(ctx, integration.AccountID, activity.SystemInitiator, updated, false); err != nil {
				return err
			}
		}
	}

	accountGroups, err := m.store.GetAccountGroups(ctx, store.LockingStrengthNone, integration.AccountID)
	if err != nil {
		return err
	}
	for _, g := range accountGroups {
		if g.Issued == types.GroupIssuedIntegration && g.IntegrationReference == ref {
			updated := g.Copy()
			updated.Issued = types.GroupIssuedAPI
			updated.IntegrationReference = integration_reference.IntegrationReference{}
			if err := m.accountManager.UpdateGroup(ctx, integration.AccountID, activity.SystemInitiator, updated); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *managerImpl) deleteGannetGroupBestEffort(ctx context.Context, integration *scim.Integration, groupID, displayName string) {
	err := m.accountManager.DeleteGroup(ctx, integration.AccountID, activity.SystemInitiator, groupID)
	if err == nil || isNotFoundError(err) {
		return
	}

	// Release integration ownership on the retained group so admins can delete it after unlinking.
	ref := integration_reference.IntegrationReference{
		ID:              int(integration.ID),
		IntegrationType: integration.IntegrationRefType(),
	}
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
	}).Warnf("could not delete Gannet group after SCIM removal (likely still linked): %v", err)
	m.recordSync(ctx, integration, scim.LogLevelWarning, fmt.Sprintf("removed SCIM group %q mapping; Gannet group kept because it is linked to account resources", displayName))
}

func (m *managerImpl) reconcileUsersByIDs(ctx context.Context, integration *scim.Integration, scimUserIDs []string, extraManagedGroupIDs []string) error {
	if len(scimUserIDs) == 0 {
		return nil
	}

	allGroups, err := m.repo.ListGroupMappings(ctx, integration.AccountID, integration.ID)
	if err != nil {
		return toSCIMError(err)
	}

	for _, userID := range scimUserIDs {
		mapping, err := m.repo.GetUserMapping(ctx, integration.AccountID, integration.ID, userID)
		if isNotFoundError(err) {
			continue
		}
		if err != nil {
			return toSCIMError(err)
		}
		if err := m.reconcileUser(ctx, integration, mapping, allGroups, extraManagedGroupIDs); err != nil {
			return err
		}
	}
	return nil
}

func (m *managerImpl) reconcileUser(
	ctx context.Context,
	integration *scim.Integration,
	mapping *scim.UserMapping,
	allGroups []*scim.GroupMapping,
	extraManagedGroupIDs []string,
) error {
	managedGroupIDs := make(map[string]struct{}, len(allGroups)+len(extraManagedGroupIDs))
	for _, id := range extraManagedGroupIDs {
		if id != "" {
			managedGroupIDs[id] = struct{}{}
		}
	}

	desiredSCIMGroups := make([]string, 0)
	qualifiesForSync := len(integration.UserGroupPrefixes) == 0

	for _, g := range allGroups {
		if g.GroupID != "" {
			managedGroupIDs[g.GroupID] = struct{}{}
		}
		if !slices.Contains(g.MemberIDs, mapping.ID) {
			continue
		}
		if integration.MatchesUserGroupPrefix(g.DisplayName) {
			qualifiesForSync = true
		}
		if g.GroupID != "" && integration.MatchesGroupPrefix(g.DisplayName) {
			desiredSCIMGroups = append(desiredSCIMGroups, g.GroupID)
		}
	}

	// If user does not qualify under user_group_prefixes and has never been provisioned,
	// keep them tracked in scim_user_mappings only without creating a Gannet user.
	if !qualifiesForSync && !mapping.Provisioned {
		return nil
	}

	existingUser, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, mapping.UserID)
	if err != nil && !isNotFoundError(err) {
		return toSCIMError(err)
	}
	if existingUser != nil {
		if existingUser.AccountID != integration.AccountID {
			return scim.NewProtocolError(http.StatusForbidden, scim.ErrorTypeMutability, "user belongs to a different account")
		}
		if existingUser.Role == types.UserRoleOwner {
			// Never modify or block an account Owner.
			return nil
		}
		if existingUser.IsServiceUser {
			return scim.NewProtocolError(http.StatusForbidden, scim.ErrorTypeMutability, "cannot modify service user via SCIM")
		}
	}

	preservedGroups := make([]string, 0)
	role := types.UserRoleUser
	if existingUser != nil {
		role = existingUser.Role
		for _, gid := range existingUser.AutoGroups {
			if _, isManaged := managedGroupIDs[gid]; !isManaged {
				preservedGroups = append(preservedGroups, gid)
			}
		}
	}

	finalAutoGroups := unionStrings(preservedGroups, desiredSCIMGroups)
	blocked := !mapping.Active || !qualifiesForSync
	if blocked {
		finalAutoGroups = preservedGroups
	}

	userUpdate := &types.User{
		Id:         mapping.UserID,
		AccountID:  integration.AccountID,
		Role:       role,
		Blocked:    blocked,
		AutoGroups: finalAutoGroups,
		Issued:     types.UserIssuedIntegration,
		IntegrationReference: integration_reference.IntegrationReference{
			ID:              int(integration.ID),
			IntegrationType: integration.IntegrationRefType(),
		},
		Email: mapping.EffectiveEmail(),
		Name:  mapping.EffectiveName(),
	}

	if _, err := m.accountManager.SaveOrAddUser(ctx, integration.AccountID, activity.SystemInitiator, userUpdate, true); err != nil {
		return toSCIMError(err)
	}

	if !mapping.Provisioned {
		mapping.Provisioned = true
		mapping.UpdatedAt = time.Now().UTC()
		if err := m.repo.UpdateUserMapping(ctx, mapping); err != nil {
			return toSCIMError(err)
		}
	}
	return nil
}

func (m *managerImpl) offboardUser(ctx context.Context, accountID, userID string, managedGroupIDs map[string]struct{}) error {
	existingUser, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if isNotFoundError(err) {
		return nil
	}
	if err != nil {
		return toSCIMError(err)
	}
	if existingUser.AccountID != accountID {
		return nil
	}
	if existingUser.Role == types.UserRoleOwner {
		// Never block or downgrade an account Owner on SCIM offboarding; only strip SCIM-managed groups if present.
		remainingGroups := make([]string, 0, len(existingUser.AutoGroups))
		changed := false
		for _, gid := range existingUser.AutoGroups {
			if _, managed := managedGroupIDs[gid]; managed {
				changed = true
				continue
			}
			remainingGroups = append(remainingGroups, gid)
		}
		if changed {
			updated := existingUser.Copy()
			updated.AutoGroups = remainingGroups
			if _, err := m.accountManager.SaveOrAddUser(ctx, accountID, activity.SystemInitiator, updated, false); err != nil {
				return toSCIMError(err)
			}
		}
		return nil
	}
	if existingUser.IsServiceUser {
		return scim.NewProtocolError(http.StatusForbidden, scim.ErrorTypeMutability, "cannot offboard service user via SCIM")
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
	if _, err := m.accountManager.SaveOrAddUser(ctx, accountID, activity.SystemInitiator, updated, false); err != nil {
		return toSCIMError(err)
	}
	return nil
}

func (m *managerImpl) loadUserMappingsMap(ctx context.Context, accountID string, integrationID scim.IntegrationID) (map[string]*scim.UserMapping, error) {
	users, err := m.repo.ListUserMappings(ctx, accountID, integrationID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*scim.UserMapping, len(users))
	for _, u := range users {
		out[u.ID] = u
	}
	return out, nil
}

func (m *managerImpl) recordSync(ctx context.Context, integration *scim.Integration, level scim.LogLevel, message string) {
	now := time.Now().UTC()
	entry := &scim.SyncLog{
		IntegrationID: integration.ID,
		AccountID:     integration.AccountID,
		Level:         level,
		Message:       message,
		Timestamp:     now,
	}
	if err := m.repo.AddSyncLog(ctx, entry, scim.MaxSyncLogsPerIntegration); err != nil {
		log.WithContext(ctx).Warnf("record SCIM sync log: %v", err)
	}
	if err := m.repo.TouchLastSyncedAt(ctx, integration.AccountID, integration.ID, now); err != nil {
		log.WithContext(ctx).Warnf("touch SCIM last_synced_at: %v", err)
	}
}

func applyUserPatchOp(u *scim.UserMapping, op scim.PatchOperation) error {
	verb := strings.ToLower(strings.TrimSpace(op.Op))
	switch verb {
	case "add", "replace", "remove":
	default:
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, fmt.Sprintf("unsupported patch operation %q", op.Op))
	}

	path := strings.TrimSpace(op.Path)
	if path == "" {
		if verb == "remove" {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeNoTarget, "remove operation requires a path")
		}
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attrs); err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "path-less patch value must be a JSON object")
		}
		keys := sortedUserPatchKeys(attrs)
		for _, k := range keys {
			if err := applyUserAttribute(u, verb, k, attrs[k]); err != nil {
				return err
			}
		}
		return nil
	}

	return applyUserAttribute(u, verb, path, op.Value)
}

// sortedUserPatchKeys returns keys in deterministic order with explicit displayName
// applied after name and name.formatted so explicit displayName always wins.
func sortedUserPatchKeys(attrs map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		li := normalizePatchPath(keys[i])
		lj := normalizePatchPath(keys[j])
		if li == "displayname" && lj != "displayname" {
			return false
		}
		if lj == "displayname" && li != "displayname" {
			return true
		}
		if li != lj {
			return li < lj
		}
		return keys[i] < keys[j]
	})
	return keys
}

func applyUserAttribute(u *scim.UserMapping, verb, rawPath string, rawValue json.RawMessage) error {
	path := normalizePatchPath(rawPath)

	if verb == "remove" {
		switch path {
		case "externalid":
			u.ExternalID = ""
		case "displayname":
			u.DisplayName = ""
		case "name.givenname":
			u.GivenName = ""
		case "name.familyname":
			u.FamilyName = ""
		case "name":
			u.GivenName = ""
			u.FamilyName = ""
		case "emails", "emails.value":
			if shouldApplyEmailPatchPath(rawPath, u.Email) {
				u.Email = ""
			}
		case "username":
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "cannot remove required userName")
		}
		return nil
	}

	switch path {
	case "active":
		b, err := scim.ParseFlexibleBool(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "active must be a boolean")
		}
		u.Active = b
	case "username":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "userName must be a string")
		}
		u.UserName = strings.TrimSpace(s)
	case "externalid":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "externalId must be a string")
		}
		u.ExternalID = strings.TrimSpace(s)
	case "displayname":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "displayName must be a string")
		}
		u.DisplayName = strings.TrimSpace(s)
	case "name.givenname":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "name.givenName must be a string")
		}
		u.GivenName = strings.TrimSpace(s)
	case "name.familyname":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "name.familyName must be a string")
		}
		u.FamilyName = strings.TrimSpace(s)
	case "name.formatted":
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "name.formatted must be a string")
		}
		if strings.TrimSpace(s) != "" {
			u.DisplayName = strings.TrimSpace(s)
		}
	case "name":
		var n scim.Name
		if err := json.Unmarshal(rawValue, &n); err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "name must be an object")
		}
		if n.GivenName != "" || verb == "replace" {
			u.GivenName = strings.TrimSpace(n.GivenName)
		}
		if n.FamilyName != "" || verb == "replace" {
			u.FamilyName = strings.TrimSpace(n.FamilyName)
		}
		if strings.TrimSpace(n.Formatted) != "" && u.DisplayName == "" {
			u.DisplayName = strings.TrimSpace(n.Formatted)
		}
	case "emails.value":
		if !shouldApplyEmailPatchPath(rawPath, u.Email) {
			return nil
		}
		s, err := parseJSONString(rawValue)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "emails value must be a string")
		}
		u.Email = strings.TrimSpace(s)
	case "emails":
		if !shouldApplyEmailPatchPath(rawPath, u.Email) {
			return nil
		}
		var emails []scim.Email
		if err := json.Unmarshal(rawValue, &emails); err != nil {
			var single scim.Email
			if singleErr := json.Unmarshal(rawValue, &single); singleErr != nil {
				return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "emails must be an array or email object")
			}
			emails = []scim.Email{single}
		}
		if extracted := scim.ExtractPrimaryEmail(&scim.User{Emails: emails}); extracted != "" {
			u.Email = extracted
		}
	}
	return nil
}

func applyGroupPatchOp(g *scim.GroupMapping, op scim.PatchOperation) error {
	verb := strings.ToLower(strings.TrimSpace(op.Op))
	switch verb {
	case "add", "replace", "remove":
	default:
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, fmt.Sprintf("unsupported patch operation %q", op.Op))
	}

	rawPath := strings.TrimSpace(op.Path)
	if rawPath == "" {
		if verb == "remove" {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeNoTarget, "remove operation requires a path")
		}
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attrs); err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "path-less patch value must be a JSON object")
		}
		keys := make([]string, 0, len(attrs))
		for k := range attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := applyGroupPatchOp(g, scim.PatchOperation{Op: verb, Path: k, Value: attrs[k]}); err != nil {
				return err
			}
		}
		return nil
	}

	if memberID, isFilter, err := scim.ParseMemberRemoveFilter(rawPath); isFilter {
		if err != nil {
			return err
		}
		if verb == "remove" {
			g.MemberIDs = removeString(g.MemberIDs, memberID)
			return nil
		}
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidPath, fmt.Sprintf("filter path %q only supports remove", rawPath))
	}

	path := normalizePatchPath(rawPath)
	switch path {
	case "displayname":
		if verb == "remove" {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "displayName cannot be removed")
		}
		s, err := parseJSONString(op.Value)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "displayName must be a string")
		}
		g.DisplayName = strings.TrimSpace(s)
	case "externalid":
		if verb == "remove" {
			g.ExternalID = ""
			return nil
		}
		s, err := parseJSONString(op.Value)
		if err != nil {
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "externalId must be a string")
		}
		g.ExternalID = strings.TrimSpace(s)
	case "members":
		return applyGroupMembersPatch(g, verb, op.Value)
	}
	return nil
}

func applyGroupMembersPatch(g *scim.GroupMapping, verb string, rawValue json.RawMessage) error {
	trimmed := strings.TrimSpace(string(rawValue))
	if verb == "remove" && (trimmed == "" || trimmed == "null") {
		g.MemberIDs = []string{}
		return nil
	}

	members, err := parsePatchMembers(rawValue)
	if err != nil {
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "members must be an array of member objects")
	}

	switch verb {
	case "add":
		g.MemberIDs = unionStrings(g.MemberIDs, members)
	case "replace":
		g.MemberIDs = dedupeStrings(members)
	case "remove":
		for _, id := range members {
			g.MemberIDs = removeString(g.MemberIDs, id)
		}
	}
	return nil
}

func parsePatchMembers(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return []string{}, nil
	}
	var list []scim.GroupMember
	if err := json.Unmarshal(raw, &list); err == nil {
		return extractMemberIDs(list), nil
	}
	var single scim.GroupMember
	if err := json.Unmarshal(raw, &single); err == nil && strings.TrimSpace(single.Value) != "" {
		return []string{strings.TrimSpace(single.Value)}, nil
	}
	var strList []string
	if err := json.Unmarshal(raw, &strList); err == nil {
		return dedupeStrings(strList), nil
	}
	return nil, errors.New("invalid member payload")
}

func shouldApplyEmailPatchPath(rawPath, currentEmail string) bool {
	trimmed := strings.TrimSpace(rawPath)
	lower := strings.ToLower(trimmed)
	prefix := strings.ToLower(scim.SchemaUser) + ":"
	if strings.HasPrefix(lower, prefix) {
		trimmed = trimmed[len(prefix):]
		lower = lower[len(prefix):]
	}

	idx := strings.IndexByte(lower, '[')
	if idx < 0 {
		return true
	}
	end := strings.IndexByte(trimmed[idx:], ']')
	if end < 0 {
		return false
	}

	selector := strings.TrimSpace(trimmed[idx+1 : idx+end])
	if selector == "" {
		return false
	}
	node, err := scim.ParseFilter(selector)
	if err != nil || node == nil {
		return false
	}
	return node.Match(func(attr string) []string {
		switch attr {
		case "type":
			return []string{"work"}
		case "primary":
			return []string{"true"}
		case "value":
			if currentEmail == "" {
				return nil
			}
			return []string{currentEmail}
		default:
			return nil
		}
	})
}

func normalizePatchPath(rawPath string) string {
	lower := strings.ToLower(strings.TrimSpace(rawPath))
	lower = strings.TrimPrefix(lower, strings.ToLower(scim.SchemaUser)+":")
	lower = strings.TrimPrefix(lower, strings.ToLower(scim.SchemaGroup)+":")
	if idx := strings.IndexByte(lower, '['); idx >= 0 {
		if end := strings.IndexByte(lower[idx:], ']'); end >= 0 {
			return lower[:idx] + lower[idx+end+1:]
		}
	}
	return lower
}

func parseJSONString(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func validateSCIMGroupName(name string) error {
	if name == "" {
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "displayName is required")
	}
	if strings.EqualFold(name, types.GroupAllName) {
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "group name \"All\" is reserved")
	}
	return nil
}

func extractMemberIDs(members []scim.GroupMember) []string {
	ids := make([]string, 0, len(members))
	for _, member := range members {
		if id := strings.TrimSpace(member.Value); id != "" {
			ids = append(ids, id)
		}
	}
	return dedupeStrings(ids)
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
		if _, ok := seen[trimmed]; ok {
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

func removeString(items []string, target string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

func paginateBounds(total, startIndex, count int) (int, int) {
	if startIndex < 1 {
		startIndex = 1
	}
	if count < 0 {
		count = scim.DefaultPageSize
	}
	if count > scim.MaxPageSize {
		count = scim.MaxPageSize
	}
	start := startIndex - 1
	if start >= total || count == 0 {
		return 0, 0
	}
	end := start + count
	if end > total {
		end = total
	}
	return start, end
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

func toSCIMError(err error) *scim.ProtocolError {
	if err == nil {
		return nil
	}
	var protoErr *scim.ProtocolError
	if errors.As(err, &protoErr) {
		return protoErr
	}
	if s, ok := status.FromError(err); ok {
		switch s.Type() {
		case status.NotFound:
			return scim.NewProtocolError(http.StatusNotFound, "", err.Error())
		case status.AlreadyExists, status.UserAlreadyExists:
			return scim.NewProtocolError(http.StatusConflict, scim.ErrorTypeUniqueness, err.Error())
		case status.InvalidArgument, status.BadRequest:
			return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, err.Error())
		case status.PermissionDenied:
			return scim.NewProtocolError(http.StatusForbidden, "", err.Error())
		case status.Unauthorized:
			return scim.NewProtocolError(http.StatusUnauthorized, "", err.Error())
		}
	}
	return scim.NewProtocolError(http.StatusInternalServerError, "", "internal server error")
}
