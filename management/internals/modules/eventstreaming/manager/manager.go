// Package manager implements the event streaming manager and HTTP API handlers.
package manager

import (
	"context"
	"maps"
	"strconv"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/shared/management/status"
)

type managerImpl struct {
	repo               eventstreaming.Repository
	sink               eventstreaming.EventSink
	accountManager     account.Manager
	permissionsManager permissions.Manager
	validationOpts     eventstreaming.ValidationOptions
}

// NewManager returns an event streaming manager backed by repo and sink.
func NewManager(
	repo eventstreaming.Repository,
	sink eventstreaming.EventSink,
	accountManager account.Manager,
	permissionsManager permissions.Manager,
	validationOpts eventstreaming.ValidationOptions,
) eventstreaming.Manager {
	return &managerImpl{
		repo:               repo,
		sink:               sink,
		accountManager:     accountManager,
		permissionsManager: permissionsManager,
		validationOpts:     validationOpts,
	}
}

// ListIntegrations returns all event streaming integrations for accountID with secrets masked.
func (m *managerImpl) ListIntegrations(ctx context.Context, accountID, userID string) ([]*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	items, err := m.repo.ListByAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}

	masked := make([]*eventstreaming.Integration, 0, len(items))
	for _, item := range items {
		masked = append(masked, item.MaskedCopy())
	}
	return masked, nil
}

// GetIntegration returns a single event streaming integration with secrets masked.
func (m *managerImpl) GetIntegration(ctx context.Context, accountID, userID string, id eventstreaming.IntegrationID) (*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	item, err := m.repo.Get(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	return item.MaskedCopy(), nil
}

// CreateIntegration validates, persists, and audits a new event streaming integration.
func (m *managerImpl) CreateIntegration(
	ctx context.Context,
	accountID, userID string,
	platform eventstreaming.Platform,
	config map[string]string,
	enabled bool,
) (*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, err
	}

	if err := eventstreaming.ValidateConfig(platform, config, m.validationOpts); err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}

	created, err := m.repo.Create(ctx, &eventstreaming.Integration{
		AccountID: accountID,
		Platform:  platform,
		Enabled:   enabled,
		Config:    maps.Clone(config),
	})
	if err != nil {
		return nil, err
	}

	if m.sink != nil {
		m.sink.InvalidateAccount(accountID)
	}
	m.recordAuditEvent(ctx, userID, created, activity.IntegrationCreated)
	return created.MaskedCopy(), nil
}

// UpdateIntegration merges config changes without wiping masked secrets, validates,
// persists, and audits the updated integration.
func (m *managerImpl) UpdateIntegration(
	ctx context.Context,
	accountID, userID string,
	id eventstreaming.IntegrationID,
	config map[string]string,
	enabled bool,
) (*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}

	existing, err := m.repo.Get(ctx, accountID, id)
	if err != nil {
		return nil, err
	}

	merged, err := eventstreaming.MergeConfig(existing.Platform, existing.Config, config)
	if err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}
	if err := eventstreaming.ValidateConfig(existing.Platform, merged, m.validationOpts); err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}

	updated, err := m.repo.Update(ctx, &eventstreaming.Integration{
		ID:        existing.ID,
		AccountID: existing.AccountID,
		Platform:  existing.Platform,
		Enabled:   enabled,
		Config:    merged,
	})
	if err != nil {
		return nil, err
	}

	if m.sink != nil {
		m.sink.InvalidateAccount(accountID)
	}
	m.recordAuditEvent(ctx, userID, updated, activity.IntegrationUpdated)
	return updated.MaskedCopy(), nil
}

// DeleteIntegration removes an event streaming integration and emits an audit event.
func (m *managerImpl) DeleteIntegration(ctx context.Context, accountID, userID string, id eventstreaming.IntegrationID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Delete)
	if err != nil {
		return err
	}

	existing, err := m.repo.Get(ctx, accountID, id)
	if err != nil {
		return err
	}

	if err := m.repo.Delete(ctx, accountID, id); err != nil {
		return err
	}

	if m.sink != nil {
		m.sink.InvalidateAccount(accountID)
	}
	m.recordAuditEvent(ctx, userID, existing, activity.IntegrationDeleted)
	return nil
}

// DeleteAccountIntegrations removes all event streaming integrations belonging to accountID.
// Intended for use as an account deletion hook.
func (m *managerImpl) DeleteAccountIntegrations(ctx context.Context, accountID string) error {
	if err := m.repo.DeleteByAccount(ctx, accountID); err != nil {
		return err
	}
	if m.sink != nil {
		m.sink.InvalidateAccount(accountID)
	}
	return nil
}

func (m *managerImpl) validatePermission(ctx context.Context, accountID, userID string, op operations.Operation) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	allowed, ctx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.EventStreaming, op)
	if err != nil {
		return ctx, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return ctx, status.NewPermissionDeniedError()
	}
	return ctx, nil
}

func (m *managerImpl) recordAuditEvent(ctx context.Context, userID string, integration *eventstreaming.Integration, code activity.Activity) {
	if m.accountManager == nil || integration == nil {
		return
	}
	targetID := strconv.FormatInt(int64(integration.ID), 10)
	m.accountManager.StoreEvent(ctx, userID, targetID, integration.AccountID, code, integration.EventMeta())
}
