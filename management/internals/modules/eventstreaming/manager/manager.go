// Package manager implements the event streaming manager and HTTP API handlers.
package manager

import (
	"context"
	"maps"
	"strconv"
	"sync"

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

	mu        sync.RWMutex
	onChanged func(ctx context.Context, accountID string)
}

// SetOnIntegrationChanged registers an optional callback invoked after an account's
// event streaming integrations are created, updated, or deleted.
func (m *managerImpl) SetOnIntegrationChanged(fn func(ctx context.Context, accountID string)) {
	m.mu.Lock()
	m.onChanged = fn
	m.mu.Unlock()
}

func (m *managerImpl) invalidateAccount(ctx context.Context, accountID string) {
	if m.sink != nil {
		m.sink.InvalidateAccount(accountID)
	}
	m.mu.RLock()
	cb := m.onChanged
	m.mu.RUnlock()
	if cb != nil {
		cb(ctx, accountID)
	}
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

	item, err := m.repo.GetMetadata(ctx, accountID, id)
	if err != nil {
		return nil, err
	}
	return item.MaskedCopy(), nil
}

// CreateIntegration validates, persists, and audits a new event streaming integration.
func (m *managerImpl) CreateIntegration(
	ctx context.Context,
	accountID, userID string,
	input eventstreaming.CreateIntegrationInput,
) (*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, err
	}

	name, err := eventstreaming.ValidateName(input.Name)
	if err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}

	eventTypes, err := eventstreaming.NormalizeEventTypes(input.EventTypes)
	if err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}

	if err := eventstreaming.ValidateConfig(input.Platform, input.Config, m.validationOpts); err != nil {
		return nil, status.Errorf(status.BadRequest, "%s", err.Error())
	}

	created, err := m.repo.Create(ctx, &eventstreaming.Integration{
		AccountID:  accountID,
		Name:       name,
		Platform:   input.Platform,
		Enabled:    input.Enabled,
		EventTypes: eventTypes,
		Config:     maps.Clone(input.Config),
	})
	if err != nil {
		return nil, err
	}

	m.invalidateAccount(ctx, accountID)
	m.recordAuditEvent(ctx, userID, created, activity.IntegrationCreated)
	return created.MaskedCopy(), nil
}

// UpdateIntegration merges config changes without wiping masked secrets, validates,
// persists, and audits the updated integration. When Config is omitted or empty,
// the existing encrypted configuration is preserved.
func (m *managerImpl) UpdateIntegration(
	ctx context.Context,
	accountID, userID string,
	id eventstreaming.IntegrationID,
	input eventstreaming.UpdateIntegrationInput,
) (*eventstreaming.Integration, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}

	existing, err := m.repo.GetMetadata(ctx, accountID, id)
	if err != nil {
		return nil, err
	}

	name := existing.Name
	if input.Name != nil {
		name, err = eventstreaming.ValidateName(*input.Name)
		if err != nil {
			return nil, status.Errorf(status.BadRequest, "%s", err.Error())
		}
	}

	enabled := existing.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}

	eventTypes := existing.EffectiveEventTypes()
	if input.EventTypes != nil {
		eventTypes, err = eventstreaming.ValidateExplicitEventTypes(*input.EventTypes)
		if err != nil {
			return nil, status.Errorf(status.BadRequest, "%s", err.Error())
		}
	}

	var updated *eventstreaming.Integration
	if len(input.Config) == 0 {
		if existing.ConfigCorrupted && enabled {
			return nil, status.Errorf(status.BadRequest, "integration config cannot be decrypted; provide a new config to re-enable")
		}
		updated, err = m.repo.UpdateMetadata(ctx, &eventstreaming.Integration{
			ID:         existing.ID,
			AccountID:  existing.AccountID,
			Name:       name,
			Platform:   existing.Platform,
			Enabled:    enabled,
			EventTypes: eventTypes,
		})
	} else {
		var merged map[string]string
		if existing.ConfigCorrupted {
			merged = maps.Clone(input.Config)
		} else {
			merged, err = eventstreaming.MergeConfig(existing.Platform, existing.Config, input.Config)
			if err != nil {
				return nil, status.Errorf(status.BadRequest, "%s", err.Error())
			}
		}
		if err := eventstreaming.ValidateConfig(existing.Platform, merged, m.validationOpts); err != nil {
			return nil, status.Errorf(status.BadRequest, "%s", err.Error())
		}
		updated, err = m.repo.Update(ctx, &eventstreaming.Integration{
			ID:         existing.ID,
			AccountID:  existing.AccountID,
			Name:       name,
			Platform:   existing.Platform,
			Enabled:    enabled,
			EventTypes: eventTypes,
			Config:     merged,
		})
	}
	if err != nil {
		return nil, err
	}

	m.invalidateAccount(ctx, accountID)
	m.recordAuditEvent(ctx, userID, updated, activity.IntegrationUpdated)
	return updated.MaskedCopy(), nil
}

// DeleteIntegration removes an event streaming integration and emits an audit event.
// Uses GetMetadata so undecryptable integrations can always be deleted cleanly.
func (m *managerImpl) DeleteIntegration(ctx context.Context, accountID, userID string, id eventstreaming.IntegrationID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Delete)
	if err != nil {
		return err
	}

	existing, err := m.repo.GetMetadata(ctx, accountID, id)
	if err != nil {
		return err
	}

	if err := m.repo.Delete(ctx, accountID, id); err != nil {
		return err
	}

	m.invalidateAccount(ctx, accountID)
	m.recordAuditEvent(ctx, userID, existing, activity.IntegrationDeleted)
	return nil
}

// DeleteAccountIntegrations removes all event streaming integrations belonging to accountID.
// Intended for use as an account deletion hook.
func (m *managerImpl) DeleteAccountIntegrations(ctx context.Context, accountID string) error {
	if err := m.repo.DeleteByAccount(ctx, accountID); err != nil {
		return err
	}
	m.invalidateAccount(ctx, accountID)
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
