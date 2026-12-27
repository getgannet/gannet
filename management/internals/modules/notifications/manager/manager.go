package manager

import (
	"context"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/shared/management/status"
)

type managerImpl struct {
	repo               notifications.Repository
	permissionsManager permissions.Manager
	accountManager     account.Manager
	sender             Sender
	worker             *Worker
	validationOpts     notifications.ValidationOptions
}

// NewManager creates a notification manager with its asynchronous delivery worker.
// Call Close on shutdown to stop the worker cleanly.
func NewManager(
	repo notifications.Repository,
	permissionsManager permissions.Manager,
	accountManager account.Manager,
	cfg Config,
) notifications.Manager {
	return NewManagerWithSender(repo, permissionsManager, accountManager, cfg, NewDispatcher(cfg))
}

// NewManagerWithSender creates a notification manager using the supplied Sender.
func NewManagerWithSender(
	repo notifications.Repository,
	permissionsManager permissions.Manager,
	accountManager account.Manager,
	cfg Config,
	sender Sender,
) notifications.Manager {
	cfg = cfg.withDefaults()
	return &managerImpl{
		repo:               repo,
		permissionsManager: permissionsManager,
		accountManager:     accountManager,
		sender:             sender,
		worker:             NewWorker(repo, sender, cfg),
		validationOpts: notifications.ValidationOptions{
			AllowInsecureHTTP:    cfg.AllowHTTPWebhooks,
			AllowCustomSlackHost: cfg.AllowCustomSlackHost,
		},
	}
}

// ListEventTypes returns all supported notification event type codes and descriptions.
func (m *managerImpl) ListEventTypes(ctx context.Context, accountID, userID string) (map[string]string, error) {
	if _, err := m.validatePermission(ctx, accountID, userID, operations.Read); err != nil {
		return nil, err
	}
	return notifications.SupportedEventTypes(), nil
}

// ListChannels returns all notification channels for the account with secrets masked.
func (m *managerImpl) ListChannels(ctx context.Context, accountID, userID string) ([]*notifications.Channel, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	channels, err := m.repo.ListByAccount(ctx, notifications.AccountID(accountID))
	if err != nil {
		return nil, err
	}

	masked := make([]*notifications.Channel, 0, len(channels))
	for _, ch := range channels {
		masked = append(masked, ch.MaskedCopy())
	}
	return masked, nil
}

// GetChannel returns a single notification channel for the account with secrets masked.
func (m *managerImpl) GetChannel(ctx context.Context, accountID, userID string, channelID notifications.ChannelID) (*notifications.Channel, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Read)
	if err != nil {
		return nil, err
	}

	ch, err := m.repo.GetMetadata(ctx, notifications.AccountID(accountID), channelID)
	if err != nil {
		return nil, err
	}
	return ch.MaskedCopy(), nil
}

// CreateChannel validates, encrypts, and stores a new notification channel.
func (m *managerImpl) CreateChannel(ctx context.Context, accountID, userID string, channel *notifications.Channel) (*notifications.Channel, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Create)
	if err != nil {
		return nil, err
	}
	if channel == nil {
		return nil, status.Errorf(status.InvalidArgument, "notification channel payload is required")
	}

	ch := channel.Copy()
	ch.ID = notifications.ChannelID(xid.New().String())
	ch.AccountID = notifications.AccountID(accountID)

	if err := ch.Validate(m.validationOpts); err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}

	if err := m.repo.Create(ctx, ch); err != nil {
		return nil, err
	}
	m.invalidateAccountCache(ch.AccountID)

	if m.accountManager != nil {
		m.accountManager.StoreEvent(ctx, userID, string(ch.ID), accountID, activity.IntegrationCreated, ch.EventMeta())
	}
	return ch.MaskedCopy(), nil
}

// UpdateChannel updates an existing notification channel while preserving masked
// or omitted secrets from the stored record. When the stored record cannot be
// decrypted, supplying fresh non-masked credentials recovers it cleanly.
func (m *managerImpl) UpdateChannel(ctx context.Context, accountID, userID string, channel *notifications.Channel) (*notifications.Channel, error) {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return nil, err
	}
	if channel == nil {
		return nil, status.Errorf(status.InvalidArgument, "notification channel payload is required")
	}

	existing, err := m.repo.GetMetadata(ctx, notifications.AccountID(accountID), channel.ID)
	if err != nil {
		return nil, err
	}

	if channel.Type != "" && channel.Type != existing.Type {
		return nil, status.Errorf(status.InvalidArgument, "notification channel type cannot be changed")
	}

	ch := channel.Copy()
	ch.Type = existing.Type
	ch.AccountID = notifications.AccountID(accountID)
	ch.CreatedAt = existing.CreatedAt
	if existing.ConfigCorrupted {
		if err := ch.HasMaskedPlaceholders(); err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
	} else {
		if err := ch.MergeSecretsFrom(existing); err != nil {
			return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
		}
	}

	if err := ch.Validate(m.validationOpts); err != nil {
		return nil, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}

	if err := m.repo.Update(ctx, ch); err != nil {
		return nil, err
	}
	m.invalidateAccountCache(ch.AccountID)

	if m.accountManager != nil {
		m.accountManager.StoreEvent(ctx, userID, string(ch.ID), accountID, activity.IntegrationUpdated, ch.EventMeta())
	}
	return ch.MaskedCopy(), nil
}

// DeleteChannel deletes a notification channel belonging to the account.
// Uses GetMetadata so undecryptable channels can always be deleted cleanly.
func (m *managerImpl) DeleteChannel(ctx context.Context, accountID, userID string, channelID notifications.ChannelID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Delete)
	if err != nil {
		return err
	}

	existing, err := m.repo.GetMetadata(ctx, notifications.AccountID(accountID), channelID)
	if err != nil {
		return err
	}

	if err := m.repo.Delete(ctx, notifications.AccountID(accountID), channelID); err != nil {
		return err
	}
	m.invalidateAccountCache(notifications.AccountID(accountID))

	if m.accountManager != nil {
		m.accountManager.StoreEvent(ctx, userID, string(channelID), accountID, activity.IntegrationDeleted, existing.EventMeta())
	}
	return nil
}

// TestChannel sends a synchronous test notification through the specified channel.
func (m *managerImpl) TestChannel(ctx context.Context, accountID, userID string, channelID notifications.ChannelID) error {
	ctx, err := m.validatePermission(ctx, accountID, userID, operations.Update)
	if err != nil {
		return err
	}

	ch, err := m.repo.Get(ctx, notifications.AccountID(accountID), channelID)
	if err != nil {
		return err
	}
	if !ch.HasDeliveryTarget() {
		return status.Errorf(status.InvalidArgument, "notification channel target is not configured")
	}

	payload := notifications.NewTestPayload(notifications.AccountID(accountID), channelID, userID)
	if err := m.sender.Send(ctx, ch, payload); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":   accountID,
			"channel_id":   channelID,
			"channel_type": ch.Type,
		}).Warnf("test notification delivery failed: %v", sanitizeTransportError("deliver test notification", err))
		return status.Errorf(status.Internal, "test notification delivery failed; check server logs for details")
	}
	return nil
}

// NotifyEvent enqueues an audit activity event for asynchronous notification delivery.
func (m *managerImpl) NotifyEvent(event *activity.Event) {
	if m.worker == nil {
		return
	}
	m.worker.Enqueue(event)
}

// DeleteAccountChannels removes all notification channels owned by accountID.
func (m *managerImpl) DeleteAccountChannels(ctx context.Context, accountID string) error {
	aid := notifications.AccountID(accountID)
	m.invalidateAccountCache(aid)
	return m.repo.DeleteByAccount(ctx, aid)
}

func (m *managerImpl) invalidateAccountCache(accountID notifications.AccountID) {
	if m.worker != nil {
		m.worker.InvalidateAccount(accountID)
	}
}

// Close stops the asynchronous delivery worker. It is idempotent.
func (m *managerImpl) Close() {
	if m.worker != nil {
		m.worker.Stop()
	}
}

func (m *managerImpl) validatePermission(ctx context.Context, accountID, userID string, op operations.Operation) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	allowed, ctx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Settings, op)
	if err != nil {
		return ctx, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return ctx, status.NewPermissionDeniedError()
	}
	return ctx, nil
}
