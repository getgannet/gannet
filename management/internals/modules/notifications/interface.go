package notifications

import (
	"context"

	"github.com/netbirdio/netbird/management/server/activity"
)

// ValidationOptions controls optional validation behavior for notification targets.
type ValidationOptions struct {
	AllowInsecureHTTP    bool
	AllowCustomSlackHost bool
}

// Manager provides the business logic for audit notification channels and event delivery.
type Manager interface {
	ListEventTypes(ctx context.Context, accountID, userID string) (map[string]string, error)
	ListChannels(ctx context.Context, accountID, userID string) ([]*Channel, error)
	GetChannel(ctx context.Context, accountID, userID string, channelID ChannelID) (*Channel, error)
	CreateChannel(ctx context.Context, accountID, userID string, channel *Channel) (*Channel, error)
	UpdateChannel(ctx context.Context, accountID, userID string, channel *Channel) (*Channel, error)
	DeleteChannel(ctx context.Context, accountID, userID string, channelID ChannelID) error
	TestChannel(ctx context.Context, accountID, userID string, channelID ChannelID) error
	NotifyEvent(event *activity.Event)
	DeleteAccountChannels(ctx context.Context, accountID string) error
	Close()
}

// Repository persists notification channels for accounts.
type Repository interface {
	ListByAccount(ctx context.Context, accountID AccountID) ([]*Channel, error)
	ListEnabledByAccount(ctx context.Context, accountID AccountID) ([]*Channel, error)
	Get(ctx context.Context, accountID AccountID, channelID ChannelID) (*Channel, error)
	GetMetadata(ctx context.Context, accountID AccountID, channelID ChannelID) (*Channel, error)
	Create(ctx context.Context, channel *Channel) error
	Update(ctx context.Context, channel *Channel) error
	Delete(ctx context.Context, accountID AccountID, channelID ChannelID) error
	DeleteByAccount(ctx context.Context, accountID AccountID) error
}
