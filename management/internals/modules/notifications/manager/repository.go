package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

type sqlRepository struct {
	db           *gorm.DB
	fieldEncrypt *crypt.FieldEncrypt
}

// NewRepository returns a SQLite/PostgreSQL notification channel repository backed by conn.
// fieldEncrypt is required to persist or load channel target credentials at rest with AES-GCM.
func NewRepository(conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) notifications.Repository {
	return &sqlRepository{
		db:           conn.DB(nil),
		fieldEncrypt: fieldEncrypt,
	}
}

func (r *sqlRepository) ListByAccount(ctx context.Context, accountID notifications.AccountID) ([]*notifications.Channel, error) {
	var channels []*notifications.Channel
	if err := r.db.WithContext(ctx).
		Where("account_id = ?", accountID).
		Order("created_at ASC, id ASC").
		Find(&channels).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list notification channels: %v", err)
		return nil, status.Errorf(status.Internal, "list notification channels")
	}

	for _, ch := range channels {
		if err := r.decryptTarget(ch); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": ch.ID}).Errorf("decrypt notification channel config: %v", err)
			ch.Target = nil
			ch.ConfigCorrupted = true
		}
	}
	return channels, nil
}

func (r *sqlRepository) ListEnabledByAccount(ctx context.Context, accountID notifications.AccountID) ([]*notifications.Channel, error) {
	var channels []*notifications.Channel
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND enabled = ?", accountID, true).
		Order("created_at ASC, id ASC").
		Find(&channels).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list enabled notification channels: %v", err)
		return nil, status.Errorf(status.Internal, "list notification channels")
	}

	healthy := make([]*notifications.Channel, 0, len(channels))
	for _, ch := range channels {
		if err := r.decryptTarget(ch); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": ch.ID}).Errorf("decrypt notification channel config, skipping delivery: %v", err)
			continue
		}
		healthy = append(healthy, ch)
	}
	return healthy, nil
}

func (r *sqlRepository) Get(ctx context.Context, accountID notifications.AccountID, channelID notifications.ChannelID) (*notifications.Channel, error) {
	ch, err := r.getRaw(ctx, accountID, channelID)
	if err != nil {
		return nil, err
	}

	if err := r.decryptTarget(ch); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": channelID}).Errorf("decrypt notification channel config: %v", err)
		return nil, status.Errorf(status.Internal, "load notification channel")
	}
	return ch, nil
}

func (r *sqlRepository) GetMetadata(ctx context.Context, accountID notifications.AccountID, channelID notifications.ChannelID) (*notifications.Channel, error) {
	ch, err := r.getRaw(ctx, accountID, channelID)
	if err != nil {
		return nil, err
	}

	if err := r.decryptTarget(ch); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": channelID}).Errorf("decrypt notification channel config (returning metadata only): %v", err)
		ch.Target = nil
		ch.ConfigCorrupted = true
	}
	return ch, nil
}

func (r *sqlRepository) getRaw(ctx context.Context, accountID notifications.AccountID, channelID notifications.ChannelID) (*notifications.Channel, error) {
	var ch notifications.Channel
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, channelID).
		Take(&ch).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, notifications.NewNotFoundError(channelID)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": channelID}).Errorf("get notification channel: %v", err)
		return nil, status.Errorf(status.Internal, "get notification channel")
	}
	return &ch, nil
}

func (r *sqlRepository) Create(ctx context.Context, channel *notifications.Channel) error {
	row := channel.Copy()
	if err := r.encryptTarget(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": channel.AccountID, "channel_id": channel.ID}).Errorf("failed to encrypt notification channel config: %v", err)
		return status.Errorf(status.Internal, "failed to create notification channel")
	}

	if err := r.db.WithContext(ctx).Create(row).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": channel.AccountID, "channel_id": channel.ID}).Errorf("failed to create notification channel: %v", err)
		return status.Errorf(status.Internal, "failed to create notification channel")
	}

	channel.CreatedAt = row.CreatedAt
	channel.UpdatedAt = row.UpdatedAt
	return nil
}

func (r *sqlRepository) Update(ctx context.Context, channel *notifications.Channel) error {
	row := channel.Copy()
	if err := r.encryptTarget(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": channel.AccountID, "channel_id": channel.ID}).Errorf("failed to encrypt notification channel config: %v", err)
		return status.Errorf(status.Internal, "failed to update notification channel")
	}

	res := r.db.WithContext(ctx).
		Model(&notifications.Channel{}).
		Where("account_id = ? AND id = ?", row.AccountID, row.ID).
		Select("name", "type", "enabled", "event_types", "config", "updated_at").
		Updates(row)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": channel.AccountID, "channel_id": channel.ID}).Errorf("failed to update notification channel: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update notification channel")
	}
	if res.RowsAffected == 0 {
		return notifications.NewNotFoundError(row.ID)
	}

	channel.UpdatedAt = row.UpdatedAt
	return nil
}

func (r *sqlRepository) Delete(ctx context.Context, accountID notifications.AccountID, channelID notifications.ChannelID) error {
	res := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, channelID).
		Delete(&notifications.Channel{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "channel_id": channelID}).Errorf("failed to delete notification channel: %v", res.Error)
		return status.Errorf(status.Internal, "failed to delete notification channel")
	}
	if res.RowsAffected == 0 {
		return notifications.NewNotFoundError(channelID)
	}
	return nil
}

func (r *sqlRepository) DeleteByAccount(ctx context.Context, accountID notifications.AccountID) error {
	if err := r.db.WithContext(ctx).
		Where("account_id = ?", accountID).
		Delete(&notifications.Channel{}).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("failed to delete notification channels for account: %v", err)
		return fmt.Errorf("delete notification channels for account %s: %w", accountID, err)
	}
	return nil
}

func (r *sqlRepository) encryptTarget(ch *notifications.Channel) error {
	if ch.Target == nil {
		ch.ConfigEncrypted = ""
		return nil
	}
	if r.fieldEncrypt == nil {
		return errors.New("field encryption is required to store notification channel targets")
	}

	raw, err := json.Marshal(ch.Target)
	if err != nil {
		return fmt.Errorf("marshal target: %w", err)
	}

	encrypted, err := r.fieldEncrypt.Encrypt(string(raw))
	if err != nil {
		return fmt.Errorf("encrypt target: %w", err)
	}
	ch.ConfigEncrypted = encrypted
	return nil
}

func (r *sqlRepository) decryptTarget(ch *notifications.Channel) error {
	if ch.ConfigEncrypted == "" {
		ch.Target = nil
		return nil
	}
	if r.fieldEncrypt == nil {
		return errors.New("field encryption is required to load notification channel targets")
	}

	plaintext, err := r.fieldEncrypt.Decrypt(ch.ConfigEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt target: %w", err)
	}

	var target notifications.ChannelTarget
	if err := json.Unmarshal([]byte(plaintext), &target); err != nil {
		return fmt.Errorf("unmarshal target: %w", err)
	}
	ch.Target = &target
	return nil
}
