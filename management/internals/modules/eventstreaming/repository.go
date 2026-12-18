package eventstreaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

const encryptedConfigPrefix = "enc:v1:"

type sqlRepository struct {
	conn         *db.Conn
	db           *gorm.DB
	fieldEncrypt *crypt.FieldEncrypt
}

// NewRepository returns an event streaming repository backed by conn.
// When fieldEncrypt is non-nil, integration configs are encrypted with AES-GCM at rest.
func NewRepository(conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) Repository {
	return &sqlRepository{
		conn:         conn,
		db:           conn.DB(nil),
		fieldEncrypt: fieldEncrypt,
	}
}

func (r *sqlRepository) ListByAccount(ctx context.Context, accountID string) ([]*Integration, error) {
	var records []*Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ?", accountID).
		Order("id ASC").
		Find(&records).Error
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list event streaming integrations: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list event streaming integrations")
	}

	return r.decryptAll(ctx, records)
}

func (r *sqlRepository) ListEnabledByAccount(ctx context.Context, accountID string) ([]*Integration, error) {
	var records []*Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND enabled = ?", accountID, true).
		Order("id ASC").
		Find(&records).Error
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list enabled event streaming integrations: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list enabled event streaming integrations")
	}

	return r.decryptAll(ctx, records)
}

func (r *sqlRepository) Get(ctx context.Context, accountID string, id IntegrationID) (*Integration, error) {
	var record Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, id).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, NewNotFoundError(id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":     accountID,
			"integration_id": id,
		}).Errorf("get event streaming integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get event streaming integration")
	}

	if err := r.populateDecryptedConfig(&record); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":     accountID,
			"integration_id": id,
		}).Errorf("decrypt event streaming integration config: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load event streaming integration")
	}
	return &record, nil
}

func (r *sqlRepository) Create(ctx context.Context, integration *Integration) (*Integration, error) {
	now := time.Now().UTC()
	encrypted, err := r.encryptConfig(integration.Config)
	if err != nil {
		log.WithContext(ctx).WithField("account_id", integration.AccountID).Errorf("encrypt event streaming integration config: %v", err)
		return nil, status.Errorf(status.Internal, "failed to encrypt event streaming integration config")
	}

	record := &Integration{
		AccountID:       integration.AccountID,
		Platform:        integration.Platform,
		Enabled:         integration.Enabled,
		EncryptedConfig: encrypted,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := r.db.WithContext(ctx).Create(record).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", integration.AccountID).Errorf("create event streaming integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to create event streaming integration")
	}

	record.Config = maps.Clone(integration.Config)
	if record.Config == nil {
		record.Config = map[string]string{}
	}
	return record, nil
}

func (r *sqlRepository) Update(ctx context.Context, integration *Integration) (*Integration, error) {
	now := time.Now().UTC()
	encrypted, err := r.encryptConfig(integration.Config)
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":     integration.AccountID,
			"integration_id": integration.ID,
		}).Errorf("encrypt event streaming integration config: %v", err)
		return nil, status.Errorf(status.Internal, "failed to encrypt event streaming integration config")
	}

	updates := map[string]any{
		"enabled":    integration.Enabled,
		"config":     encrypted,
		"updated_at": now,
	}
	result := r.db.WithContext(ctx).
		Model(&Integration{}).
		Where("account_id = ? AND id = ?", integration.AccountID, integration.ID).
		Updates(updates)
	if result.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":     integration.AccountID,
			"integration_id": integration.ID,
		}).Errorf("update event streaming integration: %v", result.Error)
		return nil, status.Errorf(status.Internal, "failed to update event streaming integration")
	}
	if result.RowsAffected == 0 {
		return nil, NewNotFoundError(integration.ID)
	}

	return r.Get(ctx, integration.AccountID, integration.ID)
}

func (r *sqlRepository) Delete(ctx context.Context, accountID string, id IntegrationID) error {
	result := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, id).
		Delete(&Integration{})
	if result.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{
			"account_id":     accountID,
			"integration_id": id,
		}).Errorf("delete event streaming integration: %v", result.Error)
		return status.Errorf(status.Internal, "failed to delete event streaming integration")
	}
	if result.RowsAffected == 0 {
		return NewNotFoundError(id)
	}
	return nil
}

func (r *sqlRepository) DeleteByAccount(ctx context.Context, accountID string) error {
	if err := r.db.WithContext(ctx).Where("account_id = ?", accountID).Delete(&Integration{}).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("delete account event streaming integrations: %v", err)
		return status.Errorf(status.Internal, "failed to delete account event streaming integrations")
	}
	return nil
}

func (r *sqlRepository) decryptAll(ctx context.Context, records []*Integration) ([]*Integration, error) {
	for _, rec := range records {
		if err := r.populateDecryptedConfig(rec); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{
				"account_id":     rec.AccountID,
				"integration_id": rec.ID,
			}).Errorf("decrypt event streaming integration config: %v", err)
			return nil, status.Errorf(status.Internal, "failed to load event streaming integrations")
		}
	}
	return records, nil
}

func (r *sqlRepository) encryptConfig(cfg map[string]string) (string, error) {
	if cfg == nil {
		cfg = map[string]string{}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("marshal config: %w", err)
	}
	if r.fieldEncrypt == nil {
		return "", errors.New("encryption key is required to store event streaming config")
	}
	ciphertext, err := r.fieldEncrypt.Encrypt(string(raw))
	if err != nil {
		return "", fmt.Errorf("encrypt config: %w", err)
	}
	return encryptedConfigPrefix + ciphertext, nil
}

func (r *sqlRepository) populateDecryptedConfig(record *Integration) error {
	raw := record.EncryptedConfig
	if raw == "" {
		record.Config = map[string]string{}
		return nil
	}
	if strings.HasPrefix(raw, encryptedConfigPrefix) {
		if r.fieldEncrypt == nil {
			return errors.New("encryption key is required to decrypt event streaming config")
		}
		decrypted, err := r.fieldEncrypt.Decrypt(strings.TrimPrefix(raw, encryptedConfigPrefix))
		if err != nil {
			return fmt.Errorf("decrypt config: %w", err)
		}
		raw = decrypted
	}

	var cfg map[string]string
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("unmarshal config: %w", err)
	}
	if cfg == nil {
		cfg = map[string]string{}
	}
	record.Config = cfg
	return nil
}
