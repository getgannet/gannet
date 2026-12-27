// Package manager implements persistence, administration, HTTP endpoints,
// scheduling, and directory reconciliation for pull-based IdP integrations.
package manager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	encryptedCredentialPrefix = "enc:v1:"
	pgUniqueViolation         = "23505"
)

type sqlRepository struct {
	conn         *db.Conn
	db           *gorm.DB
	fieldEncrypt *crypt.FieldEncrypt
}

// NewRepository returns a pull-based IdP repository backed by conn.
// fieldEncrypt is required for encrypting and decrypting provider credentials;
// operations fail closed when fieldEncrypt is nil.
func NewRepository(conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) idppull.Repository {
	return &sqlRepository{
		conn:         conn,
		db:           conn.DB(nil),
		fieldEncrypt: fieldEncrypt,
	}
}

func (r *sqlRepository) WithTx(tx *db.Tx) idppull.Repository {
	return &sqlRepository{
		conn:         r.conn,
		db:           r.conn.DB(tx),
		fieldEncrypt: r.fieldEncrypt,
	}
}

var integrationMetadataColumns = []string{
	"id",
	"account_id",
	"provider",
	"enabled",
	"sync_interval",
	"connector_id",
	"group_prefixes",
	"user_group_prefixes",
	"customer_id",
	"tenant_id",
	"client_id",
	"host",
	"last_synced_at",
	"created_at",
	"updated_at",
}

func (r *sqlRepository) ListIntegrations(ctx context.Context, accountID string, provider idppull.Provider) ([]*idppull.Integration, error) {
	var records []*idppull.Integration
	err := r.db.WithContext(ctx).
		Select(integrationMetadataColumns).
		Where("account_id = ? AND provider = ?", accountID, provider).
		Order("id ASC").
		Find(&records).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "provider": provider}).Errorf("list IdP pull integrations: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list IdP integrations")
	}

	return records, nil
}

func (r *sqlRepository) ListEnabledSchedules(ctx context.Context) ([]idppull.IntegrationSchedule, error) {
	var records []*idppull.Integration
	err := r.db.WithContext(ctx).
		Select("id", "account_id", "provider", "sync_interval", "last_synced_at", "created_at").
		Where("enabled = ?", true).
		Order("id ASC").
		Find(&records).Error
	if err != nil {
		log.WithContext(ctx).Errorf("list enabled IdP pull schedules: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list enabled IdP integrations")
	}

	schedules := make([]idppull.IntegrationSchedule, 0, len(records))
	for _, rec := range records {
		var lastSynced *time.Time
		if rec.LastSyncedAt != nil {
			ts := *rec.LastSyncedAt
			lastSynced = &ts
		}
		schedules = append(schedules, idppull.IntegrationSchedule{
			ID:           rec.ID,
			AccountID:    rec.AccountID,
			Provider:     rec.Provider,
			SyncInterval: rec.SyncInterval,
			LastSyncedAt: lastSynced,
			CreatedAt:    rec.CreatedAt,
		})
	}
	return schedules, nil
}

func (r *sqlRepository) GetIntegration(ctx context.Context, accountID string, id idppull.IntegrationID, provider idppull.Provider) (*idppull.Integration, error) {
	var record idppull.Integration
	err := r.db.WithContext(ctx).
		Select(integrationMetadataColumns).
		Where("account_id = ? AND id = ? AND provider = ?", accountID, id, provider).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, idppull.NewIntegrationNotFoundError(id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("get IdP pull integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get IdP integration")
	}

	return &record, nil
}

func (r *sqlRepository) GetIntegrationWithCredential(ctx context.Context, accountID string, id idppull.IntegrationID, provider idppull.Provider) (*idppull.Integration, error) {
	if r.fieldEncrypt == nil {
		return nil, status.Errorf(status.Internal, "encryption key is required to read IdP integration")
	}

	var record idppull.Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ? AND provider = ?", accountID, id, provider).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, idppull.NewIntegrationNotFoundError(id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("get IdP pull integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get IdP integration")
	}

	cred, err := r.decryptCredential(record.EncryptedCredential)
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("decrypt IdP integration credential: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load IdP integration")
	}
	record.Credential = cred
	return &record, nil
}

func (r *sqlRepository) CreateIntegration(ctx context.Context, integration *idppull.Integration) error {
	encrypted, err := r.encryptCredential(integration.Credential)
	if err != nil {
		log.WithContext(ctx).WithField("account_id", integration.AccountID).Errorf("encrypt IdP integration credential: %v", err)
		return status.Errorf(status.Internal, "failed to encrypt IdP integration credentials")
	}
	integration.EncryptedCredential = encrypted

	if err := r.db.WithContext(ctx).Create(integration).Error; err != nil {
		if isDuplicateKey(err) {
			return status.Errorf(status.AlreadyExists, "%s integration already exists for this account", integration.Provider)
		}
		log.WithContext(ctx).WithField("account_id", integration.AccountID).Errorf("create IdP pull integration: %v", err)
		return status.Errorf(status.Internal, "failed to create IdP integration")
	}
	return nil
}

func (r *sqlRepository) UpdateIntegration(ctx context.Context, integration *idppull.Integration) error {
	encrypted, err := r.encryptCredential(integration.Credential)
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "integration_id": integration.ID}).Errorf("encrypt IdP integration credential: %v", err)
		return status.Errorf(status.Internal, "failed to encrypt IdP integration credentials")
	}
	integration.EncryptedCredential = encrypted

	res := r.db.WithContext(ctx).
		Model(&idppull.Integration{}).
		Where("account_id = ? AND id = ? AND provider = ?", integration.AccountID, integration.ID, integration.Provider).
		Select(
			"enabled",
			"sync_interval",
			"connector_id",
			"group_prefixes",
			"user_group_prefixes",
			"customer_id",
			"tenant_id",
			"client_id",
			"host",
			"encrypted_credential",
			"updated_at",
		).
		Updates(integration)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "integration_id": integration.ID}).Errorf("update IdP pull integration: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update IdP integration")
	}
	if res.RowsAffected == 0 {
		return idppull.NewIntegrationNotFoundError(integration.ID)
	}
	return nil
}

func (r *sqlRepository) TouchLastSyncedAt(ctx context.Context, accountID string, id idppull.IntegrationID, syncedAt time.Time) error {
	err := r.db.WithContext(ctx).
		Model(&idppull.Integration{}).
		Where("account_id = ? AND id = ?", accountID, id).
		Update("last_synced_at", syncedAt).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("update IdP pull last_synced_at: %v", err)
		return status.Errorf(status.Internal, "failed to update IdP sync timestamp")
	}
	return nil
}

func (r *sqlRepository) DeleteIntegration(ctx context.Context, accountID string, id idppull.IntegrationID) error {
	fields := log.Fields{"account_id": accountID, "integration_id": id}

	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&idppull.SyncLog{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete IdP pull sync logs: %v", err)
		return status.Errorf(status.Internal, "failed to delete IdP integration")
	}
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&idppull.UserMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete IdP pull user mappings: %v", err)
		return status.Errorf(status.Internal, "failed to delete IdP integration")
	}
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&idppull.GroupMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete IdP pull group mappings: %v", err)
		return status.Errorf(status.Internal, "failed to delete IdP integration")
	}

	res := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, id).
		Delete(&idppull.Integration{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete IdP pull integration: %v", res.Error)
		return status.Errorf(status.Internal, "failed to delete IdP integration")
	}
	if res.RowsAffected == 0 {
		return idppull.NewIntegrationNotFoundError(id)
	}
	return nil
}

func (r *sqlRepository) AddSyncLog(ctx context.Context, entry *idppull.SyncLog, maxPerIntegration int) error {
	if err := r.db.WithContext(ctx).Create(entry).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": entry.AccountID, "integration_id": entry.IntegrationID}).Errorf("create IdP pull sync log: %v", err)
		return status.Errorf(status.Internal, "failed to record IdP sync log")
	}

	if maxPerIntegration > 0 {
		keepSubquery := r.db.WithContext(ctx).
			Model(&idppull.SyncLog{}).
			Select("id").
			Where("account_id = ? AND integration_id = ?", entry.AccountID, entry.IntegrationID).
			Order("timestamp DESC, id DESC").
			Limit(maxPerIntegration)

		if err := r.db.WithContext(ctx).
			Where("account_id = ? AND integration_id = ? AND id NOT IN (?)", entry.AccountID, entry.IntegrationID, keepSubquery).
			Delete(&idppull.SyncLog{}).Error; err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": entry.AccountID, "integration_id": entry.IntegrationID}).Warnf("prune IdP pull sync logs: %v", err)
		}
	}
	return nil
}

func (r *sqlRepository) ListSyncLogs(ctx context.Context, accountID string, integrationID idppull.IntegrationID, limit int) ([]*idppull.SyncLog, error) {
	query := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("timestamp DESC, id DESC")
	if limit > 0 {
		query = query.Limit(limit)
	}
	var logs []*idppull.SyncLog
	if err := query.Find(&logs).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list IdP pull sync logs: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list IdP sync logs")
	}
	return logs, nil
}

func (r *sqlRepository) ListUserMappings(ctx context.Context, accountID string, integrationID idppull.IntegrationID) ([]*idppull.UserMapping, error) {
	var mappings []*idppull.UserMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("created_at ASC, id ASC").
		Find(&mappings).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list IdP pull user mappings: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list IdP user mappings")
	}
	return mappings, nil
}

func (r *sqlRepository) CreateUserMapping(ctx context.Context, mapping *idppull.UserMapping) error {
	if err := r.db.WithContext(ctx).Create(mapping).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("create IdP pull user mapping: %v", err)
		return status.Errorf(status.Internal, "failed to create IdP user mapping")
	}
	return nil
}

func (r *sqlRepository) UpdateUserMapping(ctx context.Context, mapping *idppull.UserMapping) error {
	res := r.db.WithContext(ctx).
		Model(&idppull.UserMapping{}).
		Where("account_id = ? AND integration_id = ? AND id = ?", mapping.AccountID, mapping.IntegrationID, mapping.ID).
		Select("user_id", "email", "name", "updated_at").
		Updates(mapping)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("update IdP pull user mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update IdP user mapping")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "IdP user mapping %s not found", mapping.ID)
	}
	return nil
}

func (r *sqlRepository) DeleteUserMapping(ctx context.Context, accountID string, integrationID idppull.IntegrationID, id string) error {
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Delete(&idppull.UserMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("delete IdP pull user mapping: %v", err)
		return status.Errorf(status.Internal, "failed to delete IdP user mapping")
	}
	return nil
}

func (r *sqlRepository) ListGroupMappings(ctx context.Context, accountID string, integrationID idppull.IntegrationID) ([]*idppull.GroupMapping, error) {
	var mappings []*idppull.GroupMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("created_at ASC, id ASC").
		Find(&mappings).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list IdP pull group mappings: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list IdP group mappings")
	}
	return mappings, nil
}

func (r *sqlRepository) CreateGroupMapping(ctx context.Context, mapping *idppull.GroupMapping) error {
	if err := r.db.WithContext(ctx).Create(mapping).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("create IdP pull group mapping: %v", err)
		return status.Errorf(status.Internal, "failed to create IdP group mapping")
	}
	return nil
}

func (r *sqlRepository) UpdateGroupMapping(ctx context.Context, mapping *idppull.GroupMapping) error {
	res := r.db.WithContext(ctx).
		Model(&idppull.GroupMapping{}).
		Where("account_id = ? AND integration_id = ? AND id = ?", mapping.AccountID, mapping.IntegrationID, mapping.ID).
		Select("group_id", "display_name", "updated_at").
		Updates(mapping)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("update IdP pull group mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update IdP group mapping")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "IdP group mapping %s not found", mapping.ID)
	}
	return nil
}

func (r *sqlRepository) DeleteGroupMapping(ctx context.Context, accountID string, integrationID idppull.IntegrationID, id string) error {
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Delete(&idppull.GroupMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("delete IdP pull group mapping: %v", err)
		return status.Errorf(status.Internal, "failed to delete IdP group mapping")
	}
	return nil
}

func (r *sqlRepository) encryptCredential(plaintext string) (string, error) {
	if r.fieldEncrypt == nil {
		return "", errors.New("encryption key is required to store IdP credentials")
	}
	if plaintext == "" {
		return "", errors.New("credential must not be empty")
	}
	ciphertext, err := r.fieldEncrypt.Encrypt(plaintext)
	if err != nil {
		return "", fmt.Errorf("encrypt credential: %w", err)
	}
	return encryptedCredentialPrefix + ciphertext, nil
}

func (r *sqlRepository) decryptCredential(stored string) (string, error) {
	if r.fieldEncrypt == nil {
		return "", errors.New("encryption key is required to decrypt IdP credentials")
	}
	if !strings.HasPrefix(stored, encryptedCredentialPrefix) {
		return "", errors.New("stored IdP credential is not encrypted")
	}
	plaintext, err := r.fieldEncrypt.Decrypt(strings.TrimPrefix(stored, encryptedCredentialPrefix))
	if err != nil {
		return "", fmt.Errorf("decrypt credential: %w", err)
	}
	return plaintext, nil
}

func isDuplicateKey(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == pgUniqueViolation
	}
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) {
		return sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique || sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey
	}
	return false
}
