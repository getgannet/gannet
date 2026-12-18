// Package manager implements persistence, administration, and SCIM 2.0
// provisioning for SCIM integrations.
package manager

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/scim"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
)

const pgUniqueViolation = "23505"

type sqlRepository struct {
	conn *db.Conn
	db   *gorm.DB
}

// NewRepository returns a SCIM repository backed by conn.
func NewRepository(conn *db.Conn) scim.Repository {
	return &sqlRepository{conn: conn, db: conn.DB(nil)}
}

func (r *sqlRepository) WithTx(tx *db.Tx) scim.Repository {
	return &sqlRepository{conn: r.conn, db: r.conn.DB(tx)}
}

func (r *sqlRepository) ListIntegrations(ctx context.Context, accountID string) ([]*scim.Integration, error) {
	var integrations []*scim.Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ?", accountID).
		Order("id ASC").
		Find(&integrations).Error
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list SCIM integrations: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list SCIM integrations")
	}
	return integrations, nil
}

func (r *sqlRepository) GetIntegration(ctx context.Context, accountID string, id scim.IntegrationID) (*scim.Integration, error) {
	var integration scim.Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, id).
		Take(&integration).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, scim.NewIntegrationNotFoundError(id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("get SCIM integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get SCIM integration")
	}
	return &integration, nil
}

func (r *sqlRepository) GetIntegrationByTokenHash(ctx context.Context, tokenHash string) (*scim.Integration, error) {
	var integration scim.Integration
	err := r.db.WithContext(ctx).
		Where("auth_token_hash = ?", tokenHash).
		Take(&integration).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.Unauthorized, "invalid bearer token")
	}
	if err != nil {
		log.WithContext(ctx).Errorf("lookup SCIM integration by token hash: %v", err)
		return nil, status.Errorf(status.Internal, "failed to authenticate SCIM request")
	}
	return &integration, nil
}

func (r *sqlRepository) CreateIntegration(ctx context.Context, integration *scim.Integration) error {
	if err := r.db.WithContext(ctx).Create(integration).Error; err != nil {
		if isDuplicateKey(err) {
			return status.Errorf(status.AlreadyExists, "SCIM integration for provider %q already exists", integration.Provider)
		}
		log.WithContext(ctx).WithField("account_id", integration.AccountID).Errorf("create SCIM integration: %v", err)
		return status.Errorf(status.Internal, "failed to create SCIM integration")
	}
	return nil
}

func (r *sqlRepository) UpdateIntegration(ctx context.Context, integration *scim.Integration) error {
	err := r.db.WithContext(ctx).
		Model(&scim.Integration{}).
		Where("account_id = ? AND id = ?", integration.AccountID, integration.ID).
		Select("prefix", "connector_id", "enabled", "group_prefixes", "user_group_prefixes", "updated_at").
		Updates(integration).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "integration_id": integration.ID}).Errorf("update SCIM integration: %v", err)
		return status.Errorf(status.Internal, "failed to update SCIM integration")
	}
	return nil
}

func (r *sqlRepository) UpdateIntegrationToken(ctx context.Context, accountID string, id scim.IntegrationID, tokenHash, tokenPrefix string, updatedAt time.Time) error {
	res := r.db.WithContext(ctx).
		Model(&scim.Integration{}).
		Where("account_id = ? AND id = ?", accountID, id).
		Updates(map[string]any{
			"auth_token_hash":   tokenHash,
			"auth_token_prefix": tokenPrefix,
			"updated_at":        updatedAt,
		})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("update SCIM token: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update SCIM token")
	}
	if res.RowsAffected == 0 {
		return scim.NewIntegrationNotFoundError(id)
	}
	return nil
}

func (r *sqlRepository) TouchLastSyncedAt(ctx context.Context, accountID string, id scim.IntegrationID, syncedAt time.Time) error {
	err := r.db.WithContext(ctx).
		Model(&scim.Integration{}).
		Where("account_id = ? AND id = ?", accountID, id).
		Update("last_synced_at", syncedAt).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": id}).Errorf("update SCIM last_synced_at: %v", err)
		return status.Errorf(status.Internal, "failed to update SCIM sync timestamp")
	}
	return nil
}

func (r *sqlRepository) DeleteIntegration(ctx context.Context, accountID string, id scim.IntegrationID) error {
	fields := log.Fields{"account_id": accountID, "integration_id": id}

	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&scim.SyncLog{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete SCIM sync logs: %v", err)
		return status.Errorf(status.Internal, "failed to delete SCIM integration")
	}
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&scim.UserMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete SCIM user mappings: %v", err)
		return status.Errorf(status.Internal, "failed to delete SCIM integration")
	}
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, id).
		Delete(&scim.GroupMapping{}).Error; err != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete SCIM group mappings: %v", err)
		return status.Errorf(status.Internal, "failed to delete SCIM integration")
	}

	res := r.db.WithContext(ctx).
		Where("account_id = ? AND id = ?", accountID, id).
		Delete(&scim.Integration{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(fields).Errorf("delete SCIM integration: %v", res.Error)
		return status.Errorf(status.Internal, "failed to delete SCIM integration")
	}
	if res.RowsAffected == 0 {
		return scim.NewIntegrationNotFoundError(id)
	}
	return nil
}

func (r *sqlRepository) AddSyncLog(ctx context.Context, entry *scim.SyncLog, maxPerIntegration int) error {
	if err := r.db.WithContext(ctx).Create(entry).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": entry.AccountID, "integration_id": entry.IntegrationID}).Errorf("create SCIM sync log: %v", err)
		return status.Errorf(status.Internal, "failed to record SCIM sync log")
	}

	if maxPerIntegration > 0 {
		keepSubquery := r.db.WithContext(ctx).
			Model(&scim.SyncLog{}).
			Select("id").
			Where("account_id = ? AND integration_id = ?", entry.AccountID, entry.IntegrationID).
			Order("timestamp DESC, id DESC").
			Limit(maxPerIntegration)

		if err := r.db.WithContext(ctx).
			Where("account_id = ? AND integration_id = ? AND id NOT IN (?)", entry.AccountID, entry.IntegrationID, keepSubquery).
			Delete(&scim.SyncLog{}).Error; err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": entry.AccountID, "integration_id": entry.IntegrationID}).Warnf("prune SCIM sync logs: %v", err)
		}
	}
	return nil
}

func (r *sqlRepository) ListSyncLogs(ctx context.Context, accountID string, integrationID scim.IntegrationID, limit int) ([]*scim.SyncLog, error) {
	query := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("timestamp DESC, id DESC")
	if limit > 0 {
		query = query.Limit(limit)
	}
	var logs []*scim.SyncLog
	if err := query.Find(&logs).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list SCIM sync logs: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list SCIM sync logs")
	}
	return logs, nil
}

func (r *sqlRepository) ListUserMappings(ctx context.Context, accountID string, integrationID scim.IntegrationID) ([]*scim.UserMapping, error) {
	var mappings []*scim.UserMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("created_at ASC, id ASC").
		Find(&mappings).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list SCIM user mappings: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list SCIM users")
	}
	return mappings, nil
}

func (r *sqlRepository) GetUserMapping(ctx context.Context, accountID string, integrationID scim.IntegrationID, id string) (*scim.UserMapping, error) {
	var mapping scim.UserMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Take(&mapping).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.NotFound, "SCIM user %s not found", id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("get SCIM user mapping: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get SCIM user")
	}
	return &mapping, nil
}

func (r *sqlRepository) GetUserMappingByUserName(ctx context.Context, accountID string, integrationID scim.IntegrationID, userName string) (*scim.UserMapping, error) {
	var mapping scim.UserMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND LOWER(user_name) = ?", accountID, integrationID, strings.ToLower(userName)).
		Take(&mapping).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.NotFound, "SCIM user not found")
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("get SCIM user mapping by username: %v", err)
		return nil, status.Errorf(status.Internal, "failed to lookup SCIM user")
	}
	return &mapping, nil
}

func (r *sqlRepository) GetUserMappingByExternalID(ctx context.Context, accountID string, integrationID scim.IntegrationID, externalID string) (*scim.UserMapping, error) {
	var mapping scim.UserMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND external_id = ?", accountID, integrationID, externalID).
		Take(&mapping).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.NotFound, "SCIM user not found")
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("get SCIM user mapping by external id: %v", err)
		return nil, status.Errorf(status.Internal, "failed to lookup SCIM user")
	}
	return &mapping, nil
}

func (r *sqlRepository) CreateUserMapping(ctx context.Context, mapping *scim.UserMapping) error {
	if err := r.db.WithContext(ctx).Create(mapping).Error; err != nil {
		if isDuplicateKey(err) {
			return status.Errorf(status.AlreadyExists, "SCIM user already exists")
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("create SCIM user mapping: %v", err)
		return status.Errorf(status.Internal, "failed to create SCIM user")
	}
	return nil
}

func (r *sqlRepository) UpdateUserMapping(ctx context.Context, mapping *scim.UserMapping) error {
	res := r.db.WithContext(ctx).
		Model(&scim.UserMapping{}).
		Where("account_id = ? AND integration_id = ? AND id = ?", mapping.AccountID, mapping.IntegrationID, mapping.ID).
		Select("external_id", "user_name", "display_name", "given_name", "family_name", "email", "active", "provisioned", "updated_at").
		Updates(mapping)
	if res.Error != nil {
		if isDuplicateKey(res.Error) {
			return status.Errorf(status.AlreadyExists, "SCIM user already exists")
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("update SCIM user mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update SCIM user")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "SCIM user %s not found", mapping.ID)
	}
	return nil
}

func (r *sqlRepository) DeleteUserMapping(ctx context.Context, accountID string, integrationID scim.IntegrationID, id string) error {
	res := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Delete(&scim.UserMapping{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("delete SCIM user mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to delete SCIM user")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "SCIM user %s not found", id)
	}
	return nil
}

func (r *sqlRepository) ListGroupMappings(ctx context.Context, accountID string, integrationID scim.IntegrationID) ([]*scim.GroupMapping, error) {
	var mappings []*scim.GroupMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ?", accountID, integrationID).
		Order("created_at ASC, id ASC").
		Find(&mappings).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("list SCIM group mappings: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list SCIM groups")
	}
	return mappings, nil
}

func (r *sqlRepository) GetGroupMapping(ctx context.Context, accountID string, integrationID scim.IntegrationID, id string) (*scim.GroupMapping, error) {
	var mapping scim.GroupMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Take(&mapping).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.NotFound, "SCIM group %s not found", id)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("get SCIM group mapping: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get SCIM group")
	}
	return &mapping, nil
}

func (r *sqlRepository) GetGroupMappingByDisplayName(ctx context.Context, accountID string, integrationID scim.IntegrationID, displayName string) (*scim.GroupMapping, error) {
	var mapping scim.GroupMapping
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND LOWER(display_name) = ?", accountID, integrationID, strings.ToLower(displayName)).
		Take(&mapping).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Errorf(status.NotFound, "SCIM group not found")
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("get SCIM group mapping by displayName: %v", err)
		return nil, status.Errorf(status.Internal, "failed to lookup SCIM group")
	}
	return &mapping, nil
}

func (r *sqlRepository) CreateGroupMapping(ctx context.Context, mapping *scim.GroupMapping) error {
	if err := r.db.WithContext(ctx).Create(mapping).Error; err != nil {
		if isDuplicateKey(err) {
			return status.Errorf(status.AlreadyExists, "SCIM group %q already exists", mapping.DisplayName)
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("create SCIM group mapping: %v", err)
		return status.Errorf(status.Internal, "failed to create SCIM group")
	}
	return nil
}

func (r *sqlRepository) UpdateGroupMapping(ctx context.Context, mapping *scim.GroupMapping) error {
	res := r.db.WithContext(ctx).
		Model(&scim.GroupMapping{}).
		Where("account_id = ? AND integration_id = ? AND id = ?", mapping.AccountID, mapping.IntegrationID, mapping.ID).
		Select("group_id", "external_id", "display_name", "member_ids", "updated_at").
		Updates(mapping)
	if res.Error != nil {
		if isDuplicateKey(res.Error) {
			return status.Errorf(status.AlreadyExists, "SCIM group %q already exists", mapping.DisplayName)
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": mapping.AccountID, "integration_id": mapping.IntegrationID}).Errorf("update SCIM group mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update SCIM group")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "SCIM group %s not found", mapping.ID)
	}
	return nil
}

func (r *sqlRepository) DeleteGroupMapping(ctx context.Context, accountID string, integrationID scim.IntegrationID, id string) error {
	res := r.db.WithContext(ctx).
		Where("account_id = ? AND integration_id = ? AND id = ?", accountID, integrationID, id).
		Delete(&scim.GroupMapping{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "integration_id": integrationID}).Errorf("delete SCIM group mapping: %v", res.Error)
		return status.Errorf(status.Internal, "failed to delete SCIM group")
	}
	if res.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "SCIM group %s not found", id)
	}
	return nil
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
