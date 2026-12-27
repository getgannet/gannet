package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

const deviceInsertBatchSize = 200

type sqlRepository struct {
	db           *gorm.DB
	fieldEncrypt *crypt.FieldEncrypt
}

// NewRepository returns a SQLite/PostgreSQL EDR repository backed by conn.
// fieldEncrypt is mandatory to persist or load vendor credentials at rest;
// operations fail closed when fieldEncrypt is nil.
func NewRepository(conn *db.Conn, fieldEncrypt *crypt.FieldEncrypt) edr.Repository {
	return &sqlRepository{
		db:           conn.DB(nil),
		fieldEncrypt: fieldEncrypt,
	}
}

func (r *sqlRepository) GetIntegration(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) (*edr.Integration, error) {
	row, err := r.GetIntegrationMeta(ctx, accountID, vendor)
	if err != nil {
		return nil, err
	}
	if err := r.hydrateCredentials(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("load EDR integration credentials: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load EDR integration")
	}
	return row, nil
}

func (r *sqlRepository) GetIntegrationMeta(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) (*edr.Integration, error) {
	var row edr.Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND vendor = ?", accountID, vendor).
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, edr.NewIntegrationNotFoundError(vendor)
	}
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("get EDR integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get EDR integration")
	}
	if err := r.hydrateMetadata(&row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("load EDR integration metadata: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load EDR integration")
	}
	return &row, nil
}

func (r *sqlRepository) GetActiveIntegration(ctx context.Context, accountID edr.AccountID) (*edr.Integration, error) {
	row, err := r.GetActiveIntegrationMeta(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if err := r.hydrateCredentials(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": row.Vendor}).Errorf("load active EDR integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load EDR integration")
	}
	return row, nil
}

func (r *sqlRepository) GetActiveIntegrationMeta(ctx context.Context, accountID edr.AccountID) (*edr.Integration, error) {
	var row edr.Integration
	err := r.db.WithContext(ctx).
		Where("account_id = ? AND enabled = ?", accountID, true).
		Order("id ASC").
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, edr.ErrNoActiveIntegration
	}
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("get active EDR integration: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get active EDR integration")
	}
	if err := r.hydrateMetadata(&row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": row.Vendor}).Errorf("load active EDR integration metadata: %v", err)
		return nil, status.Errorf(status.Internal, "failed to load EDR integration")
	}
	return &row, nil
}

func (r *sqlRepository) ListAllEnabledIntegrations(ctx context.Context) ([]*edr.Integration, error) {
	if r.fieldEncrypt == nil {
		log.WithContext(ctx).Errorf("load enabled EDR integrations: field encryption is required to load EDR credentials")
		return nil, status.Errorf(status.Internal, "failed to load EDR integrations")
	}

	var rows []*edr.Integration
	if err := r.db.WithContext(ctx).
		Where("enabled = ?", true).
		Order("id ASC").
		Find(&rows).Error; err != nil {
		log.WithContext(ctx).Errorf("list enabled EDR integrations: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list EDR integrations")
	}

	result := make([]*edr.Integration, 0, len(rows))
	for _, row := range rows {
		if err := r.hydrateIntegration(row); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": row.AccountID, "vendor": row.Vendor}).Errorf("skip corrupt EDR integration row: %v", err)
			continue
		}
		result = append(result, row)
	}
	return result, nil
}

func (r *sqlRepository) CreateIntegration(ctx context.Context, integration *edr.Integration) error {
	row := integration.Copy()
	if err := r.prepareForStore(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "vendor": integration.Vendor}).Errorf("prepare EDR integration: %v", err)
		return status.Errorf(status.Internal, "failed to create EDR integration")
	}

	if err := r.db.WithContext(ctx).Create(row).Error; err != nil {
		if isUniqueConstraintError(err) {
			return edr.NewIntegrationAlreadyExistsError(integration.Vendor)
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "vendor": integration.Vendor}).Errorf("create EDR integration: %v", err)
		return status.Errorf(status.Internal, "failed to create EDR integration")
	}

	integration.ID = row.ID
	integration.CreatedAt = row.CreatedAt
	integration.UpdatedAt = row.UpdatedAt
	return nil
}

func (r *sqlRepository) UpdateIntegration(ctx context.Context, integration *edr.Integration) error {
	row := integration.Copy()
	if err := r.prepareForStore(row); err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "vendor": integration.Vendor}).Errorf("prepare EDR integration update: %v", err)
		return status.Errorf(status.Internal, "failed to update EDR integration")
	}

	res := r.db.WithContext(ctx).
		Model(&edr.Integration{}).
		Where("account_id = ? AND vendor = ?", row.AccountID, row.Vendor).
		Select(
			"enabled", "groups", "sync_interval", "last_synced_interval",
			"stale_grace_minutes", "stale_grace_new_peers", "zta_score_threshold",
			"cloud_id", "api_url", "tenant_id", "client_id",
			"match_attributes", "credentials", "updated_at",
		).
		Updates(row)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": integration.AccountID, "vendor": integration.Vendor}).Errorf("update EDR integration: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update EDR integration")
	}
	if res.RowsAffected == 0 {
		return edr.NewIntegrationNotFoundError(row.Vendor)
	}

	integration.UpdatedAt = row.UpdatedAt
	return nil
}

func (r *sqlRepository) UpdateLastSyncedAt(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor, syncedAt time.Time) error {
	ts := syncedAt.UTC()
	res := r.db.WithContext(ctx).
		Model(&edr.Integration{}).
		Where("account_id = ? AND vendor = ?", accountID, vendor).
		Update("last_synced_at", &ts)
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("update EDR last_synced_at: %v", res.Error)
		return status.Errorf(status.Internal, "failed to update EDR sync timestamp")
	}
	return nil
}

func (r *sqlRepository) DeleteIntegration(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) error {
	var rowsAffected int64
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Where("account_id = ? AND vendor = ?", accountID, vendor).Delete(&edr.Integration{})
		if res.Error != nil {
			return res.Error
		}
		rowsAffected = res.RowsAffected
		if rowsAffected == 0 {
			return nil
		}
		if err := tx.Where("account_id = ? AND vendor = ?", accountID, vendor).Delete(&edr.Device{}).Error; err != nil {
			return err
		}
		var remainingEnabled int64
		if err := tx.Model(&edr.Integration{}).Where("account_id = ? AND enabled = ?", accountID, true).Count(&remainingEnabled).Error; err != nil {
			return err
		}
		if remainingEnabled == 0 {
			if err := tx.Where("account_id = ?", accountID).Delete(&edr.PeerBypass{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("delete EDR integration: %v", err)
		return status.Errorf(status.Internal, "failed to delete EDR integration")
	}
	if rowsAffected == 0 {
		return edr.NewIntegrationNotFoundError(vendor)
	}
	return nil
}

func (r *sqlRepository) ReplaceVendorDevices(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor, devices []*edr.Device) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("account_id = ? AND vendor = ?", accountID, vendor).Delete(&edr.Device{}).Error; err != nil {
			return fmt.Errorf("clear existing EDR devices: %w", err)
		}
		if len(devices) == 0 {
			return nil
		}
		// Deduplicate by DeviceID in case vendor pagination returned duplicates.
		seen := make(map[edr.DeviceID]struct{}, len(devices))
		rows := make([]edr.Device, 0, len(devices))
		for _, d := range devices {
			if d == nil || d.DeviceID == "" {
				continue
			}
			if _, dup := seen[d.DeviceID]; dup {
				continue
			}
			seen[d.DeviceID] = struct{}{}
			cp := *d
			cp.AccountID = accountID
			cp.Vendor = vendor
			rows = append(rows, cp)
		}
		if len(rows) == 0 {
			return nil
		}
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).CreateInBatches(rows, deviceInsertBatchSize).Error; err != nil {
			return fmt.Errorf("insert synced EDR devices: %w", err)
		}
		return nil
	})
}

func (r *sqlRepository) ListDevices(ctx context.Context, accountID edr.AccountID, vendor edr.Vendor) ([]*edr.Device, error) {
	var devices []*edr.Device
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND vendor = ?", accountID, vendor).
		Find(&devices).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "vendor": vendor}).Errorf("list EDR devices: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list EDR devices")
	}
	return devices, nil
}

func (r *sqlRepository) CreatePeerBypass(ctx context.Context, bypass *edr.PeerBypass) error {
	row := *bypass
	if err := r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&row).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": bypass.AccountID, "peer_id": bypass.PeerID}).Errorf("create EDR peer bypass: %v", err)
		return status.Errorf(status.Internal, "failed to bypass peer compliance")
	}
	bypass.CreatedAt = row.CreatedAt
	return nil
}

func (r *sqlRepository) DeletePeerBypass(ctx context.Context, accountID edr.AccountID, peerID edr.PeerID) error {
	res := r.db.WithContext(ctx).
		Where("account_id = ? AND peer_id = ?", accountID, peerID).
		Delete(&edr.PeerBypass{})
	if res.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "peer_id": peerID}).Errorf("delete EDR peer bypass: %v", res.Error)
		return status.Errorf(status.Internal, "failed to revoke peer compliance bypass")
	}
	if res.RowsAffected == 0 {
		return edr.NewBypassNotFoundError(peerID)
	}
	return nil
}

func (r *sqlRepository) DeletePeerBypasses(ctx context.Context, accountID edr.AccountID, peerIDs []edr.PeerID) error {
	if len(peerIDs) == 0 {
		return nil
	}
	if err := r.db.WithContext(ctx).
		Where("account_id = ? AND peer_id IN ?", accountID, peerIDs).
		Delete(&edr.PeerBypass{}).Error; err != nil {
		return fmt.Errorf("delete EDR peer bypasses: %w", err)
	}
	return nil
}

func (r *sqlRepository) ListPeerBypasses(ctx context.Context, accountID edr.AccountID) ([]*edr.PeerBypass, error) {
	var bypasses []*edr.PeerBypass
	if err := r.db.WithContext(ctx).
		Where("account_id = ?", accountID).
		Order("created_at ASC, peer_id ASC").
		Find(&bypasses).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list EDR peer bypasses: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list bypassed peers")
	}
	return bypasses, nil
}

func (r *sqlRepository) IsPeerBypassed(ctx context.Context, accountID edr.AccountID, peerID edr.PeerID) (bool, error) {
	var count int64
	if err := r.db.WithContext(ctx).
		Model(&edr.PeerBypass{}).
		Where("account_id = ? AND peer_id = ?", accountID, peerID).
		Count(&count).Error; err != nil {
		return false, fmt.Errorf("check EDR peer bypass: %w", err)
	}
	return count > 0, nil
}

func (r *sqlRepository) DeleteByAccount(ctx context.Context, accountID edr.AccountID) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("account_id = ?", accountID).Delete(&edr.PeerBypass{}).Error; err != nil {
			return fmt.Errorf("delete EDR peer bypasses for account %s: %w", accountID, err)
		}
		if err := tx.Where("account_id = ?", accountID).Delete(&edr.Device{}).Error; err != nil {
			return fmt.Errorf("delete EDR devices for account %s: %w", accountID, err)
		}
		if err := tx.Where("account_id = ?", accountID).Delete(&edr.Integration{}).Error; err != nil {
			return fmt.Errorf("delete EDR integrations for account %s: %w", accountID, err)
		}
		return nil
	})
}

func (r *sqlRepository) prepareForStore(integration *edr.Integration) error {
	if integration.MatchAttributes != nil {
		raw, err := json.Marshal(integration.MatchAttributes)
		if err != nil {
			return fmt.Errorf("marshal match attributes: %w", err)
		}
		integration.MatchAttributesJSON = string(raw)
	} else {
		integration.MatchAttributesJSON = ""
	}

	if integration.Credentials == nil {
		return errors.New("credentials are required")
	}
	if r.fieldEncrypt == nil {
		return errors.New("field encryption is required to store EDR credentials")
	}
	rawCreds, err := json.Marshal(integration.Credentials)
	if err != nil {
		return fmt.Errorf("marshal credentials: %w", err)
	}
	encrypted, err := r.fieldEncrypt.Encrypt(string(rawCreds))
	if err != nil {
		return fmt.Errorf("encrypt credentials: %w", err)
	}
	integration.CredentialsEncrypted = encrypted
	return nil
}

func (r *sqlRepository) hydrateMetadata(integration *edr.Integration) error {
	if integration.MatchAttributesJSON != "" {
		var attrs edr.MatchAttributes
		if err := json.Unmarshal([]byte(integration.MatchAttributesJSON), &attrs); err != nil {
			return fmt.Errorf("unmarshal match attributes: %w", err)
		}
		integration.MatchAttributes = &attrs
	}
	return nil
}

func (r *sqlRepository) hydrateCredentials(integration *edr.Integration) error {
	if integration.CredentialsEncrypted == "" {
		return errors.New("stored EDR credentials are empty")
	}
	if r.fieldEncrypt == nil {
		return errors.New("field encryption is required to load EDR credentials")
	}
	plaintext, err := r.fieldEncrypt.Decrypt(integration.CredentialsEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt credentials: %w", err)
	}
	var creds edr.Credentials
	if err := json.Unmarshal([]byte(plaintext), &creds); err != nil {
		return fmt.Errorf("unmarshal credentials: %w", err)
	}
	integration.Credentials = &creds
	return nil
}

func (r *sqlRepository) hydrateIntegration(integration *edr.Integration) error {
	if err := r.hydrateMetadata(integration); err != nil {
		return err
	}
	return r.hydrateCredentials(integration)
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "duplicate key")
}
