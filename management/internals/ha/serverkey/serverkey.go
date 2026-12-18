package serverkey

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/util/crypt"
)

const singletonID uint = 1

// Record persists the encrypted shared Management server WireGuard private key.
type Record struct {
	ID                  uint      `gorm:"column:id;primaryKey;autoIncrement:false"`
	EncryptedPrivateKey string    `gorm:"column:encrypted_private_key;type:text;not null"`
	UpdatedAt           time.Time `gorm:"column:updated_at;not null"`
}

// TableName returns the database table name for the shared server key record.
func (Record) TableName() string {
	return "ha_server_keys"
}

// Bootstrap loads the shared Management server WireGuard key from tx, or
// generates and stores it encrypted once when absent. Callers in HA mode run
// this under the migration/bootstrap advisory lock.
func Bootstrap(ctx context.Context, tx *gorm.DB, encryptor *crypt.FieldEncrypt) (wgtypes.Key, error) {
	if tx == nil {
		return wgtypes.Key{}, errors.New("database handle is required")
	}
	if encryptor == nil {
		return wgtypes.Key{}, errors.New("field encryptor is required for shared server key")
	}

	key, found, err := loadExisting(ctx, tx, encryptor)
	if err != nil {
		return wgtypes.Key{}, err
	}
	if found {
		return key, nil
	}

	generated, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("generate shared server key: %w", err)
	}

	encrypted, err := encryptor.Encrypt(generated.String())
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("encrypt shared server key: %w", err)
	}

	rec := Record{
		ID:                  singletonID,
		EncryptedPrivateKey: encrypted,
		UpdatedAt:           time.Now().UTC(),
	}

	res := tx.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoNothing: true,
		}).
		Create(&rec)
	if res.Error != nil {
		return wgtypes.Key{}, fmt.Errorf("store shared server key: %w", res.Error)
	}
	if res.RowsAffected == 1 {
		return generated, nil
	}

	// Another replica inserted concurrently; load and decrypt the winning record.
	return Load(ctx, tx, encryptor)
}

// Load reads and decrypts the shared Management server WireGuard key from db.
func Load(ctx context.Context, db *gorm.DB, encryptor *crypt.FieldEncrypt) (wgtypes.Key, error) {
	if db == nil {
		return wgtypes.Key{}, errors.New("database handle is required")
	}
	if encryptor == nil {
		return wgtypes.Key{}, errors.New("field encryptor is required for shared server key")
	}

	key, found, err := loadExisting(ctx, db, encryptor)
	if err != nil {
		return wgtypes.Key{}, err
	}
	if !found {
		return wgtypes.Key{}, errors.New("shared server key record not found")
	}
	return key, nil
}

func loadExisting(ctx context.Context, db *gorm.DB, encryptor *crypt.FieldEncrypt) (wgtypes.Key, bool, error) {
	var rec Record
	err := db.WithContext(ctx).Take(&rec, "id = ?", singletonID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return wgtypes.Key{}, false, nil
	}
	if err != nil {
		return wgtypes.Key{}, false, fmt.Errorf("read shared server key record: %w", err)
	}

	if rec.EncryptedPrivateKey == "" {
		return wgtypes.Key{}, false, errors.New("shared server key record is empty")
	}

	plaintext, err := encryptor.Decrypt(rec.EncryptedPrivateKey)
	if err != nil {
		return wgtypes.Key{}, false, fmt.Errorf("decrypt shared server key: %w", err)
	}

	key, err := wgtypes.ParseKey(plaintext)
	if err != nil {
		return wgtypes.Key{}, false, errors.New("stored shared server key is invalid")
	}
	if key == (wgtypes.Key{}) {
		return wgtypes.Key{}, false, errors.New("stored shared server key is zero")
	}

	return key, true, nil
}
