package serverkey

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/util/crypt"
)

func openTestConn(t *testing.T) *db.Conn {
	t.Helper()
	conn, err := db.OpenSqliteFile(context.Background(), t.TempDir(), "serverkey_test.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func newTestEncryptor(t *testing.T) *crypt.FieldEncrypt {
	t.Helper()
	rawKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(rawKey)
	require.NoError(t, err)
	return enc
}

func TestBootstrapEncryptsAndIsIdempotentAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)
	enc := newTestEncryptor(t)

	runner, err := migrate.NewRunner(conn, migrate.StoreManagement)
	require.NoError(t, err)

	steps := []migrate.Step{
		{
			Version:     "0001_server_keys",
			Description: "create ha_server_keys table",
			Apply: func(_ context.Context, tx *gorm.DB) error {
				return tx.AutoMigrate(&Record{})
			},
		},
	}

	var firstKey wgtypes.Key
	require.NoError(t, runner.RunWithBootstrap(ctx, steps, func(bCtx context.Context, tx *gorm.DB) error {
		var err error
		firstKey, err = Bootstrap(bCtx, tx, enc)
		return err
	}))
	assert.NotEqual(t, wgtypes.Key{}, firstKey, "bootstrapped key must be non-zero")

	// Verify the stored row is encrypted and never stores plaintext key material.
	var stored Record
	require.NoError(t, conn.DB(nil).Take(&stored, "id = ?", singletonID).Error)
	assert.NotEmpty(t, stored.EncryptedPrivateKey)
	assert.NotEqual(t, firstKey.String(), stored.EncryptedPrivateKey, "private key must be stored encrypted")
	assert.NotContains(t, stored.EncryptedPrivateKey, firstKey.String())

	// Second replica startup with the same store encryption key must load the exact same key.
	var secondKey wgtypes.Key
	require.NoError(t, runner.RunWithBootstrap(ctx, steps, func(bCtx context.Context, tx *gorm.DB) error {
		var err error
		secondKey, err = Bootstrap(bCtx, tx, enc)
		return err
	}))
	assert.Equal(t, firstKey, secondKey, "second replica must load the same shared server key")
	assert.Equal(t, firstKey.PublicKey(), secondKey.PublicKey())

	loaded, err := Load(ctx, conn.DB(nil), enc)
	require.NoError(t, err)
	assert.Equal(t, firstKey, loaded)
}

func TestBootstrapRejectsMismatchedEncryptionKeyWithoutLeakingSecrets(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)
	enc1 := newTestEncryptor(t)
	enc2 := newTestEncryptor(t)

	require.NoError(t, conn.AutoMigrate(&Record{}))

	key1, err := Bootstrap(ctx, conn.DB(nil), enc1)
	require.NoError(t, err)

	var stored Record
	require.NoError(t, conn.DB(nil).Take(&stored, "id = ?", singletonID).Error)

	// A replica with a different store encryption key must fail to decrypt.
	_, err = Bootstrap(ctx, conn.DB(nil), enc2)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), key1.String(), "error must not leak plaintext key")
	assert.NotContains(t, err.Error(), stored.EncryptedPrivateKey, "error must not leak ciphertext")
}

func TestBootstrapFailsClosedWithoutEncryptor(t *testing.T) {
	ctx := context.Background()
	conn := openTestConn(t)
	require.NoError(t, conn.AutoMigrate(&Record{}))

	_, err := Bootstrap(ctx, conn.DB(nil), nil)
	require.Error(t, err)

	_, err = Load(ctx, conn.DB(nil), nil)
	require.Error(t, err)
}
