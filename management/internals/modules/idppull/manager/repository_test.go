package manager

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

func newTestFieldEncrypt(t *testing.T) *crypt.FieldEncrypt {
	t.Helper()
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fe, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	return fe
}

func TestRepository_EncryptionAndFailClosed(t *testing.T) {
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	fe := newTestFieldEncrypt(t)
	repo := NewRepository(sqlStore.Conn(), fe)
	nilEncryptRepo := NewRepository(sqlStore.Conn(), nil)

	const secretVal = "super-sensitive-azure-secret-value"
	now := time.Now().UTC()

	// Creating without encryption key must fail closed.
	err = nilEncryptRepo.CreateIntegration(ctx, &idppull.Integration{
		AccountID:    "acc-1",
		Provider:     idppull.ProviderAzure,
		Enabled:      true,
		SyncInterval: 300,
		TenantID:     "tenant-1",
		ClientID:     "client-1",
		Host:         idppull.AzureHostMicrosoftCom,
		Credential:   secretVal,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	require.Error(t, err, "CreateIntegration must fail closed when fieldEncrypt is nil")

	// Create with valid fieldEncrypt stores encrypted ciphertext.
	created := &idppull.Integration{
		AccountID:    "acc-1",
		Provider:     idppull.ProviderAzure,
		Enabled:      true,
		SyncInterval: 300,
		TenantID:     "tenant-1",
		ClientID:     "client-1",
		Host:         idppull.AzureHostMicrosoftCom,
		Credential:   secretVal,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	require.NoError(t, repo.CreateIntegration(ctx, created))
	assert.Greater(t, int64(created.ID), int64(0))

	// Inspect raw database column directly to verify encryption at rest.
	var rawStored string
	require.NoError(t, sqlStore.Conn().DB(nil).
		Table("idp_pull_integrations").
		Select("encrypted_credential").
		Where("id = ?", created.ID).
		Scan(&rawStored).Error)
	assert.True(t, strings.HasPrefix(rawStored, encryptedCredentialPrefix), "stored credential must carry enc:v1: prefix")
	assert.NotContains(t, rawStored, secretVal, "plaintext secret must never be stored in DB")

	// Metadata-only GetIntegration and ListIntegrations succeed without decrypting credentials.
	metaOnly, err := nilEncryptRepo.GetIntegration(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.NoError(t, err, "metadata-only GetIntegration must not require encryption key")
	assert.Empty(t, metaOnly.Credential)
	assert.Empty(t, metaOnly.EncryptedCredential)
	assert.Equal(t, "tenant-1", metaOnly.TenantID)

	listed, err := nilEncryptRepo.ListIntegrations(ctx, "acc-1", idppull.ProviderAzure)
	require.NoError(t, err, "metadata-only ListIntegrations must not require encryption key")
	require.Len(t, listed, 1)
	assert.Empty(t, listed[0].Credential)

	// Credential-loading reads and updates without encryption key must fail closed.
	_, err = nilEncryptRepo.GetIntegrationWithCredential(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.Error(t, err, "GetIntegrationWithCredential must fail closed when fieldEncrypt is nil")

	err = nilEncryptRepo.UpdateIntegration(ctx, created)
	require.Error(t, err, "UpdateIntegration must fail closed when fieldEncrypt is nil")

	// Credential-loading read with a rotated/mismatched key must fail closed while metadata reads still succeed.
	rotatedRepo := NewRepository(sqlStore.Conn(), newTestFieldEncrypt(t))
	_, err = rotatedRepo.GetIntegrationWithCredential(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.Error(t, err, "GetIntegrationWithCredential must fail closed with rotated encryption key")
	metaWithRotatedKey, err := rotatedRepo.GetIntegration(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.NoError(t, err, "metadata-only GetIntegration must succeed with rotated key")
	assert.Equal(t, created.ID, metaWithRotatedKey.ID)

	// Reading with valid fieldEncrypt decrypts properly.
	loaded, err := repo.GetIntegrationWithCredential(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.NoError(t, err)
	assert.Equal(t, secretVal, loaded.Credential)

	// Cross-account and cross-provider reads return NotFound.
	_, err = repo.GetIntegration(ctx, "acc-other", created.ID, idppull.ProviderAzure)
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	_, err = repo.GetIntegration(ctx, "acc-1", created.ID, idppull.ProviderGoogle)
	s, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	// Duplicate provider for same account returns AlreadyExists.
	dup := &idppull.Integration{
		AccountID:    "acc-1",
		Provider:     idppull.ProviderAzure,
		Enabled:      true,
		SyncInterval: 300,
		TenantID:     "tenant-2",
		ClientID:     "client-2",
		Host:         idppull.AzureHostMicrosoftCom,
		Credential:   "other-secret",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	err = repo.CreateIntegration(ctx, dup)
	s, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.AlreadyExists, s.Type())

	// Tampered unencrypted credential row must fail closed on credential-loading read.
	require.NoError(t, sqlStore.Conn().DB(nil).
		Table("idp_pull_integrations").
		Where("id = ?", created.ID).
		Update("encrypted_credential", "plaintext-tampered").Error)
	_, err = repo.GetIntegrationWithCredential(ctx, "acc-1", created.ID, idppull.ProviderAzure)
	require.Error(t, err, "unencrypted DB value must fail closed")
}

func TestRepository_SyncLogsOrderingAndRetention(t *testing.T) {
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	repo := NewRepository(sqlStore.Conn(), newTestFieldEncrypt(t))
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	for i := 1; i <= 5; i++ {
		require.NoError(t, repo.AddSyncLog(ctx, &idppull.SyncLog{
			IntegrationID: 42,
			AccountID:     "acc-1",
			Level:         idppull.LogLevelInfo,
			Message:       "entry-" + string(rune('0'+i)),
			Timestamp:     base.Add(time.Duration(i) * time.Minute),
		}, 3))
	}

	logs, err := repo.ListSyncLogs(ctx, "acc-1", 42, 10)
	require.NoError(t, err)
	require.Len(t, logs, 3, "retention pruning must keep only maxPerIntegration entries")
	assert.Equal(t, "entry-5", logs[0].Message, "newest log must be first")
	assert.Equal(t, "entry-4", logs[1].Message)
	assert.Equal(t, "entry-3", logs[2].Message)
}

func TestRepository_UpdateMissingMappingReturnsNotFound(t *testing.T) {
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	repo := NewRepository(sqlStore.Conn(), newTestFieldEncrypt(t))

	err = repo.UpdateUserMapping(ctx, &idppull.UserMapping{
		ID:            "nonexistent-user-map",
		IntegrationID: 1,
		AccountID:     "acc-1",
		UserID:        "u-1",
		UpdatedAt:     time.Now().UTC(),
	})
	require.Error(t, err)
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	err = repo.UpdateGroupMapping(ctx, &idppull.GroupMapping{
		ID:            "nonexistent-group-map",
		IntegrationID: 1,
		AccountID:     "acc-1",
		GroupID:       "g-1",
		DisplayName:   "Missing",
		UpdatedAt:     time.Now().UTC(),
	})
	require.Error(t, err)
	s, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())
}
