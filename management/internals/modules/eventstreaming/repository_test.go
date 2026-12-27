package eventstreaming

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

func newTestFieldEncrypt(t *testing.T) *crypt.FieldEncrypt {
	t.Helper()
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	return enc
}

func TestSqlRepository_CRUDAndEncryptionAtRest(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	enc := newTestFieldEncrypt(t)
	repo := NewRepository(conn, enc)
	ctx := context.Background()

	created, err := repo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformDatadog,
		Enabled:   true,
		Config: map[string]string{
			"api_key": "super-secret-datadog-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		},
	})
	require.NoError(t, err)
	require.Positive(t, created.ID)
	assert.Equal(t, "acc-1", created.AccountID)
	assert.Equal(t, PlatformDatadog, created.Platform)
	assert.True(t, created.Enabled)
	assert.Equal(t, "super-secret-datadog-key", created.Config["api_key"])
	assert.False(t, created.CreatedAt.IsZero())
	assert.False(t, created.UpdatedAt.IsZero())

	// Verify raw database column is encrypted and does not contain plaintext secrets.
	var rawConfig string
	require.NoError(t, conn.DB(nil).
		Table((Integration{}).TableName()).
		Select("config").
		Where("id = ?", created.ID).
		Scan(&rawConfig).Error)
	assert.Contains(t, rawConfig, encryptedConfigPrefix)
	assert.NotContains(t, rawConfig, "super-secret-datadog-key")
	assert.NotContains(t, rawConfig, "datadoghq.eu")

	// Cross-account isolation: acc-2 cannot read acc-1's integration.
	_, err = repo.Get(ctx, "acc-2", created.ID)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, st.Type())

	// Create a second disabled integration in acc-1 and one enabled in acc-2.
	second, err := repo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformS3,
		Enabled:   false,
		Config: map[string]string{
			"bucket_name": "audit-bucket",
			"region":      "eu-central-1",
			"access_key":  "AKIA1",
			"secret_key":  "aws-secret-1",
		},
	})
	require.NoError(t, err)

	_, err = repo.Create(ctx, &Integration{
		AccountID: "acc-2",
		Platform:  PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": "https://other.example.com/events"},
	})
	require.NoError(t, err)

	allAcc1, err := repo.ListByAccount(ctx, "acc-1")
	require.NoError(t, err)
	require.Len(t, allAcc1, 2)
	assert.Equal(t, created.ID, allAcc1[0].ID)
	assert.Equal(t, second.ID, allAcc1[1].ID)

	enabledAcc1, err := repo.ListEnabledByAccount(ctx, "acc-1")
	require.NoError(t, err)
	require.Len(t, enabledAcc1, 1)
	assert.Equal(t, created.ID, enabledAcc1[0].ID)

	// Update: toggle enabled to false and verify zero-value boolean persists.
	updated, err := repo.Update(ctx, &Integration{
		ID:        created.ID,
		AccountID: "acc-1",
		Platform:  PlatformS3, // must be ignored (immutable)
		Enabled:   false,
		Config: map[string]string{
			"api_key": "rotated-secret-key",
			"api_url": "https://http-intake.logs.datadoghq.com/api/v2/logs",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, PlatformDatadog, updated.Platform, "platform must remain immutable on update")
	assert.False(t, updated.Enabled, "enabled=false must be persisted")
	assert.Equal(t, "rotated-secret-key", updated.Config["api_key"])

	enabledAcc1, err = repo.ListEnabledByAccount(ctx, "acc-1")
	require.NoError(t, err)
	assert.Empty(t, enabledAcc1)

	// Delete single integration and verify not-found on repeat delete.
	require.NoError(t, repo.Delete(ctx, "acc-1", created.ID))
	err = repo.Delete(ctx, "acc-1", created.ID)
	require.Error(t, err)
	st, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, st.Type())

	// DeleteByAccount removes remaining acc-1 rows without touching acc-2.
	require.NoError(t, repo.DeleteByAccount(ctx, "acc-1"))
	remainingAcc1, err := repo.ListByAccount(ctx, "acc-1")
	require.NoError(t, err)
	assert.Empty(t, remainingAcc1)

	remainingAcc2, err := repo.ListByAccount(ctx, "acc-2")
	require.NoError(t, err)
	assert.Len(t, remainingAcc2, 1)
}

func TestSqlRepository_FailClosedWithoutEncryptionKey(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	enc := newTestFieldEncrypt(t)
	ctx := context.Background()

	encryptedRepo := NewRepository(conn, enc)
	created, err := encryptedRepo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformDatadog,
		Enabled:   true,
		Config:    map[string]string{"api_key": "top-secret", "site": "datadoghq.com"},
	})
	require.NoError(t, err)

	// Reading an encrypted row without a key must fail closed.
	unencryptedRepo := NewRepository(conn, nil)
	_, err = unencryptedRepo.Get(ctx, "acc-1", created.ID)
	require.Error(t, err)

	// Writing without an encryption key must also fail closed and never store plaintext.
	_, err = unencryptedRepo.Create(ctx, &Integration{
		AccountID: "acc-2",
		Platform:  PlatformDatadog,
		Enabled:   true,
		Config:    map[string]string{"api_key": "never-store-plaintext", "site": "datadoghq.com"},
	})
	require.Error(t, err)

	_, err = unencryptedRepo.Update(ctx, &Integration{
		ID:        created.ID,
		AccountID: "acc-1",
		Platform:  PlatformDatadog,
		Enabled:   false,
		Config:    map[string]string{"api_key": "never-store-plaintext", "site": "datadoghq.com"},
	})
	require.Error(t, err)

	var acc2Count int64
	require.NoError(t, conn.DB(nil).Model(&Integration{}).Where("account_id = ?", "acc-2").Count(&acc2Count).Error)
	assert.Zero(t, acc2Count, "failed unencrypted Create must not insert a row")

	// Reading with a different key must also fail closed on Get.
	wrongKeyRepo := NewRepository(conn, newTestFieldEncrypt(t))
	_, err = wrongKeyRepo.Get(ctx, "acc-1", created.ID)
	require.Error(t, err)
}

func TestSqlRepository_NameEventTypesAndUndecryptableRecovery(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	oldEnc := newTestFieldEncrypt(t)
	newEnc := newTestFieldEncrypt(t)
	ctx := context.Background()

	oldRepo := NewRepository(conn, oldEnc)
	oldRow, err := oldRepo.Create(ctx, &Integration{
		AccountID:  "acc-rot",
		Name:       "Legacy Datadog",
		Platform:   PlatformDatadog,
		Enabled:    true,
		EventTypes: []EventType{EventTypeActivity},
		Config:     map[string]string{"api_key": "old-secret", "site": "datadoghq.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, "Legacy Datadog", oldRow.Name)
	assert.Equal(t, []EventType{EventTypeActivity}, oldRow.EventTypes)

	// Rotate encryption key and create a healthy integration under the new key.
	newRepo := NewRepository(conn, newEnc)
	healthyRow, err := newRepo.Create(ctx, &Integration{
		AccountID:  "acc-rot",
		Name:       "Fresh Webhook",
		Platform:   PlatformGenericHTTP,
		Enabled:    true,
		EventTypes: []EventType{EventTypeNetworkTraffic},
		Config:     map[string]string{"url": "https://siem.example.com/events"},
	})
	require.NoError(t, err)

	// ListByAccount must NOT 500; corrupted row returns metadata with empty config.
	listed, err := newRepo.ListByAccount(ctx, "acc-rot")
	require.NoError(t, err)
	require.Len(t, listed, 2)
	assert.Equal(t, oldRow.ID, listed[0].ID)
	assert.True(t, listed[0].ConfigCorrupted)
	assert.Empty(t, listed[0].Config)
	assert.Equal(t, "Legacy Datadog", listed[0].Name)
	assert.Equal(t, healthyRow.ID, listed[1].ID)
	assert.False(t, listed[1].ConfigCorrupted)
	assert.Equal(t, "https://siem.example.com/events", listed[1].Config["url"])

	// ListEnabledByAccount skips undecryptable rows so healthy integrations continue delivering.
	enabled, err := newRepo.ListEnabledByAccount(ctx, "acc-rot")
	require.NoError(t, err)
	require.Len(t, enabled, 1)
	assert.Equal(t, healthyRow.ID, enabled[0].ID)

	// GetMetadata returns corrupted metadata without failing.
	meta, err := newRepo.GetMetadata(ctx, "acc-rot", oldRow.ID)
	require.NoError(t, err)
	assert.True(t, meta.ConfigCorrupted)
	assert.Equal(t, "Legacy Datadog", meta.Name)

	// Update with fresh config re-encrypts with the new key and recovers the row.
	recovered, err := newRepo.Update(ctx, &Integration{
		ID:         oldRow.ID,
		AccountID:  "acc-rot",
		Name:       "Recovered Datadog",
		Enabled:    true,
		EventTypes: []EventType{EventTypeActivity, EventTypeNetworkTraffic},
		Config:     map[string]string{"api_key": "new-secret", "site": "datadoghq.eu"},
	})
	require.NoError(t, err)
	assert.False(t, recovered.ConfigCorrupted)
	assert.Equal(t, "Recovered Datadog", recovered.Name)
	assert.Equal(t, "new-secret", recovered.Config["api_key"])
	assert.Equal(t, []EventType{EventTypeActivity, EventTypeNetworkTraffic}, recovered.EventTypes)

	// Delete succeeds directly even on an undecryptable row.
	corrupted2, err := oldRepo.Create(ctx, &Integration{
		AccountID: "acc-rot",
		Platform:  PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": "https://old.example.com"},
	})
	require.NoError(t, err)
	require.NoError(t, newRepo.Delete(ctx, "acc-rot", corrupted2.ID))
}
