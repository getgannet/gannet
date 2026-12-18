package manager

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

func newTestRepository(t *testing.T) (notifications.Repository, *db.Conn, *crypt.FieldEncrypt) {
	t.Helper()

	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err, "SQLite store setup with migrations must succeed")
	t.Cleanup(func() {
		assert.NoError(t, sqlStore.Close(ctx))
	})

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	return NewRepository(sqlStore.Conn(), enc), sqlStore.Conn(), enc
}

func TestRepository_CRUDAndEncryptionAtRest(t *testing.T) {
	ctx := context.Background()
	repo, conn, _ := newTestRepository(t)

	secretToken := "Bearer super-secret-webhook-token-98765"
	ch := &notifications.Channel{
		ID:         "ch-001",
		AccountID:  "acc-1",
		Name:       "Security Webhook",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin, notifications.EventPeerAdd},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{
				URL: "https://hooks.example.com/audit",
				Headers: map[string]string{
					"Authorization": secretToken,
				},
			},
		},
	}

	require.NoError(t, repo.Create(ctx, ch))

	// Verify ciphertext at rest: the raw database column must not contain plaintext secrets.
	var rawConfig string
	err := conn.DB(nil).
		Table("notification_channels").
		Select("config").
		Where("id = ?", ch.ID).
		Scan(&rawConfig).Error
	require.NoError(t, err)
	assert.NotEmpty(t, rawConfig)
	assert.NotContains(t, rawConfig, secretToken, "raw DB config must be encrypted")
	assert.NotContains(t, rawConfig, "hooks.example.com", "raw DB config must not leak target JSON in plaintext")

	// Verify Get decrypts cleanly.
	loaded, err := repo.Get(ctx, "acc-1", "ch-001")
	require.NoError(t, err)
	assert.Equal(t, ch.Name, loaded.Name)
	assert.Equal(t, ch.Type, loaded.Type)
	assert.True(t, loaded.Enabled)
	assert.Equal(t, ch.EventTypes, loaded.EventTypes)
	require.NotNil(t, loaded.Target)
	require.NotNil(t, loaded.Target.Webhook)
	assert.Equal(t, "https://hooks.example.com/audit", loaded.Target.Webhook.URL)
	assert.Equal(t, secretToken, loaded.Target.Webhook.Headers["Authorization"])

	// Account isolation: another account cannot read ch-001.
	_, err = repo.Get(ctx, "acc-2", "ch-001")
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, st.Type())

	// Create a second disabled channel and check ListByAccount vs ListEnabledByAccount.
	disabled := &notifications.Channel{
		ID:         "ch-002",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeEmail,
		Enabled:    false,
		EventTypes: []notifications.EventType{notifications.EventPeerPendingApproval},
		Target: &notifications.ChannelTarget{
			Email: &notifications.EmailTarget{Emails: []string{"ops@example.com"}},
		},
	}
	require.NoError(t, repo.Create(ctx, disabled))

	all, err := repo.ListByAccount(ctx, "acc-1")
	require.NoError(t, err)
	assert.Len(t, all, 2)

	enabled, err := repo.ListEnabledByAccount(ctx, "acc-1")
	require.NoError(t, err)
	require.Len(t, enabled, 1)
	assert.Equal(t, notifications.ChannelID("ch-001"), enabled[0].ID)

	// Update channel and verify persistence.
	loaded.Enabled = false
	loaded.Name = "Updated Webhook"
	loaded.Target.Webhook.Headers["X-Extra"] = "extra-val"
	require.NoError(t, repo.Update(ctx, loaded))

	updated, err := repo.Get(ctx, "acc-1", "ch-001")
	require.NoError(t, err)
	assert.False(t, updated.Enabled)
	assert.Equal(t, "Updated Webhook", updated.Name)
	assert.Equal(t, "extra-val", updated.Target.Webhook.Headers["X-Extra"])

	// Delete one channel, then DeleteByAccount for remaining.
	require.NoError(t, repo.Delete(ctx, "acc-1", "ch-001"))
	err = repo.Delete(ctx, "acc-1", "ch-001")
	require.Error(t, err)

	require.NoError(t, repo.DeleteByAccount(ctx, "acc-1"))
	remaining, err := repo.ListByAccount(ctx, "acc-1")
	require.NoError(t, err)
	assert.Empty(t, remaining)

	// Updating a nonexistent channel must return NotFound.
	missing := &notifications.Channel{
		ID:        "ch-missing",
		AccountID: "acc-1",
		Type:      notifications.ChannelTypeEmail,
	}
	err = repo.Update(ctx, missing)
	require.Error(t, err)
	st, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, st.Type())
}

func TestRepository_FailsClosedWithoutFieldEncrypt(t *testing.T) {
	ctx := context.Background()
	repoWithEnc, conn, _ := newTestRepository(t)

	// Persist an encrypted channel first.
	ch := &notifications.Channel{
		ID:        "ch-enc",
		AccountID: "acc-1",
		Type:      notifications.ChannelTypeWebhook,
		Enabled:   true,
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{URL: "https://hooks.example.com/a"},
		},
	}
	require.NoError(t, repoWithEnc.Create(ctx, ch))

	repoNoEnc := NewRepository(conn, nil)

	// Persisting a channel with a target without an encryptor must fail closed.
	err := repoNoEnc.Create(ctx, &notifications.Channel{
		ID:        "ch-plain",
		AccountID: "acc-1",
		Type:      notifications.ChannelTypeEmail,
		Target: &notifications.ChannelTarget{
			Email: &notifications.EmailTarget{Emails: []string{"ops@example.com"}},
		},
	})
	require.Error(t, err, "creating a channel with target without fieldEncrypt must fail closed")

	// Reading an encrypted channel without an encryptor must fail closed.
	_, err = repoNoEnc.Get(ctx, "acc-1", "ch-enc")
	require.Error(t, err, "loading an encrypted channel without fieldEncrypt must fail closed")
}
