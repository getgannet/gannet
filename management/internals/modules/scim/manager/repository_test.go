package manager

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/scim"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/shared/management/status"
)

func newSCIMTestRepo(t *testing.T) (scim.Repository, *db.Conn) {
	t.Helper()
	conn := dbtest.NewConn(t, &scim.Integration{}, &scim.SyncLog{}, &scim.UserMapping{}, &scim.GroupMapping{})
	return NewRepository(conn), conn
}

func assertStatusType(t *testing.T, err error, want status.Type) {
	t.Helper()
	require.Error(t, err)
	s, ok := status.FromError(err)
	require.True(t, ok, "expected status error, got %T: %v", err, err)
	assert.Equal(t, want, s.Type())
}

func TestRepository_IntegrationCRUDAndIsolation(t *testing.T) {
	repo, conn := newSCIMTestRepo(t)
	ctx := context.Background()

	_, hashA, prefixA, err := scim.GenerateBearerSecret()
	require.NoError(t, err)
	_, hashB, prefixB, err := scim.GenerateBearerSecret()
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	intA := &scim.Integration{
		AccountID:         "acc-a",
		Provider:          scim.ProviderEntra,
		Prefix:            "waad|entra",
		ConnectorID:       "conn-entra",
		Enabled:           true,
		GroupPrefixes:     []string{"nb-"},
		UserGroupPrefixes: []string{"vpn-"},
		AuthTokenHash:     hashA,
		AuthTokenPrefix:   prefixA,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	require.NoError(t, repo.CreateIntegration(ctx, intA))
	require.Greater(t, intA.ID, scim.IntegrationID(0))

	// Duplicate provider in same account must fail with AlreadyExists.
	dup := intA.Copy()
	dup.ID = 0
	dup.AuthTokenHash = scim.HashBearerSecret("different-secret")
	assertStatusType(t, repo.CreateIntegration(ctx, dup), status.AlreadyExists)

	// Same provider in different account is allowed.
	intB := &scim.Integration{
		AccountID:       "acc-b",
		Provider:        scim.ProviderEntra,
		Enabled:         true,
		AuthTokenHash:   hashB,
		AuthTokenPrefix: prefixB,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	require.NoError(t, repo.CreateIntegration(ctx, intB))

	// Cross-account isolation on Get and List.
	_, err = repo.GetIntegration(ctx, "acc-b", intA.ID)
	assertStatusType(t, err, status.NotFound)

	listA, err := repo.ListIntegrations(ctx, "acc-a")
	require.NoError(t, err)
	require.Len(t, listA, 1)
	assert.Equal(t, intA.ID, listA[0].ID)
	assert.Equal(t, []string{"nb-"}, listA[0].GroupPrefixes)
	assert.Equal(t, []string{"vpn-"}, listA[0].UserGroupPrefixes)

	// Token hash lookup resolves exact integration.
	byHash, err := repo.GetIntegrationByTokenHash(ctx, hashA)
	require.NoError(t, err)
	assert.Equal(t, intA.ID, byHash.ID)
	assert.Equal(t, "acc-a", byHash.AccountID)

	// Update fields including setting Enabled=false (non-skipped zero value).
	updated := intA.Copy()
	updated.Enabled = false
	updated.GroupPrefixes = []string{"sec-"}
	updated.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, repo.UpdateIntegration(ctx, updated))

	got, err := repo.GetIntegration(ctx, "acc-a", intA.ID)
	require.NoError(t, err)
	assert.False(t, got.Enabled)
	assert.Equal(t, []string{"sec-"}, got.GroupPrefixes)

	// Rotate token.
	_, hashA2, prefixA2, err := scim.GenerateBearerSecret()
	require.NoError(t, err)
	require.NoError(t, repo.UpdateIntegrationToken(ctx, "acc-a", intA.ID, hashA2, prefixA2, now.Add(2*time.Minute)))
	_, err = repo.GetIntegrationByTokenHash(ctx, hashA)
	assertStatusType(t, err, status.Unauthorized)
	byHash2, err := repo.GetIntegrationByTokenHash(ctx, hashA2)
	require.NoError(t, err)
	assert.Equal(t, intA.ID, byHash2.ID)

	// Touch LastSyncedAt.
	syncTime := now.Add(3 * time.Minute)
	require.NoError(t, repo.TouchLastSyncedAt(ctx, "acc-a", intA.ID, syncTime))
	got, err = repo.GetIntegration(ctx, "acc-a", intA.ID)
	require.NoError(t, err)
	require.NotNil(t, got.LastSyncedAt)
	assert.True(t, got.LastSyncedAt.Equal(syncTime))

	// Add sync log + user/group mapping and verify DeleteIntegration cascades cleanly.
	require.NoError(t, repo.AddSyncLog(ctx, &scim.SyncLog{
		IntegrationID: intA.ID,
		AccountID:     "acc-a",
		Level:         scim.LogLevelInfo,
		Message:       "synced",
		Timestamp:     now,
	}, 10))
	require.NoError(t, repo.CreateUserMapping(ctx, &scim.UserMapping{
		ID:            "u-1",
		IntegrationID: intA.ID,
		AccountID:     "acc-a",
		UserID:        "u-1",
		UserName:      "alice@example.com",
		Active:        true,
	}))
	require.NoError(t, repo.CreateGroupMapping(ctx, &scim.GroupMapping{
		ID:            "g-1",
		IntegrationID: intA.ID,
		AccountID:     "acc-a",
		DisplayName:   "sec-team",
		MemberIDs:     []string{"u-1"},
	}))

	// Transaction rollback must not delete.
	errAbort := errors.New("abort")
	err = conn.RunInTx(ctx, func(tx *db.Tx) error {
		if delErr := repo.WithTx(tx).DeleteIntegration(ctx, "acc-a", intA.ID); delErr != nil {
			return delErr
		}
		return errAbort
	})
	require.ErrorIs(t, err, errAbort)
	_, err = repo.GetIntegration(ctx, "acc-a", intA.ID)
	require.NoError(t, err)

	// Actual delete removes integration, logs, and mappings.
	require.NoError(t, conn.RunInTx(ctx, func(tx *db.Tx) error {
		return repo.WithTx(tx).DeleteIntegration(ctx, "acc-a", intA.ID)
	}))
	_, err = repo.GetIntegration(ctx, "acc-a", intA.ID)
	assertStatusType(t, err, status.NotFound)

	logs, err := repo.ListSyncLogs(ctx, "acc-a", intA.ID, 10)
	require.NoError(t, err)
	assert.Empty(t, logs)
	users, err := repo.ListUserMappings(ctx, "acc-a", intA.ID)
	require.NoError(t, err)
	assert.Empty(t, users)
	groups, err := repo.ListGroupMappings(ctx, "acc-a", intA.ID)
	require.NoError(t, err)
	assert.Empty(t, groups)
}

func TestRepository_SyncLogBoundedRetention(t *testing.T) {
	repo, _ := newSCIMTestRepo(t)
	ctx := context.Background()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const maxLogs = 5
	for i := 1; i <= 8; i++ {
		require.NoError(t, repo.AddSyncLog(ctx, &scim.SyncLog{
			IntegrationID: 1,
			AccountID:     "acc-a",
			Level:         scim.LogLevelInfo,
			Message:       fmt.Sprintf("event-%d", i),
			Timestamp:     base.Add(time.Duration(i) * time.Second),
		}, maxLogs))
	}

	logs, err := repo.ListSyncLogs(ctx, "acc-a", 1, 50)
	require.NoError(t, err)
	require.Len(t, logs, maxLogs, "sync logs should be pruned to retention cap")
	assert.Equal(t, "event-8", logs[0].Message, "newest log should be first")
	assert.Equal(t, "event-4", logs[4].Message, "oldest retained log should be event-4")
}

func TestRepository_CaseInsensitiveMappingLookups(t *testing.T) {
	repo, _ := newSCIMTestRepo(t)
	ctx := context.Background()

	require.NoError(t, repo.CreateUserMapping(ctx, &scim.UserMapping{
		ID:            "u-1",
		IntegrationID: 1,
		AccountID:     "acc-a",
		UserID:        "u-1",
		ExternalID:    "ext-1",
		UserName:      "Alice@Example.COM",
		Active:        true,
	}))

	gotUser, err := repo.GetUserMappingByUserName(ctx, "acc-a", 1, "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "u-1", gotUser.ID)

	gotExt, err := repo.GetUserMappingByExternalID(ctx, "acc-a", 1, "ext-1")
	require.NoError(t, err)
	assert.Equal(t, "u-1", gotExt.ID)

	require.NoError(t, repo.CreateGroupMapping(ctx, &scim.GroupMapping{
		ID:            "g-1",
		IntegrationID: 1,
		AccountID:     "acc-a",
		DisplayName:   "Eng-Backend",
		MemberIDs:     []string{"u-1"},
	}))

	gotGroup, err := repo.GetGroupMappingByDisplayName(ctx, "acc-a", 1, "eng-backend")
	require.NoError(t, err)
	assert.Equal(t, "g-1", gotGroup.ID)
	assert.Equal(t, "Eng-Backend", gotGroup.DisplayName)
}

func TestRepository_ScopedUpdatesPreventCrossAccountOverwrite(t *testing.T) {
	repo, _ := newSCIMTestRepo(t)
	ctx := context.Background()
	now := time.Now().UTC()

	origUser := &scim.UserMapping{
		ID:            "scim-u-1",
		IntegrationID: 1,
		AccountID:     "acc-a",
		UserID:        "gannet-u-1",
		UserName:      "alice@example.com",
		DisplayName:   "Alice Original",
		Active:        true,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	require.NoError(t, repo.CreateUserMapping(ctx, origUser))

	// Duplicate PK from another account must fail instead of overwriting.
	conflictUser := origUser.Copy()
	conflictUser.AccountID = "acc-b"
	conflictUser.IntegrationID = 2
	conflictUser.DisplayName = "Hijacked"
	assertStatusType(t, repo.CreateUserMapping(ctx, conflictUser), status.AlreadyExists)

	// Scoped update from wrong account must return NotFound and leave original intact.
	assertStatusType(t, repo.UpdateUserMapping(ctx, conflictUser), status.NotFound)

	gotUser, err := repo.GetUserMapping(ctx, "acc-a", 1, "scim-u-1")
	require.NoError(t, err)
	assert.Equal(t, "Alice Original", gotUser.DisplayName)

	origGroup := &scim.GroupMapping{
		ID:            "scim-g-1",
		IntegrationID: 1,
		AccountID:     "acc-a",
		DisplayName:   "OriginalGroup",
		MemberIDs:     []string{"scim-u-1"},
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	require.NoError(t, repo.CreateGroupMapping(ctx, origGroup))

	conflictGroup := origGroup.Copy()
	conflictGroup.AccountID = "acc-b"
	conflictGroup.IntegrationID = 2
	conflictGroup.DisplayName = "HijackedGroup"
	assertStatusType(t, repo.CreateGroupMapping(ctx, conflictGroup), status.AlreadyExists)
	assertStatusType(t, repo.UpdateGroupMapping(ctx, conflictGroup), status.NotFound)

	gotGroup, err := repo.GetGroupMapping(ctx, "acc-a", 1, "scim-g-1")
	require.NoError(t, err)
	assert.Equal(t, "OriginalGroup", gotGroup.DisplayName)
}
