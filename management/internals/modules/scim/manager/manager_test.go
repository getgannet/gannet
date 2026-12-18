package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/modules/scim"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	scimTestAccountID   = "acc-scim-1"
	scimOtherAccountID  = "acc-scim-2"
	scimOwnerUserID     = "user-owner"
	scimAdminUserID     = "user-admin"
	scimAuditorUserID   = "user-auditor"
	scimRegularUserID   = "user-regular"
	scimNetAdminUserID  = "user-netadmin"
	scimOtherOwnerID    = "user-other-owner"
	scimManualGroupID   = "grp-manual"
	scimTestBaseURL     = "https://gannet.example.com/api/scim/v2"
	scimOwnerUserEmail  = "owner@example.com"
	scimManualGroupName = "ManualGroup"
)

type recordedEvent struct {
	initiatorID string
	targetID    string
	accountID   string
	activity    activity.ActivityDescriber
	meta        map[string]any
}

type testEnv struct {
	mgr    scim.Manager
	store  *store.SqlStore
	repo   scim.Repository
	events []recordedEvent
	mu     sync.Mutex
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()

	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	// Seed primary account and secondary account for cross-account isolation tests.
	require.NoError(t, sqlStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id: scimTestAccountID,
		Users: map[string]*types.User{
			scimOwnerUserID:    types.NewOwnerUser(scimOwnerUserID, scimOwnerUserEmail, "Account Owner"),
			scimAdminUserID:    types.NewUser(scimAdminUserID, types.UserRoleAdmin, false, false, "", []string{}, types.UserIssuedAPI, "admin@example.com", "Admin User"),
			scimAuditorUserID:  types.NewUser(scimAuditorUserID, types.UserRoleAuditor, false, false, "", []string{}, types.UserIssuedAPI, "auditor@example.com", "Auditor User"),
			scimRegularUserID:  types.NewUser(scimRegularUserID, types.UserRoleUser, false, false, "", []string{}, types.UserIssuedAPI, "regular@example.com", "Regular User"),
			scimNetAdminUserID: types.NewUser(scimNetAdminUserID, types.UserRoleNetworkAdmin, false, false, "", []string{}, types.UserIssuedAPI, "netadmin@example.com", "NetAdmin User"),
		},
		Groups: map[string]*types.Group{
			"grp-all":         {ID: "grp-all", AccountID: scimTestAccountID, Name: types.GroupAllName, Issued: types.GroupIssuedAPI},
			scimManualGroupID: {ID: scimManualGroupID, AccountID: scimTestAccountID, Name: scimManualGroupName, Issued: types.GroupIssuedAPI},
		},
	}))

	require.NoError(t, sqlStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id: scimOtherAccountID,
		Users: map[string]*types.User{
			scimOtherOwnerID: types.NewOwnerUser(scimOtherOwnerID, "other-owner@example.com", "Other Owner"),
		},
		Groups: map[string]*types.Group{
			"grp-other-all": {ID: "grp-other-all", AccountID: scimOtherAccountID, Name: types.GroupAllName, Issued: types.GroupIssuedAPI},
		},
	}))

	env := &testEnv{
		store: sqlStore,
		repo:  NewRepository(sqlStore.Conn()),
	}

	am := &mock_server.MockAccountManager{
		StoreEventFunc: func(_ context.Context, initiatorID, targetID, accountID string, activityID activity.ActivityDescriber, meta map[string]any) {
			env.mu.Lock()
			defer env.mu.Unlock()
			env.events = append(env.events, recordedEvent{
				initiatorID: initiatorID,
				targetID:    targetID,
				accountID:   accountID,
				activity:    activityID,
				meta:        meta,
			})
		},
		SaveOrAddUserFunc: func(ctx context.Context, accountID, _ string, update *types.User, addIfNotExists bool) (*types.UserInfo, error) {
			existing, err := sqlStore.GetUserByUserID(ctx, store.LockingStrengthNone, update.Id)
			if err != nil {
				if !addIfNotExists {
					return nil, err
				}
				u := update.Copy()
				u.AccountID = accountID
				if saveErr := sqlStore.SaveUser(ctx, u); saveErr != nil {
					return nil, saveErr
				}
				return u.ToUserInfo(nil)
			}
			if existing.AccountID != accountID {
				return nil, status.Errorf(status.InvalidArgument, "user account mismatch")
			}
			merged := existing.Copy()
			merged.Role = update.Role
			merged.Blocked = update.Blocked
			merged.AutoGroups = update.AutoGroups
			merged.Issued = update.Issued
			merged.IntegrationReference = update.IntegrationReference
			if update.Name != "" {
				merged.Name = update.Name
			}
			if update.Email != "" {
				merged.Email = update.Email
			}
			if saveErr := sqlStore.SaveUser(ctx, merged); saveErr != nil {
				return nil, saveErr
			}
			return merged.ToUserInfo(nil)
		},
		SaveGroupFunc: func(ctx context.Context, accountID, _ string, group *types.Group, create bool) error {
			g := group.Copy()
			g.AccountID = accountID
			if create {
				return sqlStore.CreateGroup(ctx, g)
			}
			return sqlStore.UpdateGroup(ctx, g)
		},
		DeleteGroupFunc: func(ctx context.Context, accountID, _ string, groupID string) error {
			return sqlStore.DeleteGroup(ctx, accountID, groupID)
		},
	}

	perms := permissions.NewManager(sqlStore)
	env.mgr = NewManager(env.repo, sqlStore.Conn(), sqlStore, am, perms)
	return env
}

func (e *testEnv) recordedEvents() []recordedEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]recordedEvent, len(e.events))
	copy(out, e.events)
	return out
}

func TestManager_AdminRBACAndTokenSecurity(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Regular user and network_admin must be denied on all operations.
	for _, deniedUser := range []string{scimRegularUserID, scimNetAdminUserID} {
		_, err := env.mgr.ListIntegrations(ctx, scimTestAccountID, deniedUser, "")
		assertStatusType(t, err, status.PermissionDenied)

		_, _, err = env.mgr.CreateIntegration(ctx, scimTestAccountID, deniedUser, scim.CreateIntegrationInput{Provider: scim.ProviderEntra})
		assertStatusType(t, err, status.PermissionDenied)
	}

	// Auditor cannot create, update, delete, or regenerate tokens.
	_, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimAuditorUserID, scim.CreateIntegrationInput{Provider: scim.ProviderEntra})
	assertStatusType(t, err, status.PermissionDenied)

	// Admin creates an integration.
	created, plainToken, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimAdminUserID, scim.CreateIntegrationInput{
		Provider:          scim.ProviderEntra,
		GroupPrefixes:     []string{"nb-"},
		UserGroupPrefixes: []string{},
	})
	require.NoError(t, err)
	assert.True(t, created.Enabled)
	assert.NotEmpty(t, plainToken)
	assert.NotEqual(t, plainToken, created.AuthTokenHash)
	assert.NotEqual(t, plainToken, created.MaskedToken())

	// Auditor CAN list, get, and read logs, but CANNOT update, rotate token, or delete.
	list, err := env.mgr.ListIntegrations(ctx, scimTestAccountID, scimAuditorUserID, "")
	require.NoError(t, err)
	require.Len(t, list, 1)

	_, err = env.mgr.GetIntegration(ctx, scimTestAccountID, scimAuditorUserID, created.ID, "")
	require.NoError(t, err)

	_, err = env.mgr.GetSyncLogs(ctx, scimTestAccountID, scimAuditorUserID, created.ID, "")
	require.NoError(t, err)

	disabled := false
	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimAuditorUserID, created.ID, "", scim.UpdateIntegrationInput{Enabled: &disabled})
	assertStatusType(t, err, status.PermissionDenied)

	_, err = env.mgr.RegenerateToken(ctx, scimTestAccountID, scimAuditorUserID, created.ID, "")
	assertStatusType(t, err, status.PermissionDenied)

	err = env.mgr.DeleteIntegration(ctx, scimTestAccountID, scimAuditorUserID, created.ID, "")
	assertStatusType(t, err, status.PermissionDenied)

	// Bearer auth succeeds while enabled, fails when disabled, and fails for old token after rotation.
	authed, err := env.mgr.AuthenticateBearerToken(ctx, plainToken)
	require.NoError(t, err)
	assert.Equal(t, created.ID, authed.ID)

	_, err = env.mgr.AuthenticateBearerToken(ctx, plainToken+"tampered")
	require.Error(t, err)

	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimOwnerUserID, created.ID, "", scim.UpdateIntegrationInput{Enabled: &disabled})
	require.NoError(t, err)

	_, err = env.mgr.AuthenticateBearerToken(ctx, plainToken)
	require.Error(t, err, "disabled integration must reject bearer tokens")

	enabled := true
	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimOwnerUserID, created.ID, "", scim.UpdateIntegrationInput{Enabled: &enabled})
	require.NoError(t, err)

	rotatedToken, err := env.mgr.RegenerateToken(ctx, scimTestAccountID, scimOwnerUserID, created.ID, "")
	require.NoError(t, err)
	assert.NotEqual(t, plainToken, rotatedToken)

	_, err = env.mgr.AuthenticateBearerToken(ctx, plainToken)
	require.Error(t, err, "old token must be rejected after rotation")

	authed, err = env.mgr.AuthenticateBearerToken(ctx, rotatedToken)
	require.NoError(t, err)
	assert.Equal(t, created.ID, authed.ID)

	// Cross-account owner cannot view or delete another account's integration.
	_, err = env.mgr.GetIntegration(ctx, scimOtherAccountID, scimOtherOwnerID, created.ID, "")
	assertStatusType(t, err, status.NotFound)

	// Verify audit events were emitted and never contain plaintext secrets.
	require.NoError(t, env.mgr.DeleteIntegration(ctx, scimTestAccountID, scimOwnerUserID, created.ID, ""))
	events := env.recordedEvents()
	require.GreaterOrEqual(t, len(events), 4)
	for _, ev := range events {
		metaBytes, _ := json.Marshal(ev.meta)
		assert.NotContains(t, string(metaBytes), plainToken)
		assert.NotContains(t, string(metaBytes), rotatedToken)
	}
}

func TestManager_PrefixFilteringAndOffboarding(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider:          scim.ProviderEntra,
		ConnectorID:       "entra-conn-1",
		GroupPrefixes:     []string{"nb-"},
		UserGroupPrefixes: []string{"vpn-"},
	})
	require.NoError(t, err)

	// Create SCIM user while user_group_prefixes=["vpn-"] is active:
	// user should be stored in SCIM mapping, but NOT yet provisioned into Gannet users table.
	scimAlice, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName:    "alice@example.com",
		ExternalID:  "entra-obj-alice",
		DisplayName: "Alice Example",
		Emails:      []scim.Email{{Value: "alice@example.com", Type: "work", Primary: true}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	expectedDexID := dex.EncodeDexUserID("entra-obj-alice", "entra-conn-1")
	assert.Equal(t, expectedDexID, scimAlice.ID, "connector_id should derive Dex-encoded user ID")

	_, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	assertStatusType(t, err, status.NotFound)

	// Create a non-matching Gannet group ("vpn-access"):
	// does NOT create a Gannet group, DOES qualify its members for user provisioning!
	vpnGroup, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "vpn-access",
		Members:     []scim.GroupMember{{Value: scimAlice.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	_, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, vpnGroup.ID)
	assertStatusType(t, err, status.NotFound)

	// Alice should now be provisioned in Gannet!
	gannetAlice, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.False(t, gannetAlice.Blocked)
	assert.Equal(t, "alice@example.com", gannetAlice.Email)
	assert.Equal(t, types.UserIssuedIntegration, gannetAlice.Issued)

	// Simulate admin manually adding a non-SCIM group to Alice; SCIM must preserve it.
	gannetAlice.AutoGroups = []string{scimManualGroupID}
	require.NoError(t, env.store.SaveUser(ctx, gannetAlice))

	// Create a matching Gannet group ("nb-engineering") with Alice as member.
	engGroup, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "nb-engineering",
		Members:     []scim.GroupMember{{Value: scimAlice.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetEng, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, engGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, "nb-engineering", gannetEng.Name)
	assert.Equal(t, types.GroupIssuedIntegration, gannetEng.Issued)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{scimManualGroupID, engGroup.ID}, gannetAlice.AutoGroups)

	// Remove Alice from "vpn-access" via Entra-style member remove filter:
	// Alice no longer belongs to any group matching user_group_prefixes -> blocked, SCIM groups stripped, manual group kept!
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, vpnGroup.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "Remove", Path: fmt.Sprintf(`members[value eq %q]`, scimAlice.ID)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.True(t, gannetAlice.Blocked, "user removed from all qualifying user groups must be blocked")
	assert.Equal(t, []string{scimManualGroupID}, gannetAlice.AutoGroups)

	// Re-add Alice to "vpn-access" -> unblocked and nb-engineering restored!
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, vpnGroup.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "Add", Path: "members", Value: json.RawMessage(fmt.Sprintf(`[{"value": %q}]`, scimAlice.ID))},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.False(t, gannetAlice.Blocked)
	assert.ElementsMatch(t, []string{scimManualGroupID, engGroup.ID}, gannetAlice.AutoGroups)

	// Offboard Alice via Entra string boolean active="False".
	_, err = env.mgr.PatchSCIMUser(ctx, integration, scimAlice.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "Replace", Path: "active", Value: json.RawMessage(`"False"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.True(t, gannetAlice.Blocked)

	// Re-activate via Okta path-less PatchOp.
	_, err = env.mgr.PatchSCIMUser(ctx, integration, scimAlice.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Value: json.RawMessage(`{"active": true, "displayName": "Alice Updated"}`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.False(t, gannetAlice.Blocked)
	assert.Equal(t, "Alice Updated", gannetAlice.Name)

	// Delete Alice via SCIM -> blocked in Gannet, SCIM groups removed, SCIM mapping gone.
	require.NoError(t, env.mgr.DeleteSCIMUser(ctx, integration, scimAlice.ID))
	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimAlice.ID)
	require.NoError(t, err)
	assert.True(t, gannetAlice.Blocked)
	assert.Equal(t, []string{scimManualGroupID}, gannetAlice.AutoGroups)

	_, err = env.mgr.GetSCIMUser(ctx, integration, scimAlice.ID, scimTestBaseURL)
	require.Error(t, err)

	// Sync logs should have recorded all operations.
	logs, err := env.mgr.GetSyncLogs(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "")
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(logs), 5)
}

func TestManager_NeverModifiesOrDeletesOwner(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderGeneric,
	})
	require.NoError(t, err)

	// Attempting to provision a SCIM user matching the account Owner email must be rejected with 403.
	_, err = env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName: scimOwnerUserEmail,
		Emails:   []scim.Email{{Value: scimOwnerUserEmail, Primary: true}},
	}, scimTestBaseURL)
	require.Error(t, err)
	var protoErr *scim.ProtocolError
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusForbidden, protoErr.Status)

	// Even if a stale mapping pointed to the owner ID, PATCH/PUT/DELETE must refuse to touch the owner.
	require.NoError(t, env.repo.SaveUserMapping(ctx, &scim.UserMapping{
		ID:            scimOwnerUserID,
		IntegrationID: integration.ID,
		AccountID:     scimTestAccountID,
		UserID:        scimOwnerUserID,
		UserName:      scimOwnerUserEmail,
		Email:         scimOwnerUserEmail,
		Active:        true,
		Provisioned:   true,
	}))

	_, err = env.mgr.PatchSCIMUser(ctx, integration, scimOwnerUserID, &scim.PatchRequest{
		Schemas:    []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{{Op: "replace", Path: "active", Value: json.RawMessage(`false`)}},
	}, scimTestBaseURL)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusForbidden, protoErr.Status)

	err = env.mgr.DeleteSCIMUser(ctx, integration, scimOwnerUserID)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusForbidden, protoErr.Status)

	owner, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, scimOwnerUserID)
	require.NoError(t, err)
	assert.Equal(t, types.UserRoleOwner, owner.Role)
	assert.False(t, owner.Blocked)
}

func TestManager_ConcurrentGroupPatchesRaceSafe(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderOkta,
	})
	require.NoError(t, err)

	u, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName: "concurrent@example.com",
	}, scimTestBaseURL)
	require.NoError(t, err)

	const numGroups = 6
	groupIDs := make([]string, 0, numGroups)
	for i := 0; i < numGroups; i++ {
		g, createErr := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
			DisplayName: fmt.Sprintf("team-%d", i),
		}, scimTestBaseURL)
		require.NoError(t, createErr)
		groupIDs = append(groupIDs, g.ID)
	}

	var wg sync.WaitGroup
	errs := make(chan error, numGroups)
	for _, gid := range groupIDs {
		wg.Add(1)
		go func(groupID string) {
			defer wg.Done()
			_, patchErr := env.mgr.PatchSCIMGroup(ctx, integration, groupID, &scim.PatchRequest{
				Schemas: []string{scim.SchemaPatchOp},
				Operations: []scim.PatchOperation{
					{Op: "add", Path: "members", Value: json.RawMessage(fmt.Sprintf(`[{"value": %q}]`, u.ID))},
				},
			}, scimTestBaseURL)
			if patchErr != nil {
				errs <- patchErr
			}
		}(gid)
	}
	wg.Wait()
	close(errs)
	for patchErr := range errs {
		require.NoError(t, patchErr)
	}

	storedUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, u.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, groupIDs, storedUser.AutoGroups, "concurrent group patches must not lose any AutoGroup membership")
}

func TestManager_GroupRenameAcrossPrefixBoundary(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider:      scim.ProviderGeneric,
		GroupPrefixes: []string{"sync-"},
	})
	require.NoError(t, err)

	u, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName: "rename-member@example.com",
	}, scimTestBaseURL)
	require.NoError(t, err)

	// Start with a non-matching group name -> no Gannet group created.
	g, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "internal-ops",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	_, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, g.ID)
	assertStatusType(t, err, status.NotFound)

	// Rename into "sync-ops" -> Gannet group created and added to user's AutoGroups.
	_, err = env.mgr.ReplaceSCIMGroup(ctx, integration, g.ID, &scim.Group{
		DisplayName: "sync-ops",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetGrp, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, g.ID)
	require.NoError(t, err)
	assert.Equal(t, "sync-ops", gannetGrp.Name)

	storedUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, u.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{g.ID}, storedUser.AutoGroups)

	// Rename back out to "private-ops" -> Gannet group removed from user AutoGroups and deleted.
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, g.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Path: "displayName", Value: json.RawMessage(`"private-ops"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	storedUser, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, u.ID)
	require.NoError(t, err)
	assert.Empty(t, storedUser.AutoGroups)

	_, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, g.ID)
	assertStatusType(t, err, status.NotFound)
}
