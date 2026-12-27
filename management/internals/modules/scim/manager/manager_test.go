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
	"github.com/netbirdio/netbird/shared/management/integration_reference"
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
	mgr              scim.Manager
	store            *store.SqlStore
	repo             scim.Repository
	events           []recordedEvent
	mu               sync.Mutex
	failGroupDeletes map[string]bool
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
		store:            sqlStore,
		repo:             NewRepository(sqlStore.Conn()),
		failGroupDeletes: make(map[string]bool),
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
			env.mu.Lock()
			shouldFail := env.failGroupDeletes[groupID]
			env.mu.Unlock()
			if shouldFail {
				return status.Errorf(status.InvalidArgument, "group is linked to policy")
			}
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
	assert.NotContains(t, scimAlice.ID, "/", "SCIM resource ID must be URL-safe and decoupled from Dex ID")
	aliceMapping, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, scimAlice.ID)
	require.NoError(t, err)
	assert.Equal(t, expectedDexID, aliceMapping.UserID, "connector_id should derive Dex-encoded Gannet user ID")

	_, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	assertStatusType(t, err, status.NotFound)

	// Create a non-matching Gannet group ("vpn-access"):
	// does NOT create a Gannet group, DOES qualify its members for user provisioning!
	vpnGroup, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "vpn-access",
		Members:     []scim.GroupMember{{Value: scimAlice.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	vpnMapping, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, vpnGroup.ID)
	require.NoError(t, err)
	assert.Empty(t, vpnMapping.GroupID)

	// Alice should now be provisioned in Gannet!
	gannetAlice, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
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

	engMapping, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, engGroup.ID)
	require.NoError(t, err)
	require.NotEmpty(t, engMapping.GroupID)

	gannetEng, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, engMapping.GroupID)
	require.NoError(t, err)
	assert.Equal(t, "nb-engineering", gannetEng.Name)
	assert.Equal(t, types.GroupIssuedIntegration, gannetEng.Issued)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{scimManualGroupID, engMapping.GroupID}, gannetAlice.AutoGroups)

	// Remove Alice from "vpn-access" via Entra-style member remove filter:
	// Alice no longer belongs to any group matching user_group_prefixes -> blocked, SCIM groups stripped, manual group kept!
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, vpnGroup.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "Remove", Path: fmt.Sprintf(`members[value eq %q]`, scimAlice.ID)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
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

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.False(t, gannetAlice.Blocked)
	assert.ElementsMatch(t, []string{scimManualGroupID, engMapping.GroupID}, gannetAlice.AutoGroups)

	// Offboard Alice via Entra string boolean active="False" -> blocked and SCIM AutoGroups stripped!
	_, err = env.mgr.PatchSCIMUser(ctx, integration, scimAlice.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "Replace", Path: "active", Value: json.RawMessage(`"False"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.True(t, gannetAlice.Blocked)
	assert.Equal(t, []string{scimManualGroupID}, gannetAlice.AutoGroups, "deactivated user should have SCIM AutoGroups stripped")

	// Re-activate via Okta path-less PatchOp -> unblocked and SCIM AutoGroups restored!
	_, err = env.mgr.PatchSCIMUser(ctx, integration, scimAlice.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Value: json.RawMessage(`{"active": true, "displayName": "Alice Updated"}`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.False(t, gannetAlice.Blocked)
	assert.Equal(t, "Alice Updated", gannetAlice.Name)
	assert.ElementsMatch(t, []string{scimManualGroupID, engMapping.GroupID}, gannetAlice.AutoGroups)

	// Delete Alice via SCIM -> blocked in Gannet, SCIM groups removed, Issued released to api, SCIM mapping gone.
	require.NoError(t, env.mgr.DeleteSCIMUser(ctx, integration, scimAlice.ID))
	gannetAlice, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.True(t, gannetAlice.Blocked)
	assert.Equal(t, []string{scimManualGroupID}, gannetAlice.AutoGroups)
	assert.Equal(t, types.UserIssuedAPI, gannetAlice.Issued, "offboarded user should release integration ownership")
	assert.Equal(t, integration_reference.IntegrationReference{}, gannetAlice.IntegrationReference)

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
	require.NoError(t, env.repo.CreateUserMapping(ctx, &scim.UserMapping{
		ID:            "scim-owner-map",
		IntegrationID: integration.ID,
		AccountID:     scimTestAccountID,
		UserID:        scimOwnerUserID,
		UserName:      scimOwnerUserEmail,
		Email:         scimOwnerUserEmail,
		Active:        true,
		Provisioned:   true,
	}))

	_, err = env.mgr.PatchSCIMUser(ctx, integration, "scim-owner-map", &scim.PatchRequest{
		Schemas:    []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{{Op: "replace", Path: "active", Value: json.RawMessage(`false`)}},
	}, scimTestBaseURL)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusForbidden, protoErr.Status)

	err = env.mgr.DeleteSCIMUser(ctx, integration, "scim-owner-map")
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
	scimGroupIDs := make([]string, 0, numGroups)
	gannetGroupIDs := make([]string, 0, numGroups)
	for i := 0; i < numGroups; i++ {
		g, createErr := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
			DisplayName: fmt.Sprintf("team-%d", i),
		}, scimTestBaseURL)
		require.NoError(t, createErr)
		scimGroupIDs = append(scimGroupIDs, g.ID)
		gm, gmErr := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, g.ID)
		require.NoError(t, gmErr)
		gannetGroupIDs = append(gannetGroupIDs, gm.GroupID)
	}

	var wg sync.WaitGroup
	errs := make(chan error, numGroups)
	for _, gid := range scimGroupIDs {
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

	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, u.ID)
	require.NoError(t, err)
	storedUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.ElementsMatch(t, gannetGroupIDs, storedUser.AutoGroups, "concurrent group patches must not lose any AutoGroup membership")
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
	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, u.ID)
	require.NoError(t, err)

	// Start with a non-matching group name -> no Gannet group created.
	g, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "internal-ops",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gMap, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, g.ID)
	require.NoError(t, err)
	assert.Empty(t, gMap.GroupID)

	// Rename into "sync-ops" -> Gannet group created and added to user's AutoGroups.
	_, err = env.mgr.ReplaceSCIMGroup(ctx, integration, g.ID, &scim.Group{
		DisplayName: "sync-ops",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gMap, err = env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, g.ID)
	require.NoError(t, err)
	require.NotEmpty(t, gMap.GroupID)
	firstGannetGroupID := gMap.GroupID

	gannetGrp, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, firstGannetGroupID)
	require.NoError(t, err)
	assert.Equal(t, "sync-ops", gannetGrp.Name)

	storedUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Equal(t, []string{firstGannetGroupID}, storedUser.AutoGroups)

	// Out-of-band deletion of Gannet group followed by PATCH recovers with a fresh Gannet group.
	require.NoError(t, env.store.DeleteGroup(ctx, scimTestAccountID, firstGannetGroupID))
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, g.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Path: "displayName", Value: json.RawMessage(`"sync-ops-v2"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	gMap, err = env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, g.ID)
	require.NoError(t, err)
	require.NotEmpty(t, gMap.GroupID)
	assert.NotEqual(t, firstGannetGroupID, gMap.GroupID)
	recoveredGannetID := gMap.GroupID

	storedUser, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Equal(t, []string{recoveredGannetID}, storedUser.AutoGroups)

	// Rename back out to "private-ops" -> Gannet group removed from user AutoGroups and deleted.
	_, err = env.mgr.PatchSCIMGroup(ctx, integration, g.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Path: "displayName", Value: json.RawMessage(`"private-ops"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	storedUser, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Empty(t, storedUser.AutoGroups)

	_, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, recoveredGannetID)
	assertStatusType(t, err, status.NotFound)
}

func TestManager_StaleIntegrationRejectedUnderLock(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderEntra,
	})
	require.NoError(t, err)
	staleSnapshot := integration.Copy()

	// Disable integration: mutating SCIM calls using stale snapshot must fail with 401.
	disabled := false
	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "", scim.UpdateIntegrationInput{Enabled: &disabled})
	require.NoError(t, err)

	var protoErr *scim.ProtocolError
	_, err = env.mgr.CreateSCIMUser(ctx, staleSnapshot, &scim.User{UserName: "stale1@example.com"}, scimTestBaseURL)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusUnauthorized, protoErr.Status)

	// Re-enable then rotate token: stale snapshot carrying old token hash must still fail with 401.
	enabled := true
	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "", scim.UpdateIntegrationInput{Enabled: &enabled})
	require.NoError(t, err)
	_, err = env.mgr.RegenerateToken(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "")
	require.NoError(t, err)

	_, err = env.mgr.CreateSCIMGroup(ctx, staleSnapshot, &scim.Group{DisplayName: "StaleGroup"}, scimTestBaseURL)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusUnauthorized, protoErr.Status)

	// Delete integration: fresh snapshot fails with 401 as well.
	current, err := env.mgr.GetIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "")
	require.NoError(t, err)
	require.NoError(t, env.mgr.DeleteIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, ""))

	_, err = env.mgr.CreateSCIMUser(ctx, current, &scim.User{UserName: "deleted@example.com"}, scimTestBaseURL)
	require.ErrorAs(t, err, &protoErr)
	assert.Equal(t, http.StatusUnauthorized, protoErr.Status)
}

func TestManager_DeleteIntegrationReleasesOwnership(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderOkta,
	})
	require.NoError(t, err)

	u, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{UserName: "release@example.com"}, scimTestBaseURL)
	require.NoError(t, err)
	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, u.ID)
	require.NoError(t, err)

	g, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "ReleaseGroup",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)
	gMap, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, g.ID)
	require.NoError(t, err)

	// Confirm both are marked integration-issued before deletion.
	gannetUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Equal(t, types.UserIssuedIntegration, gannetUser.Issued)
	gannetGroup, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, gMap.GroupID)
	require.NoError(t, err)
	assert.Equal(t, types.GroupIssuedIntegration, gannetGroup.Issued)

	// Delete integration -> ownership released to API so Admins/Owners can manage/delete them.
	require.NoError(t, env.mgr.DeleteIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, ""))

	gannetUser, err = env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Equal(t, types.UserIssuedAPI, gannetUser.Issued)
	assert.Equal(t, integration_reference.IntegrationReference{}, gannetUser.IntegrationReference)

	gannetGroup, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, gMap.GroupID)
	require.NoError(t, err)
	assert.Equal(t, types.GroupIssuedAPI, gannetGroup.Issued)
	assert.Equal(t, integration_reference.IntegrationReference{}, gannetGroup.IntegrationReference)
}

func TestManager_UpdateIntegrationReconcilesPrefixes(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider:          scim.ProviderGeneric,
		GroupPrefixes:     []string{"nb-"},
		UserGroupPrefixes: []string{"vpn-"},
	})
	require.NoError(t, err)

	u, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{UserName: "prefix-user@example.com"}, scimTestBaseURL)
	require.NoError(t, err)
	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, u.ID)
	require.NoError(t, err)

	_, err = env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "vpn-all",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	nbGrp, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "nb-core",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)
	nbMap, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, nbGrp.ID)
	require.NoError(t, err)
	oldNbGannetID := nbMap.GroupID
	require.NotEmpty(t, oldNbGannetID)

	opsGrp, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "ops-team",
		Members:     []scim.GroupMember{{Value: u.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	// Switch group_prefixes from ["nb-"] to ["ops-"] via UpdateIntegration.
	newGroupPrefixes := []string{"ops-"}
	_, err = env.mgr.UpdateIntegration(ctx, scimTestAccountID, scimOwnerUserID, integration.ID, "", scim.UpdateIntegrationInput{
		GroupPrefixes: &newGroupPrefixes,
	})
	require.NoError(t, err)

	// nb-core Gannet group should be removed; ops-team Gannet group should now exist and be in user's AutoGroups.
	_, err = env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, oldNbGannetID)
	assertStatusType(t, err, status.NotFound)

	opsMap, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, opsGrp.ID)
	require.NoError(t, err)
	require.NotEmpty(t, opsMap.GroupID)

	gannetUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uMap.UserID)
	require.NoError(t, err)
	assert.Equal(t, []string{opsMap.GroupID}, gannetUser.AutoGroups)
}

func TestManager_ServiceUserProtectionAndDeterministicPatch(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Seed a service user whose ID collides with "auth0|svc-ext-id".
	const svcUserID = "auth0|svc-ext-id"
	svcUser := types.NewUser(svcUserID, types.UserRoleAdmin, true, false, "CI Bot", []string{}, types.UserIssuedAPI, "", "")
	svcUser.AccountID = scimTestAccountID
	require.NoError(t, env.store.SaveUser(ctx, svcUser))

	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderGeneric,
		Prefix:   "auth0",
	})
	require.NoError(t, err)

	// SCIM create with colliding externalId must NOT link to or overwrite the service user.
	created, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName:   "human@example.com",
		ExternalID: "svc-ext-id",
	}, scimTestBaseURL)
	require.NoError(t, err)

	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, created.ID)
	require.NoError(t, err)
	assert.NotEqual(t, svcUserID, uMap.UserID, "SCIM must not overwrite an existing service user")

	storedSvc, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, svcUserID)
	require.NoError(t, err)
	assert.True(t, storedSvc.IsServiceUser)
	assert.Equal(t, "CI Bot", storedSvc.ServiceUserName)

	// Path-less PATCH with both displayName and name.formatted must deterministically prefer displayName.
	for i := 0; i < 20; i++ {
		patched, patchErr := env.mgr.PatchSCIMUser(ctx, integration, created.ID, &scim.PatchRequest{
			Schemas: []string{scim.SchemaPatchOp},
			Operations: []scim.PatchOperation{
				{Op: "replace", Value: json.RawMessage(`{"displayName": "Explicit Display", "name.formatted": "Formatted Fallback"}`)},
			},
		}, scimTestBaseURL)
		require.NoError(t, patchErr)
		assert.Equal(t, "Explicit Display", patched.DisplayName)
	}

	// Verify OnAccountDeleted cleans up per-account mutex entry cleanly.
	require.NoError(t, env.mgr.OnAccountDeleted(ctx, scimTestAccountID))
	impl := env.mgr.(*managerImpl)
	impl.accountLocksMu.Lock()
	_, exists := impl.accountLocks[scimTestAccountID]
	impl.accountLocksMu.Unlock()
	assert.False(t, exists, "OnAccountDeleted should remove account lock map entry")

	// Verify Dex ID uses URL-safe base64url encoding (no '/') and SCIM ID stays URL-safe.
	entraInt, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider:    scim.ProviderEntra,
		ConnectorID: "entra-slash",
	})
	require.NoError(t, err)
	slashExtID := "entra-obj-???"
	encodedDexID := dex.EncodeDexUserID(slashExtID, "entra-slash")
	require.Contains(t, encodedDexID, "_")
	require.NotContains(t, encodedDexID, "/")
	slashUser, err := env.mgr.CreateSCIMUser(ctx, entraInt, &scim.User{
		UserName:   "slash@example.com",
		ExternalID: slashExtID,
	}, scimTestBaseURL)
	require.NoError(t, err)
	assert.NotContains(t, slashUser.ID, "/")
}

func TestManager_ExternalOIDCRawExternalIDRetainedGroupOwnershipAndSecondaryEmailPatch(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Seed a user with ID "ext-collide" in the other account to verify cross-account collision fallback.
	otherUser := types.NewRegularUser("ext-collide", "other@other.com", "Other Account User")
	otherUser.AccountID = scimOtherAccountID
	require.NoError(t, env.store.SaveUser(ctx, otherUser))

	// Create SCIM integration without ConnectorID or Prefix (external OIDC deployment).
	integration, _, err := env.mgr.CreateIntegration(ctx, scimTestAccountID, scimOwnerUserID, scim.CreateIntegrationInput{
		Provider: scim.ProviderGeneric,
	})
	require.NoError(t, err)

	// External OIDC user with non-empty externalId should use raw externalId as User.Id.
	oidcUser, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName:    "alice@example.com",
		ExternalID:  "oidc-sub-alice-123",
		DisplayName: "Alice OIDC",
		Emails:      []scim.Email{{Value: "alice@example.com", Type: "work", Primary: true}},
	}, scimTestBaseURL)
	require.NoError(t, err)

	uMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, oidcUser.ID)
	require.NoError(t, err)
	assert.Equal(t, "oidc-sub-alice-123", uMap.UserID, "external OIDC user without connector_id/prefix must use raw externalId")

	gannetAlice, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, "oidc-sub-alice-123")
	require.NoError(t, err)
	assert.Equal(t, scimTestAccountID, gannetAlice.AccountID)

	// Cross-account colliding externalId must fall back to a fresh UUID.
	colliding, err := env.mgr.CreateSCIMUser(ctx, integration, &scim.User{
		UserName:   "collide@example.com",
		ExternalID: "ext-collide",
	}, scimTestBaseURL)
	require.NoError(t, err)
	cMap, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, colliding.ID)
	require.NoError(t, err)
	assert.NotEqual(t, "ext-collide", cMap.UserID, "cross-account collision must fall back to fresh UUID")

	// Patching or removing secondary emails must NOT overwrite or wipe u.Email.
	_, err = env.mgr.PatchSCIMUser(ctx, integration, oidcUser.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Path: `emails[type eq "other"].value`, Value: json.RawMessage(`"other@personal.example"`)},
			{Op: "add", Path: `emails[type eq "home"].value`, Value: json.RawMessage(`"home@personal.example"`)},
			{Op: "replace", Path: `emails[primary eq false].value`, Value: json.RawMessage(`"secondary@example.com"`)},
			{Op: "remove", Path: `emails[type eq "other"].value`},
			{Op: "remove", Path: `emails[type eq "home"]`},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)

	uMapAfterSecondary, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, oidcUser.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", uMapAfterSecondary.Email, "secondary email patches must not overwrite or wipe primary email")

	// Patching primary/work email DOES update u.Email.
	_, err = env.mgr.PatchSCIMUser(ctx, integration, oidcUser.ID, &scim.PatchRequest{
		Schemas: []string{scim.SchemaPatchOp},
		Operations: []scim.PatchOperation{
			{Op: "replace", Path: `emails[type eq "work"].value`, Value: json.RawMessage(`"alice.new@example.com"`)},
		},
	}, scimTestBaseURL)
	require.NoError(t, err)
	uMapAfterWork, err := env.repo.GetUserMapping(ctx, scimTestAccountID, integration.ID, oidcUser.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice.new@example.com", uMapAfterWork.Email)

	// Retained linked group must release integration ownership when DeleteGroup fails.
	grp, err := env.mgr.CreateSCIMGroup(ctx, integration, &scim.Group{
		DisplayName: "LinkedSCIMGroup",
		Members:     []scim.GroupMember{{Value: oidcUser.ID}},
	}, scimTestBaseURL)
	require.NoError(t, err)
	gMap, err := env.repo.GetGroupMapping(ctx, scimTestAccountID, integration.ID, grp.ID)
	require.NoError(t, err)
	require.NotEmpty(t, gMap.GroupID)

	env.mu.Lock()
	env.failGroupDeletes[gMap.GroupID] = true
	env.mu.Unlock()

	require.NoError(t, env.mgr.DeleteSCIMGroup(ctx, integration, grp.ID))

	retained, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, scimTestAccountID, gMap.GroupID)
	require.NoError(t, err)
	assert.Equal(t, types.GroupIssuedAPI, retained.Issued, "retained SCIM group must release GroupIssuedIntegration ownership")
	assert.Empty(t, retained.IntegrationReference.IntegrationType)
	assert.Equal(t, 0, retained.IntegrationReference.ID)
}
