package manager

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	testAccountID      = "acc-idppull-1"
	testOtherAccountID = "acc-idppull-2"
	testOwnerUserID    = "user-owner"
	testAdminUserID    = "user-admin"
	testAuditorUserID  = "user-auditor"
	testRegularUserID  = "user-regular"
	testNetAdminUserID = "user-netadmin"
	testServiceUserID  = "user-service"
	testLocalUserID    = "user-local"
	testOtherOwnerID   = "user-other-owner"
	testManualGroupID  = "grp-manual"
	testOwnerEmail     = "owner@example.com"
)

type recordedEvent struct {
	initiatorID string
	targetID    string
	accountID   string
	activity    activity.ActivityDescriber
	meta        map[string]any
}

type testEnv struct {
	mgr                 idppull.Manager
	store               *store.SqlStore
	repo                idppull.Repository
	fe                  *crypt.FieldEncrypt
	events              []recordedEvent
	mu                  sync.Mutex
	failGroupDeletes    map[string]bool
	saveUserCalls       atomic.Int32
	saveUsersBatchCalls atomic.Int32
	onSaveUser          func()
}

func makeTestGoogleKeyB64(t *testing.T, email string) string {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(privKey)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	raw, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "gannet-test",
		"private_key_id": "kid-1",
		"private_key":    string(pemBytes),
		"client_email":   email,
	})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(raw)
}

func newTestEnv(t *testing.T, opts Options, withEncrypt bool) *testEnv {
	t.Helper()
	ctx := context.Background()

	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	localUser := types.NewUser(testLocalUserID, types.UserRoleUser, false, false, "", []string{testManualGroupID}, types.UserIssuedAPI, "local@example.com", "Local User")
	svcUser := types.NewUser(testServiceUserID, types.UserRoleAdmin, false, true, "", []string{}, types.UserIssuedAPI, "svc@example.com", "Service User")

	require.NoError(t, sqlStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id: testAccountID,
		Users: map[string]*types.User{
			testOwnerUserID:    types.NewOwnerUser(testOwnerUserID, testOwnerEmail, "Account Owner"),
			testAdminUserID:    types.NewUser(testAdminUserID, types.UserRoleAdmin, false, false, "", []string{}, types.UserIssuedAPI, "admin@example.com", "Admin User"),
			testAuditorUserID:  types.NewUser(testAuditorUserID, types.UserRoleAuditor, false, false, "", []string{}, types.UserIssuedAPI, "auditor@example.com", "Auditor User"),
			testRegularUserID:  types.NewUser(testRegularUserID, types.UserRoleUser, false, false, "", []string{}, types.UserIssuedAPI, "regular@example.com", "Regular User"),
			testNetAdminUserID: types.NewUser(testNetAdminUserID, types.UserRoleNetworkAdmin, false, false, "", []string{}, types.UserIssuedAPI, "netadmin@example.com", "NetAdmin User"),
			testServiceUserID:  svcUser,
			testLocalUserID:    localUser,
		},
		Groups: map[string]*types.Group{
			"grp-all":         {ID: "grp-all", AccountID: testAccountID, Name: types.GroupAllName, Issued: types.GroupIssuedAPI},
			testManualGroupID: {ID: testManualGroupID, AccountID: testAccountID, Name: "ManualGroup", Issued: types.GroupIssuedAPI},
		},
	}))

	require.NoError(t, sqlStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id: testOtherAccountID,
		Users: map[string]*types.User{
			testOtherOwnerID: types.NewOwnerUser(testOtherOwnerID, "other-owner@example.com", "Other Owner"),
		},
		Groups: map[string]*types.Group{
			"grp-other-all": {ID: "grp-other-all", AccountID: testOtherAccountID, Name: types.GroupAllName, Issued: types.GroupIssuedAPI},
		},
	}))

	var fe *crypt.FieldEncrypt
	if withEncrypt {
		fe = newTestFieldEncrypt(t)
	}

	env := &testEnv{
		store:            sqlStore,
		repo:             NewRepository(sqlStore.Conn(), fe),
		fe:               fe,
		failGroupDeletes: make(map[string]bool),
	}

	saveSingleUser := func(ctx context.Context, accountID string, update *types.User, addIfNotExists bool) (*types.UserInfo, error) {
		env.saveUserCalls.Add(1)
		env.mu.Lock()
		hook := env.onSaveUser
		env.mu.Unlock()
		if hook != nil {
			hook()
		}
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
			return saveSingleUser(ctx, accountID, update, addIfNotExists)
		},
		SaveOrAddUsersFunc: func(ctx context.Context, accountID, _ string, updates []*types.User, addIfNotExists bool) ([]*types.UserInfo, error) {
			if len(updates) == 0 {
				return nil, nil
			}
			env.saveUsersBatchCalls.Add(1)
			infos := make([]*types.UserInfo, 0, len(updates))
			for _, u := range updates {
				info, saveErr := saveSingleUser(ctx, accountID, u, addIfNotExists)
				if saveErr != nil {
					return infos, saveErr
				}
				infos = append(infos, info)
			}
			return infos, nil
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
				return status.Errorf(status.PreconditionFailed, "group is linked to policy")
			}
			return sqlStore.DeleteGroup(ctx, accountID, groupID)
		},
	}

	pm := permissions.NewManager(sqlStore)
	env.mgr = NewManager(env.repo, sqlStore.Conn(), sqlStore, am, pm, opts)
	t.Cleanup(env.mgr.Stop)
	return env
}

type stubFetcher struct {
	googleFn func(ctx context.Context, cfg idppull.GoogleFetchConfig) (*idppull.RemoteDirectorySnapshot, error)
	azureFn  func(ctx context.Context, cfg idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error)
}

func (f *stubFetcher) FetchGoogle(ctx context.Context, cfg idppull.GoogleFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
	if f.googleFn != nil {
		return f.googleFn(ctx, cfg)
	}
	return &idppull.RemoteDirectorySnapshot{}, nil
}

func (f *stubFetcher) FetchAzure(ctx context.Context, cfg idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
	if f.azureFn != nil {
		return f.azureFn(ctx, cfg)
	}
	return &idppull.RemoteDirectorySnapshot{}, nil
}

func TestManager_GoogleSyncEndToEndWithHTTPTest(t *testing.T) {
	ctx := context.Background()

	var phase atomic.Int32
	phase.Store(1)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "g-tok"})
		case "/admin/directory/v1/users":
			if phase.Load() == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"users": []map[string]any{
						// Account owner appears in directory and must be protected.
						{"id": "g-owner", "primaryEmail": testOwnerEmail, "name": map[string]string{"fullName": "Owner"}, "suspended": false},
						{"id": "g-alice", "primaryEmail": "alice@example.com", "name": map[string]string{"fullName": "Alice"}, "suspended": false},
						{"id": "g-bob", "primaryEmail": "bob@example.com", "name": map[string]string{"fullName": "Bob"}, "suspended": false},
						{"id": "g-outside", "primaryEmail": "outside@example.com", "name": map[string]string{"fullName": "Outside"}, "suspended": false},
					},
				})
			} else {
				// Phase 2: Bob is removed from directory; Alice becomes suspended.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"users": []map[string]any{
						{"id": "g-owner", "primaryEmail": testOwnerEmail, "name": map[string]string{"fullName": "Owner"}, "suspended": false},
						{"id": "g-alice", "primaryEmail": "alice@example.com", "name": map[string]string{"fullName": "Alice Updated"}, "suspended": true},
					},
				})
			}
		case "/admin/directory/v1/groups":
			if phase.Load() == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"groups": []map[string]any{
						{"id": "gg-eng", "name": "NB-Engineering"},
						{"id": "gg-vpn", "name": "VPN-Users"},
						{"id": "gg-other", "name": "IgnoredGroup"},
						{"id": "gg-all", "name": "All"},
					},
				})
			} else {
				// Phase 2: NB-Engineering is renamed to NB-Platform; gg-vpn kept.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"groups": []map[string]any{
						{"id": "gg-eng", "name": "NB-Platform"},
						{"id": "gg-vpn", "name": "VPN-Users"},
					},
				})
			}
		case "/admin/directory/v1/groups/gg-eng/members":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"members": []map[string]any{
					{"id": "g-alice", "type": "USER"},
					{"id": "g-bob", "type": "USER"},
				},
			})
		case "/admin/directory/v1/groups/gg-vpn/members":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"members": []map[string]any{
					{"id": "g-owner", "type": "USER"},
					{"id": "g-alice", "type": "USER"},
					{"id": "g-bob", "type": "USER"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	fetcher := idppull.NewProviderClient(idppull.ProviderClientOptions{
		HTTPClient: srv.Client(),
		TestEndpoints: &idppull.TestEndpoints{
			GoogleTokenURL:         srv.URL + "/token",
			GoogleDirectoryBaseURL: srv.URL + "/admin/directory/v1",
		},
	})
	env := newTestEnv(t, Options{Fetcher: fetcher}, true)

	created, err := env.mgr.CreateGoogleIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateGoogleInput{
		ServiceAccountKey: makeTestGoogleKeyB64(t, "sync@proj.iam.gserviceaccount.com"),
		CustomerID:        "C01234567",
		GroupPrefixes:     []string{"NB-"},
		UserGroupPrefixes: []string{"VPN-"},
	})
	require.NoError(t, err)

	// Phase 1 sync.
	require.NoError(t, env.mgr.SyncGoogleIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	// Only NB-Engineering matches group_prefixes ("NB-").
	groups, err := env.store.GetAccountGroups(ctx, store.LockingStrengthNone, testAccountID)
	require.NoError(t, err)
	var engGroup *types.Group
	for _, g := range groups {
		if g.Name == "NB-Engineering" {
			engGroup = g
		}
		assert.NotEqual(t, "IgnoredGroup", g.Name)
		assert.NotEqual(t, "VPN-Users", g.Name, "user_group_prefixes group should not be created when not matching group_prefixes")
	}
	require.NotNil(t, engGroup)
	assert.Equal(t, types.GroupIssuedIntegration, engGroup.Issued)
	assert.Equal(t, "google_workspace", engGroup.IntegrationReference.IntegrationType)

	// Alice and Bob qualify via VPN-Users; Outside does not; Owner is untouched; Local user untouched.
	users, err := env.store.GetAccountUsers(ctx, store.LockingStrengthNone, testAccountID)
	require.NoError(t, err)
	byEmail := map[string]*types.User{}
	for _, u := range users {
		byEmail[u.Email] = u
	}
	require.Contains(t, byEmail, "alice@example.com")
	require.Contains(t, byEmail, "bob@example.com")
	assert.NotContains(t, byEmail, "outside@example.com")
	assert.Equal(t, []string{engGroup.ID}, byEmail["alice@example.com"].AutoGroups)
	assert.False(t, byEmail["alice@example.com"].Blocked)
	assert.Equal(t, types.UserIssuedIntegration, byEmail["alice@example.com"].Issued)

	// Owner was NOT modified or taken over by integration.
	owner := byEmail[testOwnerEmail]
	require.NotNil(t, owner)
	assert.Equal(t, types.UserRoleOwner, owner.Role)
	assert.False(t, owner.Blocked)
	assert.NotEqual(t, types.UserIssuedIntegration, owner.Issued)

	// Add a manual group to Bob to verify manual groups survive offboarding.
	bobManual := byEmail["bob@example.com"].Copy()
	bobManual.AutoGroups = append(bobManual.AutoGroups, testManualGroupID)
	require.NoError(t, env.store.SaveUser(ctx, bobManual))

	// Phase 2 sync: NB-Engineering renamed, Bob offboarded, Alice suspended.
	phase.Store(2)
	require.NoError(t, env.mgr.SyncGoogleIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	updatedEng, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, testAccountID, engGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, "NB-Platform", updatedEng.Name)

	bobAfter, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, bobManual.Id)
	require.NoError(t, err)
	assert.True(t, bobAfter.Blocked, "removed remote user must be offboarded (blocked)")
	assert.Equal(t, []string{testManualGroupID}, bobAfter.AutoGroups, "managed groups removed, manual groups preserved")
	assert.Equal(t, types.UserIssuedAPI, bobAfter.Issued, "integration ownership released on offboard")

	aliceAfter, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, byEmail["alice@example.com"].Id)
	require.NoError(t, err)
	assert.True(t, aliceAfter.Blocked, "suspended remote user must be blocked")
	assert.Empty(t, aliceAfter.AutoGroups)

	// Non-IdP local user must never be offboarded.
	localAfter, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, testLocalUserID)
	require.NoError(t, err)
	assert.False(t, localAfter.Blocked)
	assert.Equal(t, []string{testManualGroupID}, localAfter.AutoGroups)

	// Sync logs recorded and integration deleted cleanly releases ownership.
	logs, err := env.mgr.GetGoogleSyncLogs(ctx, testAccountID, testAuditorUserID, created.ID)
	require.NoError(t, err)
	assert.Len(t, logs, 2)
	assert.Equal(t, idppull.LogLevelInfo, logs[0].Level)

	require.NoError(t, env.mgr.DeleteGoogleIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	groupAfterDelete, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, testAccountID, engGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, types.GroupIssuedAPI, groupAfterDelete.Issued, "integration deletion must release group ownership")
}

func TestManager_AzureSyncWithConnectorIDAndOffboarding(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tenant-abc/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "az-tok"})
		case "/v1.0/users":
			enabled := true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "entra-u1", "displayName": "Eve", "mail": "eve@contoso.com", "accountEnabled": enabled},
				},
			})
		case "/v1.0/groups":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "entra-g1", "displayName": "Corp-Dev"},
				},
			})
		case "/v1.0/groups/entra-g1/transitiveMembers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"@odata.type": "#microsoft.graph.user", "id": "entra-u1"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	fetcher := idppull.NewProviderClient(idppull.ProviderClientOptions{
		HTTPClient: srv.Client(),
		TestEndpoints: &idppull.TestEndpoints{
			AzureTokenBaseURL: srv.URL,
			AzureGraphBaseURL: srv.URL,
		},
	})
	env := newTestEnv(t, Options{Fetcher: fetcher}, true)

	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("my-secret")),
		ClientID:     "client-123",
		TenantID:     "tenant-abc",
		ConnectorID:  "entra-conn",
	})
	require.NoError(t, err)
	assert.Equal(t, idppull.AzureHostMicrosoftCom, created.Host, "empty host must default to microsoft.com")

	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	expectedDexID := dex.EncodeDexUserID("entra-u1", "entra-conn")
	eve, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.Equal(t, "eve@contoso.com", eve.Email)
	assert.Len(t, eve.AutoGroups, 1)
	assert.Equal(t, "azure_ad", eve.IntegrationReference.IntegrationType)
}

func TestManager_UpdateCredentialExfiltrationProtection(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, Options{Fetcher: &stubFetcher{}}, true)

	key1 := makeTestGoogleKeyB64(t, "sync1@proj.iam.gserviceaccount.com")
	key2 := makeTestGoogleKeyB64(t, "sync2@proj.iam.gserviceaccount.com")

	gInt, err := env.mgr.CreateGoogleIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateGoogleInput{
		ServiceAccountKey: key1,
		CustomerID:        "C0001",
	})
	require.NoError(t, err)

	// Changing customer_id without a new service_account_key must be rejected.
	newCust := "C0002"
	_, err = env.mgr.UpdateGoogleIntegration(ctx, testAccountID, testAdminUserID, gInt.ID, idppull.UpdateGoogleInput{
		CustomerID: &newCust,
	})
	require.Error(t, err)
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.InvalidArgument, s.Type())

	// Keeping customer_id unchanged with omitted key preserves stored key.
	sameCust := "C0001"
	newInterval := 600
	updatedG, err := env.mgr.UpdateGoogleIntegration(ctx, testAccountID, testAdminUserID, gInt.ID, idppull.UpdateGoogleInput{
		CustomerID:   &sameCust,
		SyncInterval: &newInterval,
	})
	require.NoError(t, err)
	assert.Equal(t, 600, updatedG.SyncInterval)
	assert.Equal(t, gInt.Credential, updatedG.Credential)

	// Changing customer_id WITH a new key succeeds.
	updatedG, err = env.mgr.UpdateGoogleIntegration(ctx, testAccountID, testAdminUserID, gInt.ID, idppull.UpdateGoogleInput{
		CustomerID:        &newCust,
		ServiceAccountKey: &key2,
	})
	require.NoError(t, err)
	assert.Equal(t, "C0002", updatedG.CustomerID)
	assert.NotEqual(t, gInt.Credential, updatedG.Credential)

	// Disable Google integration before creating Azure (only one active IdP sync per account).
	gDisabled := false
	_, err = env.mgr.UpdateGoogleIntegration(ctx, testAccountID, testAdminUserID, gInt.ID, idppull.UpdateGoogleInput{
		Enabled: &gDisabled,
	})
	require.NoError(t, err)

	// Same checks for Azure (tenant_id and client_id).
	aInt, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	newTenant := "tenant-2"
	_, err = env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, aInt.ID, idppull.UpdateAzureInput{
		TenantID: &newTenant,
	})
	require.Error(t, err, "changing tenant_id without client_secret must be rejected")

	newClient := "client-2"
	_, err = env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, aInt.ID, idppull.UpdateAzureInput{
		ClientID: &newClient,
	})
	require.Error(t, err, "changing client_id without client_secret must be rejected")

	// Updating enabled only preserves stored secret.
	disabled := false
	updatedA, err := env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, aInt.ID, idppull.UpdateAzureInput{
		Enabled: &disabled,
	})
	require.NoError(t, err)
	assert.False(t, updatedA.Enabled)
	assert.Equal(t, "secret-1", updatedA.Credential)

	// Changing tenant_id WITH new client_secret succeeds.
	newSecret := base64.StdEncoding.EncodeToString([]byte("secret-2"))
	updatedA, err = env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, aInt.ID, idppull.UpdateAzureInput{
		TenantID:     &newTenant,
		ClientSecret: &newSecret,
	})
	require.NoError(t, err)
	assert.Equal(t, "tenant-2", updatedA.TenantID)
	assert.Equal(t, "secret-2", updatedA.Credential)
}

func TestManager_MidSyncRaceGuards(t *testing.T) {
	ctx := context.Background()

	runMidSyncScenario := func(t *testing.T, mutate func(env *testEnv, id idppull.IntegrationID)) {
		t.Helper()
		fetchStarted := make(chan struct{})
		releaseFetch := make(chan struct{})

		fetcher := &stubFetcher{
			azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
				close(fetchStarted)
				<-releaseFetch
				return &idppull.RemoteDirectorySnapshot{
					Users:  []idppull.RemoteUser{{ExternalID: "u1", Email: "race@example.com", Name: "Race User", Active: true}},
					Groups: []idppull.RemoteGroup{{ExternalID: "g1", Name: "RaceGroup", MemberExternalIDs: []string{"u1"}}},
				}, nil
			},
		}

		env := newTestEnv(t, Options{Fetcher: fetcher}, true)
		created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
			ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
			ClientID:     "client-1",
			TenantID:     "tenant-1",
		})
		require.NoError(t, err)

		syncErrCh := make(chan error, 1)
		go func() {
			syncErrCh <- env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID)
		}()

		<-fetchStarted
		mutate(env, created.ID)
		close(releaseFetch)

		syncErr := <-syncErrCh
		require.Error(t, syncErr, "sync must abort when integration changes mid-flight")

		// Verify NO users, NO groups, and NO sync logs were written.
		users, err := env.store.GetAccountUsers(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		for _, u := range users {
			assert.NotEqual(t, "race@example.com", u.Email, "mid-sync aborted fetch must not write users")
		}
		groups, err := env.store.GetAccountGroups(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		for _, g := range groups {
			assert.NotEqual(t, "RaceGroup", g.Name, "mid-sync aborted fetch must not write groups")
		}
		logs, err := env.repo.ListSyncLogs(ctx, testAccountID, created.ID, 10)
		require.NoError(t, err)
		assert.Empty(t, logs, "mid-sync aborted fetch must not write sync logs")
	}

	t.Run("deleted mid-sync", func(t *testing.T) {
		runMidSyncScenario(t, func(env *testEnv, id idppull.IntegrationID) {
			require.NoError(t, env.mgr.DeleteAzureIntegration(ctx, testAccountID, testAdminUserID, id))
		})
	})

	t.Run("disabled mid-sync", func(t *testing.T) {
		runMidSyncScenario(t, func(env *testEnv, id idppull.IntegrationID) {
			disabled := false
			_, err := env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, id, idppull.UpdateAzureInput{
				Enabled: &disabled,
			})
			require.NoError(t, err)
		})
	})

	t.Run("tenant changed mid-sync", func(t *testing.T) {
		runMidSyncScenario(t, func(env *testEnv, id idppull.IntegrationID) {
			newTenant := "tenant-new"
			newSecret := base64.StdEncoding.EncodeToString([]byte("secret-new"))
			_, err := env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, id, idppull.UpdateAzureInput{
				TenantID:     &newTenant,
				ClientSecret: &newSecret,
			})
			require.NoError(t, err)
		})
	})
}

func TestManager_PeriodicSchedulerSingleFlightAndConcurrentStop(t *testing.T) {
	ctx := context.Background()

	var concurrent atomic.Int32
	var maxConcurrent atomic.Int32
	var totalCalls atomic.Int32
	firstStarted := make(chan struct{})
	var firstOnce sync.Once
	releaseBlock := make(chan struct{})

	fetcher := &stubFetcher{
		azureFn: func(callCtx context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			cur := concurrent.Add(1)
			defer concurrent.Add(-1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			totalCalls.Add(1)
			firstOnce.Do(func() { close(firstStarted) })
			select {
			case <-releaseBlock:
			case <-callCtx.Done():
				return nil, callCtx.Err()
			}
			return &idppull.RemoteDirectorySnapshot{
				Users: []idppull.RemoteUser{{ExternalID: "u1", Email: "sched@example.com", Name: "Sched User", Active: true}},
			}, nil
		},
	}

	env := newTestEnv(t, Options{
		Fetcher:               fetcher,
		SchedulerTickInterval: 15 * time.Millisecond,
		Workers:               4,
	}, true)

	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	env.mgr.Start()
	<-firstStarted

	// Allow multiple scheduler ticks while the first sync is blocked; single-flight lock prevents overlap.
	time.Sleep(60 * time.Millisecond)
	assert.Equal(t, int32(1), maxConcurrent.Load(), "single-flight lock must prevent overlapping syncs for the same integration")

	// Start concurrent Stop() callers while the sync is still blocked; all must block until it exits.
	stopDone := make(chan struct{}, 3)
	for i := 0; i < 3; i++ {
		go func() {
			env.mgr.Stop()
			stopDone <- struct{}{}
		}()
	}

	// Stop() cancels rootCtx, which unblocks the in-flight fetch via callCtx.Done().
	for i := 0; i < 3; i++ {
		select {
		case <-stopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent Stop() did not complete cleanly")
		}
	}

	assert.Equal(t, int32(0), concurrent.Load(), "no sync goroutines may remain running after Stop returns")
	assert.GreaterOrEqual(t, totalCalls.Load(), int32(1))
	_ = created
}

func TestManager_OnAccountDeletedCancelsInFlightSyncAndSanitizedErrorLogs(t *testing.T) {
	ctx := context.Background()

	t.Run("OnAccountDeleted cancels in-flight sync", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		fetcher := &stubFetcher{
			azureFn: func(callCtx context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
				close(started)
				<-callCtx.Done()
				close(canceled)
				return nil, callCtx.Err()
			},
		}

		env := newTestEnv(t, Options{Fetcher: fetcher}, true)
		created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
			ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
			ClientID:     "client-1",
			TenantID:     "tenant-1",
		})
		require.NoError(t, err)

		done := make(chan error, 1)
		go func() {
			done <- env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID)
		}()

		<-started
		require.NoError(t, env.mgr.OnAccountDeleted(ctx, testAccountID))

		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("OnAccountDeleted did not cancel in-flight sync context")
		}
		require.Error(t, <-done)
	})

	t.Run("sanitized transport error written to sync log without leaking URL or secret", func(t *testing.T) {
		fetcher := &stubFetcher{
			azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
				return nil, &url.Error{
					Op:  "Get",
					URL: "https://graph.microsoft.com/v1.0/users?access_token=TOP_SECRET_VALUE",
					Err: errors.New("dial tcp: connection refused"),
				}
			},
		}

		env := newTestEnv(t, Options{Fetcher: fetcher}, true)
		created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
			ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
			ClientID:     "client-1",
			TenantID:     "tenant-1",
		})
		require.NoError(t, err)

		err = env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "TOP_SECRET_VALUE")

		logs, err := env.mgr.GetAzureSyncLogs(ctx, testAccountID, testAdminUserID, created.ID)
		require.NoError(t, err)
		require.Len(t, logs, 1)
		assert.Equal(t, idppull.LogLevelError, logs[0].Level)
		assert.NotContains(t, logs[0].Message, "TOP_SECRET_VALUE")
		assert.NotContains(t, logs[0].Message, "graph.microsoft.com")
		assert.Contains(t, logs[0].Message, "connection refused")
	})
}

func TestManager_OnAccountDeletedCleanupBarrierAndNoStaleLogs(t *testing.T) {
	ctx := context.Background()

	t.Run("handleSyncFetchError does not recreate locks or write logs after OnAccountDeleted", func(t *testing.T) {
		started := make(chan struct{})
		releaseErr := make(chan struct{})
		fetcher := &stubFetcher{
			azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
				close(started)
				<-releaseErr
				return nil, errors.New("simulated remote error during account deletion")
			},
		}

		env := newTestEnv(t, Options{Fetcher: fetcher}, true)
		created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
			ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
			ClientID:     "client-1",
			TenantID:     "tenant-1",
		})
		require.NoError(t, err)

		syncDone := make(chan error, 1)
		go func() {
			syncDone <- env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID)
		}()

		<-started
		require.NoError(t, env.mgr.OnAccountDeleted(ctx, testAccountID))
		close(releaseErr)
		require.Error(t, <-syncDone)

		// Verify no error sync log was written after account deletion.
		logs, err := env.repo.ListSyncLogs(ctx, testAccountID, created.ID, 10)
		require.NoError(t, err)
		assert.Empty(t, logs, "handleSyncFetchError must not write error log after account deletion")

		// Verify all per-account and per-integration in-memory maps were cleaned up and not recreated.
		impl := env.mgr.(*managerImpl)
		impl.mu.Lock()
		assert.NotContains(t, impl.accountLocks, testAccountID)
		assert.NotContains(t, impl.accountIntegrations, testAccountID)
		assert.NotContains(t, impl.integrationSems, created.ID)
		assert.NotContains(t, impl.nextAttemptAt, created.ID)
		assert.NotContains(t, impl.failureStreak, created.ID)
		impl.mu.Unlock()
	})

	t.Run("OnAccountDeleted waits for in-flight reconciliation barrier", func(t *testing.T) {
		reconcileEntered := make(chan struct{})
		releaseReconcile := make(chan struct{})
		var enterOnce sync.Once

		fetcher := &stubFetcher{
			azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{{ExternalID: "u-bar", Email: "barrier@example.com", Name: "Barrier", Active: true}},
				}, nil
			},
		}
		env := newTestEnv(t, Options{Fetcher: fetcher}, true)
		env.onSaveUser = func() {
			enterOnce.Do(func() {
				close(reconcileEntered)
				<-releaseReconcile
			})
		}

		created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
			ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
			ClientID:     "client-1",
			TenantID:     "tenant-1",
		})
		require.NoError(t, err)

		syncDone := make(chan error, 1)
		go func() {
			syncDone <- env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID)
		}()

		<-reconcileEntered

		deleteDone := make(chan error, 1)
		go func() {
			deleteDone <- env.mgr.OnAccountDeleted(ctx, testAccountID)
		}()

		// OnAccountDeleted must stay blocked while reconciliation holds the account lock.
		select {
		case <-deleteDone:
			t.Fatal("OnAccountDeleted returned before in-flight reconciliation released account lock")
		case <-time.After(40 * time.Millisecond):
		}

		close(releaseReconcile)

		select {
		case err := <-deleteDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("OnAccountDeleted did not unblock after reconciliation completed")
		}
		<-syncDone
	})
}

func TestManager_DuplicateExternalIDsRelinkedUsersAndUnchangedSkip(t *testing.T) {
	ctx := context.Background()

	var phase atomic.Int32
	phase.Store(1)

	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			switch phase.Load() {
			case 1:
				// Duplicate ExternalIDs across pages for both groups and users must not fail unique constraints.
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{
						{ExternalID: "ext-alice", Email: "alice@example.com", Name: "Alice", Active: true},
						{ExternalID: "ext-alice", Email: "alice@example.com", Name: "Alice Duplicate Page", Active: true},
						{ExternalID: "ext-dup-1", Email: "shared@example.com", Name: "Shared One", Active: true},
						{ExternalID: "ext-dup-2", Email: "shared@example.com", Name: "Shared Two", Active: true},
					},
					Groups: []idppull.RemoteGroup{
						{ExternalID: "ext-g1", Name: "Team-Core", MemberExternalIDs: []string{"ext-alice"}},
						{ExternalID: "ext-g1", Name: "Team-Core", MemberExternalIDs: []string{"ext-alice"}},
					},
				}, nil
			case 2:
				// Identical effective state: SaveOrAddUser must be skipped for unchanged users.
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{
						{ExternalID: "ext-alice", Email: "alice@example.com", Name: "Alice", Active: true},
						{ExternalID: "ext-dup-1", Email: "shared@example.com", Name: "Shared One", Active: true},
						{ExternalID: "ext-dup-2", Email: "shared@example.com", Name: "Shared Two", Active: true},
					},
					Groups: []idppull.RemoteGroup{
						{ExternalID: "ext-g1", Name: "Team-Core", MemberExternalIDs: []string{"ext-alice"}},
					},
				}, nil
			default:
				// Phase 3: Alice is re-hired / re-linked with a brand new ExternalID and same email;
				// ext-dup-1 changes email while ext-dup-2 keeps shared@example.com.
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{
						{ExternalID: "ext-alice-v2", Email: "alice@example.com", Name: "Alice", Active: true},
						{ExternalID: "ext-dup-1", Email: "renamed@example.com", Name: "Shared One", Active: true},
						{ExternalID: "ext-dup-2", Email: "shared@example.com", Name: "Shared Two", Active: true},
					},
					Groups: []idppull.RemoteGroup{
						{ExternalID: "ext-g1", Name: "Team-Core", MemberExternalIDs: []string{"ext-alice-v2"}},
					},
				}, nil
			}
		},
	}

	env := newTestEnv(t, Options{Fetcher: fetcher}, true)
	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	// Phase 1: duplicate ExternalIDs and duplicate emails succeed cleanly.
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))
	assert.Equal(t, int32(3), env.saveUserCalls.Load(), "phase 1 creates 3 distinct users")

	mappings, err := env.repo.ListUserMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	require.Len(t, mappings, 3)

	var aliceUserID string
	sharedUserIDs := map[string]struct{}{}
	for _, m := range mappings {
		if m.ExternalID == "ext-alice" {
			aliceUserID = m.UserID
		}
		if m.ExternalID == "ext-dup-1" || m.ExternalID == "ext-dup-2" {
			sharedUserIDs[m.UserID] = struct{}{}
		}
	}
	require.NotEmpty(t, aliceUserID)
	assert.Len(t, sharedUserIDs, 2, "two distinct external users with the same email must map to distinct Gannet users")

	// Phase 2: unchanged snapshot must NOT call SaveOrAddUser at all.
	phase.Store(2)
	env.saveUserCalls.Store(0)
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))
	assert.Equal(t, int32(0), env.saveUserCalls.Load(), "unchanged users must skip SaveOrAddUser")

	// Phase 3: re-linked Alice must stay active/unblocked and stale mapping must be removed without offboarding.
	phase.Store(3)
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	aliceUser, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, aliceUserID)
	require.NoError(t, err)
	assert.False(t, aliceUser.Blocked, "re-linked user must not be blocked")
	assert.Equal(t, types.UserIssuedIntegration, aliceUser.Issued)

	mappingsAfter, err := env.repo.ListUserMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	require.Len(t, mappingsAfter, 3)
	extIDs := make([]string, 0, len(mappingsAfter))
	for _, m := range mappingsAfter {
		extIDs = append(extIDs, m.ExternalID)
	}
	assert.Contains(t, extIDs, "ext-alice-v2")
	assert.NotContains(t, extIDs, "ext-alice", "stale ext-alice mapping must be removed")

	logs, err := env.mgr.GetAzureSyncLogs(ctx, testAccountID, testAdminUserID, created.ID)
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	assert.Contains(t, logs[0].Message, "(0 offboarded)", "re-linked user must not count as offboarded")
}

func TestManager_FailureBackoffPreventsHammeringAndResetsOnUpdate(t *testing.T) {
	ctx := context.Background()

	var fetchCalls atomic.Int32
	var shouldFail atomic.Bool
	shouldFail.Store(true)

	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			fetchCalls.Add(1)
			if shouldFail.Load() {
				return nil, errors.New("upstream 503 unavailable")
			}
			return &idppull.RemoteDirectorySnapshot{}, nil
		},
	}

	env := newTestEnv(t, Options{
		Fetcher:               fetcher,
		SchedulerTickInterval: 10 * time.Millisecond,
		FailureBackoffBase:    5 * time.Second,
		Workers:               2,
	}, true)

	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	env.mgr.Start()

	// Wait for the first periodic failure, then wait across several 10ms ticks.
	require.Eventually(t, func() bool {
		return fetchCalls.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	assert.Equal(t, int32(1), fetchCalls.Load(), "backoff must stop scheduler from hammering failed integration on every tick")
	logs, err := env.mgr.GetAzureSyncLogs(ctx, testAccountID, testAdminUserID, created.ID)
	require.NoError(t, err)
	assert.Len(t, logs, 1, "only 1 error sync log should exist during backoff window")

	// Updating the integration resets backoff so the scheduler retries promptly.
	shouldFail.Store(false)
	newInterval := 305
	_, err = env.mgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID, idppull.UpdateAzureInput{
		SyncInterval: &newInterval,
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return fetchCalls.Load() >= 2
	}, 2*time.Second, 10*time.Millisecond, "update must clear failure backoff")
}

func TestManager_RetainedGroupReleasesOwnershipAndPromotedOwnerCleanedUp(t *testing.T) {
	ctx := context.Background()

	var phase atomic.Int32
	phase.Store(1)

	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			switch phase.Load() {
			case 1:
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{
						{ExternalID: "ext-prom1", Email: "promoted1@example.com", Name: "Promoted Stay", Active: true},
						{ExternalID: "ext-prom2", Email: "promoted2@example.com", Name: "Promoted Gone", Active: true},
					},
					Groups: []idppull.RemoteGroup{
						{ExternalID: "ext-linked-g", Name: "LinkedGroup", MemberExternalIDs: []string{"ext-prom1"}},
					},
				}, nil
			default:
				// Phase 2: LinkedGroup removed from IdP; ext-prom1 still in directory, ext-prom2 removed.
				return &idppull.RemoteDirectorySnapshot{
					Users: []idppull.RemoteUser{
						{ExternalID: "ext-prom1", Email: "promoted1@example.com", Name: "Promoted Stay", Active: true},
					},
					Groups: []idppull.RemoteGroup{},
				}, nil
			}
		},
	}

	env := newTestEnv(t, Options{Fetcher: fetcher}, true)
	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	// Find synced group and mark its DeleteGroup as failing (simulating a group linked to a policy).
	gMappings, err := env.repo.ListGroupMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	require.Len(t, gMappings, 1)
	linkedGroupID := gMappings[0].GroupID
	env.mu.Lock()
	env.failGroupDeletes[linkedGroupID] = true
	env.mu.Unlock()

	// Promote both synced users to Account Owner.
	uMappings, err := env.repo.ListUserMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	require.Len(t, uMappings, 2)
	promotedIDs := make([]string, 0, 2)
	for _, m := range uMappings {
		u, getErr := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, m.UserID)
		require.NoError(t, getErr)
		assert.Equal(t, types.UserIssuedIntegration, u.Issued)
		promoted := u.Copy()
		promoted.Role = types.UserRoleOwner
		require.NoError(t, env.store.SaveUser(ctx, promoted))
		promotedIDs = append(promotedIDs, promoted.Id)
	}

	// Phase 2 sync: retained group releases ownership; promoted owners keep owner role/unblocked,
	// release dangling UserIssuedIntegration, drop stale mappings, and report 0 offboarded.
	phase.Store(2)
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	retainedGroup, err := env.store.GetGroupByID(ctx, store.LockingStrengthNone, testAccountID, linkedGroupID)
	require.NoError(t, err)
	assert.Equal(t, types.GroupIssuedAPI, retainedGroup.Issued, "retained group must release GroupIssuedIntegration ownership")
	assert.Empty(t, retainedGroup.IntegrationReference.IntegrationType)
	assert.Equal(t, 0, retainedGroup.IntegrationReference.ID)

	for _, uid := range promotedIDs {
		u, getErr := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, uid)
		require.NoError(t, getErr)
		assert.Equal(t, types.UserRoleOwner, u.Role)
		assert.False(t, u.Blocked, "promoted owner must never be blocked")
		assert.Equal(t, types.UserIssuedAPI, u.Issued, "dangling UserIssuedIntegration must be released on promoted owner")
		assert.Empty(t, u.IntegrationReference.IntegrationType)
	}

	remainingMappings, err := env.repo.ListUserMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	assert.Empty(t, remainingMappings, "stale mappings for promoted owners must be cleaned up")

	logs, err := env.mgr.GetAzureSyncLogs(ctx, testAccountID, testAdminUserID, created.ID)
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	assert.Contains(t, logs[0].Message, "(0 offboarded)", "promoted owners must not inflate usersOffboard count")
}

func TestManager_ExternalOIDCRawExternalIDAndBatchUserPersistence(t *testing.T) {
	ctx := context.Background()

	// Seed a user with ID "ext-colliding" in another account to verify collision fallback.
	collidingUser := types.NewRegularUser("ext-colliding", "other@other.com", "Other Account User")
	collidingUser.AccountID = testOtherAccountID

	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			return &idppull.RemoteDirectorySnapshot{
				Users: []idppull.RemoteUser{
					{ExternalID: "oidc-sub-alice", Email: "alice-oidc@example.com", Name: "Alice OIDC", Active: true},
					{ExternalID: "oidc-sub-bob", Email: "bob-oidc@example.com", Name: "Bob OIDC", Active: true},
					{ExternalID: "ext-colliding", Email: "collide@example.com", Name: "Collide User", Active: true},
				},
			}, nil
		},
	}

	env := newTestEnv(t, Options{Fetcher: fetcher}, true)
	require.NoError(t, env.store.SaveUser(ctx, collidingUser))

	created, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("secret-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
		// Empty ConnectorID -> external OIDC deployment.
	})
	require.NoError(t, err)

	env.saveUsersBatchCalls.Store(0)
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, created.ID))

	assert.Equal(t, int32(1), env.saveUsersBatchCalls.Load(), "all changed users must be persisted in a single SaveOrAddUsers batch call")
	assert.Equal(t, int32(3), env.saveUserCalls.Load())

	alice, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, "oidc-sub-alice")
	require.NoError(t, err, "external OIDC user without connector_id must use raw externalID as User.Id")
	assert.Equal(t, testAccountID, alice.AccountID)
	assert.Equal(t, "alice-oidc@example.com", alice.Email)

	bob, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, "oidc-sub-bob")
	require.NoError(t, err)
	assert.Equal(t, testAccountID, bob.AccountID)

	// Cross-account colliding externalID must fall back to a fresh UUID without touching other account.
	otherStillIntact, err := env.store.GetUserByUserID(ctx, store.LockingStrengthNone, "ext-colliding")
	require.NoError(t, err)
	assert.Equal(t, testOtherAccountID, otherStillIntact.AccountID)

	mappings, err := env.repo.ListUserMappings(ctx, testAccountID, created.ID)
	require.NoError(t, err)
	for _, m := range mappings {
		if m.ExternalID == "ext-colliding" {
			assert.NotEqual(t, "ext-colliding", m.UserID, "cross-account collision must fall back to fresh UUID")
		}
	}
}

func TestManager_RotatedEncryptionKeyAllowsMetadataCredentialReplaceAndDelete(t *testing.T) {
	ctx := context.Background()

	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			return &idppull.RemoteDirectorySnapshot{}, nil
		},
		googleFn: func(_ context.Context, _ idppull.GoogleFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			return &idppull.RemoteDirectorySnapshot{}, nil
		},
	}

	env := newTestEnv(t, Options{Fetcher: fetcher}, true)
	origGoogle, err := env.mgr.CreateGoogleIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateGoogleInput{
		ServiceAccountKey: makeTestGoogleKeyB64(t, "old@proj.iam.gserviceaccount.com"),
		CustomerID:        "C01234567",
	})
	require.NoError(t, err)

	// Disable Google before creating Azure so Azure remains enabled while both exist in DB for the key-rotation test.
	gDisabled := false
	_, err = env.mgr.UpdateGoogleIntegration(ctx, testAccountID, testAdminUserID, origGoogle.ID, idppull.UpdateGoogleInput{
		Enabled: &gDisabled,
	})
	require.NoError(t, err)

	origAzure, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("old-secret")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)
	require.NoError(t, env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, origAzure.ID))

	// Simulate encryption key rotation by constructing a new repository/manager with a different key.
	rotatedFE := newTestFieldEncrypt(t)
	rotatedRepo := NewRepository(env.store.Conn(), rotatedFE)
	impl := env.mgr.(*managerImpl)
	rotatedMgr := NewManager(rotatedRepo, env.store.Conn(), env.store, impl.accountManager, impl.permissionsManager, Options{Fetcher: fetcher})
	t.Cleanup(rotatedMgr.Stop)

	// Metadata reads (List, Get, GetSyncLogs) must succeed even though old ciphertext cannot be decrypted.
	azureList, err := rotatedMgr.ListAzureIntegrations(ctx, testAccountID, testAuditorUserID)
	require.NoError(t, err)
	require.Len(t, azureList, 1)
	assert.Empty(t, azureList[0].Credential)

	azureGet, err := rotatedMgr.GetAzureIntegration(ctx, testAccountID, testAuditorUserID, origAzure.ID)
	require.NoError(t, err)
	assert.Equal(t, origAzure.ID, azureGet.ID)
	assert.Empty(t, azureGet.Credential)

	logs, err := rotatedMgr.GetAzureSyncLogs(ctx, testAccountID, testAuditorUserID, origAzure.ID)
	require.NoError(t, err)
	require.NotEmpty(t, logs)

	// Sync and credential-reusing Update must fail closed while old ciphertext is undecryptable.
	err = rotatedMgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, origAzure.ID)
	require.Error(t, err)

	disabled := false
	_, err = rotatedMgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, origAzure.ID, idppull.UpdateAzureInput{
		Enabled: &disabled,
	})
	require.Error(t, err, "updating without a fresh credential must fail closed when old credential cannot be decrypted")

	// Credential-replacing Update must succeed under the rotated key and allow subsequent syncs.
	newSecret := base64.StdEncoding.EncodeToString([]byte("new-secret-under-rotated-key"))
	healed, err := rotatedMgr.UpdateAzureIntegration(ctx, testAccountID, testAdminUserID, origAzure.ID, idppull.UpdateAzureInput{
		ClientSecret: &newSecret,
	})
	require.NoError(t, err)
	assert.Equal(t, origAzure.ID, healed.ID)
	require.NoError(t, rotatedMgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, origAzure.ID))

	// DeleteIntegration must succeed even when the stored ciphertext cannot be decrypted (Google still uses key1).
	require.NoError(t, rotatedMgr.DeleteGoogleIntegration(ctx, testAccountID, testAdminUserID, origGoogle.ID))
}

func TestManager_RunSchedulerExternallyManaged(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			calls.Add(1)
			return &idppull.RemoteDirectorySnapshot{}, nil
		},
	}

	// Do not call Start() (mirrors HA mode); true enables field encryption for credentials.
	env := newTestEnv(t, Options{
		Fetcher:               fetcher,
		SchedulerTickInterval: 20 * time.Millisecond,
		Workers:               2,
	}, true)

	_, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("sched-secret")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	time.Sleep(60 * time.Millisecond)
	assert.Equal(t, int32(0), calls.Load(), "scheduler must not run until RunScheduler is invoked")

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.mgr.RunScheduler(runCtx)
	}()

	require.Eventually(t, func() bool {
		return calls.Load() >= 1
	}, 2*time.Second, 15*time.Millisecond, "RunScheduler should execute due IdP pull sync")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunScheduler did not exit after context cancellation")
	}

	// Re-invoking RunScheduler (simulating HA lease re-acquisition) must work cleanly.
	runCtx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		env.mgr.RunScheduler(runCtx2)
	}()
	cancel2()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("second RunScheduler invocation did not exit after context cancellation")
	}
}

func TestManager_ExternalActiveIdPCheckAndTokenExpiredNotification(t *testing.T) {
	ctx := context.Background()
	fetcher := &stubFetcher{
		azureFn: func(_ context.Context, _ idppull.AzureFetchConfig) (*idppull.RemoteDirectorySnapshot, error) {
			return nil, errors.New("provider request rejected (status 401)")
		},
	}

	env := newTestEnv(t, Options{Fetcher: fetcher}, true)

	// External active IdP (e.g. SCIM) must block creating a new pull integration.
	externalActive := true
	env.mgr.SetExternalActiveCheck(func(_ context.Context, _ string) (bool, error) {
		return externalActive, nil
	})
	_, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("sec-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "another IdP sync integration is already enabled")

	// Once external IdP is inactive, creation succeeds and 401 sync failure emits idp.sync.token.expire.
	externalActive = false
	notified := make(chan *activity.Event, 1)
	env.mgr.SetTokenExpiredNotifier(func(ev *activity.Event) {
		notified <- ev
	})

	integ, err := env.mgr.CreateAzureIntegration(ctx, testAccountID, testAdminUserID, idppull.CreateAzureInput{
		ClientSecret: base64.StdEncoding.EncodeToString([]byte("sec-1")),
		ClientID:     "client-1",
		TenantID:     "tenant-1",
	})
	require.NoError(t, err)

	err = env.mgr.SyncAzureIntegration(ctx, testAccountID, testAdminUserID, integ.ID)
	require.Error(t, err)

	select {
	case ev := <-notified:
		assert.Equal(t, testAccountID, ev.AccountID)
		assert.Equal(t, "idp.sync.token.expire", ev.Meta["notification_event"])
		assert.Equal(t, string(idppull.ProviderAzure), ev.Meta["provider"])
	case <-time.After(time.Second):
		t.Fatal("expected idp.sync.token.expire notification on HTTP 401")
	}
}
