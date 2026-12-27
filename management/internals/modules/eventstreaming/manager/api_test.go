package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	testAccountID      = "acc-1"
	testOtherAccountID = "acc-2"
	testOwnerUserID    = "user-owner"
	testAdminUserID    = "user-admin"
	testAuditorUserID  = "user-auditor"
	testRegularUserID  = "user-regular"
	testOtherOwnerID   = "user-other-owner"
)

type recordedAuditEvent struct {
	initiatorID string
	targetID    string
	accountID   string
	activity    activity.ActivityDescriber
	meta        map[string]any
}

type testEnv struct {
	router      *mux.Router
	repo        eventstreaming.Repository
	manager     eventstreaming.Manager
	sink        *recordingSink
	auditMu     sync.Mutex
	auditEvents []recordedAuditEvent
}

type recordingSink struct {
	mu          sync.Mutex
	invalidated []string
}

func (s *recordingSink) Enqueue(*activity.Event) bool { return true }
func (s *recordingSink) Stop()                        {}
func (s *recordingSink) InvalidateAccount(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidated = append(s.invalidated, accountID)
}

func (s *recordingSink) invalidatedAccounts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.invalidated))
	copy(out, s.invalidated)
	return out
}

func newTestEnv(t *testing.T, opts eventstreaming.ValidationOptions) *testEnv {
	t.Helper()

	conn := dbtest.NewConn(t, &eventstreaming.Integration{})
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	repo := eventstreaming.NewRepository(conn, enc)

	// Real SQLite store + real permissions.Manager so role checks match production behavior.
	sqlStore, err := store.NewSqliteStore(context.Background(), t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(context.Background()) })

	users := []*types.User{
		{Id: testOwnerUserID, AccountID: testAccountID, Role: types.UserRoleOwner},
		{Id: testAdminUserID, AccountID: testAccountID, Role: types.UserRoleAdmin},
		{Id: testAuditorUserID, AccountID: testAccountID, Role: types.UserRoleAuditor},
		{Id: testRegularUserID, AccountID: testAccountID, Role: types.UserRoleUser},
		{Id: testOtherOwnerID, AccountID: testOtherAccountID, Role: types.UserRoleOwner},
	}
	require.NoError(t, sqlStore.SaveUsers(context.Background(), users))

	permsMgr := permissions.NewManager(sqlStore)
	sink := &recordingSink{}
	env := &testEnv{
		repo: repo,
		sink: sink,
	}

	am := &mock_server.MockAccountManager{
		StoreEventFunc: func(_ context.Context, initiatorID, targetID, accountID string, activityID activity.ActivityDescriber, meta map[string]any) {
			env.auditMu.Lock()
			defer env.auditMu.Unlock()
			env.auditEvents = append(env.auditEvents, recordedAuditEvent{
				initiatorID: initiatorID,
				targetID:    targetID,
				accountID:   accountID,
				activity:    activityID,
				meta:        meta,
			})
		},
	}

	mgr := NewManager(repo, sink, am, permsMgr, opts)
	router := mux.NewRouter()
	apiRouter := router.PathPrefix("/api").Subrouter()
	RegisterEndpoints(apiRouter, mgr)

	env.router = router
	env.manager = mgr
	return env
}

func (e *testEnv) doRequest(t *testing.T, accountID, userID, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: accountID, UserId: userID})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) recordedEvents() []recordedAuditEvent {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()
	out := make([]recordedAuditEvent, len(e.auditEvents))
	copy(out, e.auditEvents)
	return out
}

func TestAPI_BothRoutePrefixesAndCRUD(t *testing.T) {
	prefixes := []string{
		"/api/event-streaming",
		"/api/integrations/event-streaming",
	}

	for _, prefix := range prefixes {
		t.Run(prefix, func(t *testing.T) {
			env := newTestEnv(t, eventstreaming.ValidationOptions{})

			// List starts empty JSON array.
			rec := env.doRequest(t, testAccountID, testAdminUserID, http.MethodGet, prefix, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `[]`, rec.Body.String())

			// Create Datadog integration.
			createReq := api.CreateIntegrationRequest{
				Platform: api.CreateIntegrationRequestPlatformDatadog,
				Enabled:  true,
				Config: map[string]string{
					"api_key": "real-datadog-secret",
					"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
				},
			}
			rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, prefix, createReq)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			var created api.IntegrationResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
			require.NotNil(t, created.Id)
			require.NotNil(t, created.Config)
			assert.Equal(t, testAccountID, *created.AccountId)
			assert.Equal(t, api.IntegrationResponsePlatformDatadog, *created.Platform)
			assert.True(t, *created.Enabled)
			assert.Equal(t, eventstreaming.MaskedValue, (*created.Config)["api_key"])
			assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", (*created.Config)["api_url"])

			itemPath := fmt.Sprintf("%s/%d", prefix, *created.Id)

			// Get single integration returns masked config.
			rec = env.doRequest(t, testAccountID, testOwnerUserID, http.MethodGet, itemPath, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var fetched api.IntegrationResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &fetched))
			assert.Equal(t, eventstreaming.MaskedValue, (*fetched.Config)["api_key"])

			// Cross-account GET returns 404.
			rec = env.doRequest(t, testOtherAccountID, testOtherOwnerID, http.MethodGet, itemPath, nil)
			assert.Equal(t, http.StatusNotFound, rec.Code)

			// Changing destination URL while sending masked secret must be rejected (no credential exfiltration).
			exfilPayload := map[string]any{
				"platform": "datadog",
				"enabled":  true,
				"config": map[string]string{
					"api_key": eventstreaming.MaskedValue,
					"api_url": "https://attacker.example.com/api/v2/logs",
				},
			}
			rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, exfilPayload)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

			// Update sending back masked secret with the SAME destination URL and trying to change platform:
			// secret must be preserved in DB and platform must remain datadog.
			updatePayload := map[string]any{
				"platform": "s3",
				"enabled":  false,
				"config": map[string]string{
					"api_key": eventstreaming.MaskedValue,
					"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
				},
			}
			rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, updatePayload)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var updated api.IntegrationResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &updated))
			assert.Equal(t, api.IntegrationResponsePlatformDatadog, *updated.Platform)
			assert.False(t, *updated.Enabled)
			assert.Equal(t, eventstreaming.MaskedValue, (*updated.Config)["api_key"])
			assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", (*updated.Config)["api_url"])

			// Confirm unmasked secret is still intact in the encrypted store.
			stored, err := env.repo.Get(context.Background(), testAccountID, eventstreaming.IntegrationID(*created.Id))
			require.NoError(t, err)
			assert.Equal(t, "real-datadog-secret", stored.Config["api_key"])
			assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", stored.Config["api_url"])

			// Delete integration returns empty JSON object.
			rec = env.doRequest(t, testAccountID, testOwnerUserID, http.MethodDelete, itemPath, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `{}`, rec.Body.String())

			// Get after delete returns 404.
			rec = env.doRequest(t, testAccountID, testOwnerUserID, http.MethodGet, itemPath, nil)
			assert.Equal(t, http.StatusNotFound, rec.Code)

			// Audit events recorded for create, update, and delete without leaking secrets.
			events := env.recordedEvents()
			require.Len(t, events, 3)
			assert.Equal(t, activity.IntegrationCreated, events[0].activity)
			assert.Equal(t, activity.IntegrationUpdated, events[1].activity)
			assert.Equal(t, activity.IntegrationDeleted, events[2].activity)
			for _, ev := range events {
				assert.Equal(t, testAccountID, ev.accountID)
				assert.Equal(t, "datadog", ev.meta["platform"])
				_, leaked := ev.meta["api_key"]
				assert.False(t, leaked)
			}

			// Dispatcher cache invalidated on create, update, and delete.
			assert.Len(t, env.sink.invalidatedAccounts(), 3)
		})
	}
}

func TestAPI_PermissionsEnforcement(t *testing.T) {
	env := newTestEnv(t, eventstreaming.ValidationOptions{})

	// Owner creates a Generic HTTP integration.
	rec := env.doRequest(t, testAccountID, testOwnerUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform": "generic_http",
		"enabled":  true,
		"config": map[string]string{
			"url":     "https://siem.example.com/ingest",
			"headers": `{"Authorization":"Bearer secret-tok","X-Team":"sec"}`,
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var created api.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	itemPath := fmt.Sprintf("/api/integrations/event-streaming/%d", *created.Id)

	// Auditor: can list and get (with masked headers), cannot create/update/delete.
	rec = env.doRequest(t, testAccountID, testAuditorUserID, http.MethodGet, "/api/integrations/event-streaming", nil)
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = env.doRequest(t, testAccountID, testAuditorUserID, http.MethodGet, itemPath, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var got api.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.NotContains(t, (*got.Config)["headers"], "secret-tok")
	assert.Contains(t, (*got.Config)["headers"], "Bearer ****")

	rec = env.doRequest(t, testAccountID, testAuditorUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform": "generic_http",
		"enabled":  true,
		"config":   map[string]string{"url": "https://siem.example.com/ingest"},
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	rec = env.doRequest(t, testAccountID, testAuditorUserID, http.MethodPut, itemPath, map[string]any{
		"enabled": false,
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	rec = env.doRequest(t, testAccountID, testAuditorUserID, http.MethodDelete, itemPath, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Regular user: denied on all operations.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/integrations/event-streaming", nil},
		{http.MethodGet, itemPath, nil},
		{http.MethodPost, "/api/integrations/event-streaming", map[string]any{"platform": "generic_http", "enabled": true, "config": map[string]string{"url": "https://siem.example.com"}}},
		{http.MethodPut, itemPath, map[string]any{"enabled": false}},
		{http.MethodDelete, itemPath, nil},
	} {
		rec = env.doRequest(t, testAccountID, testRegularUserID, tc.method, tc.path, tc.body)
		assert.Equal(t, http.StatusForbidden, rec.Code, "regular user must be denied %s %s", tc.method, tc.path)
	}
}

func TestAPI_RESTClientCompatibility(t *testing.T) {
	env := newTestEnv(t, eventstreaming.ValidationOptions{})

	// Wrap router with auth context injection to exercise shared/management/client/rest end-to-end.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = nbcontext.SetUserAuthInRequest(r, auth.UserAuth{AccountId: testAccountID, UserId: testAdminUserID})
		env.router.ServeHTTP(w, r)
	}))
	defer srv.Close()

	client := rest.New(srv.URL, "test-token")
	ctx := context.Background()

	created, err := client.EventStreaming.Create(ctx, api.CreateIntegrationRequest{
		Platform: api.CreateIntegrationRequestPlatformS3,
		Enabled:  true,
		Config: map[string]string{
			"bucket_name":       "audit-archive",
			"region":            "eu-central-1",
			"access_key_id":     "AKIAEXAMPLE",
			"secret_access_key": "aws-secret-value",
		},
	})
	require.NoError(t, err)
	require.NotNil(t, created.Id)
	assert.Equal(t, eventstreaming.MaskedValue, (*created.Config)["secret_access_key"])
	assert.Equal(t, "audit-archive", (*created.Config)["bucket_name"])

	list, err := client.EventStreaming.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, *created.Id, *list[0].Id)

	got, err := client.EventStreaming.Get(ctx, int(*created.Id))
	require.NoError(t, err)
	assert.Equal(t, *created.Id, *got.Id)

	updated, err := client.EventStreaming.Update(ctx, int(*created.Id), api.CreateIntegrationRequest{
		Platform: api.CreateIntegrationRequestPlatformS3,
		Enabled:  false,
		Config: map[string]string{
			"bucket_name":       "audit-archive-2",
			"region":            "eu-central-1",
			"access_key_id":     "AKIAEXAMPLE",
			"secret_access_key": eventstreaming.MaskedValue,
		},
	})
	require.NoError(t, err)
	assert.False(t, *updated.Enabled)
	assert.Equal(t, "audit-archive-2", (*updated.Config)["bucket_name"])

	// Verify real AWS secret was preserved through masked PUT.
	stored, err := env.repo.Get(ctx, testAccountID, eventstreaming.IntegrationID(*created.Id))
	require.NoError(t, err)
	assert.Equal(t, "aws-secret-value", stored.Config["secret_access_key"])

	require.NoError(t, client.EventStreaming.Delete(ctx, int(*created.Id)))

	list, err = client.EventStreaming.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestAPI_ValidationAndDashboardGenericHTTPToggle(t *testing.T) {
	env := newTestEnv(t, eventstreaming.ValidationOptions{})

	// Reject plain http:// when strict HTTPS validation is active.
	rec := env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform": "generic_http",
		"enabled":  true,
		"config":   map[string]string{"url": "http://insecure.example.com/events"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// Reject invalid integration IDs.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodGet, "/api/event-streaming/not-a-number", nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodGet, "/api/event-streaming/0", nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// Dashboard Generic HTTP create -> GET masked -> toggle disable via PUT sending masked config back.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform": "generic_http",
		"enabled":  true,
		"config": map[string]string{
			"url":           "https://siem.example.com/ingest",
			"headers":       `{"Authorization":"Basic dXNlcjpwYXNz","X-Custom":"hello"}`,
			"body_template": `{"id":"{{.ID}}"}`,
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var created api.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))

	// Simulate GenericHTTP.tsx toggleSwitch sending the masked GET config back with enabled: false.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/event-streaming/%d", *created.Id), map[string]any{
		"config":  *created.Config,
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	stored, err := env.repo.Get(context.Background(), testAccountID, eventstreaming.IntegrationID(*created.Id))
	require.NoError(t, err)
	assert.False(t, stored.Enabled)
	var hdrs map[string]string
	require.NoError(t, json.Unmarshal([]byte(stored.Config["headers"]), &hdrs))
	assert.Equal(t, "Basic dXNlcjpwYXNz", hdrs["Authorization"], "Basic auth credentials must survive masked toggle PUT")
	assert.Equal(t, "hello", hdrs["X-Custom"])

	// Reject oversized request bodies (> 128 KiB).
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform": "generic_http",
		"enabled":  true,
		"config": map[string]string{
			"url":           "https://siem.example.com/ingest",
			"body_template": strings.Repeat("a", maxRequestBodyBytes+1024),
		},
	})
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)

	// Reject changing generic_http URL while sending back masked Authorization header.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/event-streaming/%d", *created.Id), map[string]any{
		"config": map[string]string{
			"url":     "https://attacker.example.com/steal",
			"headers": (*created.Config)["headers"],
		},
		"enabled": true,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// DeleteAccountIntegrations removes account's integrations and invalidates cache.
	require.NoError(t, env.manager.DeleteAccountIntegrations(context.Background(), testAccountID))
	items, err := env.repo.ListByAccount(context.Background(), testAccountID)
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestManager_FailClosedWhenPermissionsManagerNil(t *testing.T) {
	conn := dbtest.NewConn(t, &eventstreaming.Integration{})
	repo := eventstreaming.NewRepository(conn, nil)
	mgr := NewManager(repo, nil, nil, nil, eventstreaming.ValidationOptions{})

	_, err := mgr.ListIntegrations(context.Background(), testAccountID, testOwnerUserID)
	require.Error(t, err)
}

func TestAPI_DashboardNameEventTypesAndOmittedConfigPUT(t *testing.T) {
	env := newTestEnv(t, eventstreaming.ValidationOptions{})

	// POST with name and explicit event_types (matching #931 dashboard).
	rec := env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"name":        "Prod Datadog",
		"platform":    "datadog",
		"enabled":     true,
		"event_types": []string{"activity"},
		"config": map[string]string{
			"api_key": "dd-live-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var created eventstreaming.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Equal(t, "Prod Datadog", created.Name)
	assert.Equal(t, []eventstreaming.EventType{eventstreaming.EventTypeActivity}, created.EventTypes)
	assert.True(t, created.Enabled)
	assert.Equal(t, eventstreaming.MaskedValue, created.Config["api_key"])

	itemPath := fmt.Sprintf("/api/integrations/event-streaming/%d", created.ID)

	// PUT shape 1: Toggle switch sends ONLY { enabled: false } — must preserve name, event_types, and encrypted config.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var toggled eventstreaming.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &toggled))
	assert.False(t, toggled.Enabled)
	assert.Equal(t, "Prod Datadog", toggled.Name)
	assert.Equal(t, []eventstreaming.EventType{eventstreaming.EventTypeActivity}, toggled.EventTypes)
	assert.Equal(t, eventstreaming.MaskedValue, toggled.Config["api_key"])

	// PUT shape 2: EditStreamModal sends { name, enabled, event_types } without config.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"name":        "Security SIEM",
		"enabled":     true,
		"event_types": []string{"network_traffic"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var edited eventstreaming.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &edited))
	assert.True(t, edited.Enabled)
	assert.Equal(t, "Security SIEM", edited.Name)
	assert.Equal(t, []eventstreaming.EventType{eventstreaming.EventTypeNetworkTraffic}, edited.EventTypes)

	// Confirm underlying secret config survived both omitted-config PUTs intact.
	stored, err := env.repo.Get(context.Background(), testAccountID, eventstreaming.IntegrationID(created.ID))
	require.NoError(t, err)
	assert.Equal(t, "dd-live-key", stored.Config["api_key"])
	assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", stored.Config["api_url"])

	// Explicit empty event_types or unknown event type is rejected with 400.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"enabled":     true,
		"event_types": []string{},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/event-streaming", map[string]any{
		"platform":    "datadog",
		"enabled":     true,
		"event_types": []string{"bogus_type"},
		"config": map[string]string{
			"api_key": "k",
			"site":    "datadoghq.com",
		},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestAPI_UndecryptableKeyRotationRecovery(t *testing.T) {
	conn := dbtest.NewConn(t, &eventstreaming.Integration{})
	oldKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	oldEnc, err := crypt.NewFieldEncrypt(oldKey)
	require.NoError(t, err)

	oldRepo := eventstreaming.NewRepository(conn, oldEnc)
	oldItem, err := oldRepo.Create(context.Background(), &eventstreaming.Integration{
		AccountID: "acc-1",
		Name:      "Rotated Sink",
		Platform:  eventstreaming.PlatformDatadog,
		Enabled:   true,
		Config:    map[string]string{"api_key": "old-secret", "site": "datadoghq.com"},
	})
	require.NoError(t, err)

	// Boot manager with a rotated encryption key.
	newKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	newEnc, err := crypt.NewFieldEncrypt(newKey)
	require.NoError(t, err)
	newRepo := eventstreaming.NewRepository(conn, newEnc)

	sqlStore, err := store.NewSqliteStore(context.Background(), t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(context.Background()) })
	require.NoError(t, sqlStore.SaveUsers(context.Background(), []*types.User{
		{Id: testAdminUserID, AccountID: testAccountID, Role: types.UserRoleAdmin},
	}))

	mgr := NewManager(newRepo, &recordingSink{}, nil, permissions.NewManager(sqlStore), eventstreaming.ValidationOptions{})
	router := mux.NewRouter()
	RegisterEndpoints(router.PathPrefix("/api").Subrouter(), mgr)
	env := &testEnv{router: router, repo: newRepo, manager: mgr}

	// GET list must NOT return 500.
	rec := env.doRequest(t, testAccountID, testAdminUserID, http.MethodGet, "/api/integrations/event-streaming", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var items []eventstreaming.IntegrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
	require.Len(t, items, 1)
	assert.Equal(t, "Rotated Sink", items[0].Name)
	assert.Empty(t, items[0].Config)

	itemPath := fmt.Sprintf("/api/integrations/event-streaming/%d", oldItem.ID)

	// Re-enabling without fresh config is rejected with 400.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"enabled": true,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// Disabling without config succeeds.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Overwriting with complete fresh config recovers the row cleanly.
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodPut, itemPath, map[string]any{
		"name":    "Recovered Sink",
		"enabled": true,
		"config":  map[string]string{"api_key": "fresh-key", "site": "datadoghq.eu"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	recovered, err := newRepo.Get(context.Background(), testAccountID, oldItem.ID)
	require.NoError(t, err)
	assert.Equal(t, "fresh-key", recovered.Config["api_key"])

	// DELETE also succeeds on an undecryptable row without decrypting it.
	oldItem2, err := oldRepo.Create(context.Background(), &eventstreaming.Integration{
		AccountID: "acc-1",
		Platform:  eventstreaming.PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": "https://old.example.com/hook"},
	})
	require.NoError(t, err)
	rec = env.doRequest(t, testAccountID, testAdminUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/event-streaming/%d", oldItem2.ID), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestManager_OnIntegrationChangedCallback(t *testing.T) {
	env := newTestEnv(t, eventstreaming.ValidationOptions{})
	ctx := context.Background()

	var mu sync.Mutex
	var changed []string
	env.manager.SetOnIntegrationChanged(func(_ context.Context, accountID string) {
		mu.Lock()
		changed = append(changed, accountID)
		mu.Unlock()
	})

	created, err := env.manager.CreateIntegration(ctx, testAccountID, testAdminUserID, eventstreaming.CreateIntegrationInput{
		Name:     "HA Hook",
		Platform: eventstreaming.PlatformGenericHTTP,
		Enabled:  true,
		Config:   map[string]string{"url": "https://events.example.com/ingest"},
	})
	require.NoError(t, err)

	disabled := false
	_, err = env.manager.UpdateIntegration(ctx, testAccountID, testAdminUserID, created.ID, eventstreaming.UpdateIntegrationInput{
		Enabled: &disabled,
	})
	require.NoError(t, err)

	require.NoError(t, env.manager.DeleteIntegration(ctx, testAccountID, testAdminUserID, created.ID))
	require.NoError(t, env.manager.DeleteAccountIntegrations(ctx, testAccountID))

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{testAccountID, testAccountID, testAccountID, testAccountID}, changed)
}
