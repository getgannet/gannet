package manager

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func newTestAPIRouter(env *testEnv) *mux.Router {
	root := mux.NewRouter()
	apiRouter := root.PathPrefix("/api").Subrouter()
	RegisterEndpoints(apiRouter, env.mgr)
	return root
}

func doAPIReq(t *testing.T, router *mux.Router, accountID, userID, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: accountID, UserId: userID})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestAPI_GoogleAndAzureFullLifecycle(t *testing.T) {
	fetcher := &stubFetcher{}
	env := newTestEnv(t, Options{Fetcher: fetcher}, true)
	router := newTestAPIRouter(env)

	googleKeyB64 := makeTestGoogleKeyB64(t, "sync@proj.iam.gserviceaccount.com")
	azureSecretPlain := "azure-super-secret-value"
	azureSecretB64 := base64.StdEncoding.EncodeToString([]byte(azureSecretPlain))

	// Create Google Workspace integration.
	rec := doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/google-idp", map[string]any{
		"service_account_key": googleKeyB64,
		"customer_id":         "C01234567",
		"group_prefixes":      []string{"Eng-"},
		"user_group_prefixes": []string{"VPN-"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "PRIVATE KEY", "POST response must never echo private key")
	assert.NotContains(t, rec.Body.String(), googleKeyB64)

	var createdGoogle api.GoogleIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createdGoogle))
	assert.Greater(t, createdGoogle.Id, int64(0))
	assert.Equal(t, "C01234567", createdGoogle.CustomerId)
	assert.Equal(t, 300, createdGoogle.SyncInterval)
	assert.True(t, createdGoogle.Enabled)
	assert.Equal(t, []string{"Eng-"}, createdGoogle.GroupPrefixes)

	// GET list and GET by ID for Google.
	rec = doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, "/api/integrations/google-idp", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "PRIVATE KEY")
	var googleList []api.GoogleIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &googleList))
	require.Len(t, googleList, 1)

	rec = doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, fmt.Sprintf("/api/integrations/google-idp/%d", createdGoogle.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// PUT partial update matching dashboard payload (customer_id unchanged, key omitted).
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/google-idp/%d", createdGoogle.Id), map[string]any{
		"customer_id":   "C01234567",
		"sync_interval": 600,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "PRIVATE KEY")
	var updatedGoogle api.GoogleIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &updatedGoogle))
	assert.Equal(t, 600, updatedGoogle.SyncInterval)

	// POST manual sync for Google returns {"result":"ok"} and writes sync log.
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, fmt.Sprintf("/api/integrations/google-idp/%d/sync", createdGoogle.Id), map[string]any{})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var syncRes api.SyncResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &syncRes))
	require.NotNil(t, syncRes.Result)
	assert.Equal(t, "ok", *syncRes.Result)

	rec = doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, fmt.Sprintf("/api/integrations/google-idp/%d/logs", createdGoogle.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var googleLogs []api.IdpIntegrationSyncLog
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &googleLogs))
	require.Len(t, googleLogs, 1)
	assert.Equal(t, "info", googleLogs[0].Level)

	// Attempting to create a second active IdP integration while Google is enabled must be rejected (412).
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/azure-idp", map[string]any{
		"client_secret":       azureSecretB64,
		"client_id":           "12345678-1234-1234-1234-123456789012",
		"tenant_id":           "87654321-4321-4321-4321-210987654321",
		"group_prefixes":      []string{"Net-"},
		"user_group_prefixes": []string{},
	})
	require.Equal(t, http.StatusPreconditionFailed, rec.Code, rec.Body.String())

	// Disable Google Workspace before enabling Entra ID (single active IdP sync per account).
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/google-idp/%d", createdGoogle.Id), map[string]any{
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Create Azure AD integration omitting host (matches dashboard AzureADSetup.tsx).
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/azure-idp", map[string]any{
		"client_secret":       azureSecretB64,
		"client_id":           "12345678-1234-1234-1234-123456789012",
		"tenant_id":           "87654321-4321-4321-4321-210987654321",
		"group_prefixes":      []string{"Net-"},
		"user_group_prefixes": []string{},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), azureSecretPlain, "POST response must never echo client secret")
	assert.NotContains(t, rec.Body.String(), azureSecretB64)

	var createdAzure api.AzureIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createdAzure))
	assert.Greater(t, createdAzure.Id, int64(0))
	assert.Equal(t, "microsoft.com", createdAzure.Host)
	assert.Equal(t, 300, createdAzure.SyncInterval)
	assert.True(t, createdAzure.Enabled)

	// Cross-provider isolation: Google ID queried via Azure endpoint returns 404 and vice versa.
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d", createdGoogle.Id), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodGet, fmt.Sprintf("/api/integrations/google-idp/%d", createdAzure.Id), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// POST manual sync for Azure and fetch logs.
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, fmt.Sprintf("/api/integrations/azure-idp/%d/sync", createdAzure.Id), map[string]any{})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d/logs", createdAzure.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var azureLogs []api.IdpIntegrationSyncLog
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &azureLogs))
	require.Len(t, azureLogs, 1)

	// PUT toggling enabled=false (matches dashboard switch).
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/azure-idp/%d", createdAzure.Id), map[string]any{
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Sync on disabled integration must be rejected.
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, fmt.Sprintf("/api/integrations/azure-idp/%d/sync", createdAzure.Id), map[string]any{})
	assert.GreaterOrEqual(t, rec.Code, 400)

	// Delete both integrations returns {}.
	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/google-idp/%d", createdGoogle.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{}`, rec.Body.String())

	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/azure-idp/%d", createdAzure.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{}`, rec.Body.String())
}

func TestAPI_RBACAndCrossAccountIsolation(t *testing.T) {
	env := newTestEnv(t, Options{Fetcher: &stubFetcher{}}, true)
	router := newTestAPIRouter(env)

	azureBody := map[string]any{
		"client_secret": base64.StdEncoding.EncodeToString([]byte("secret")),
		"client_id":     "client-1",
		"tenant_id":     "tenant-1",
	}

	// Owner can create.
	rec := doAPIReq(t, router, testAccountID, testOwnerUserID, http.MethodPost, "/api/integrations/azure-idp", azureBody)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var created api.AzureIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))

	// Auditor: read allowed, mutations and sync denied (403).
	assert.Equal(t, http.StatusOK, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, "/api/integrations/azure-idp", nil).Code)
	assert.Equal(t, http.StatusOK, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), nil).Code)
	assert.Equal(t, http.StatusOK, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d/logs", created.Id), nil).Code)
	assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodPost, "/api/integrations/azure-idp", azureBody).Code)
	assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodPut, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), map[string]any{"enabled": false}).Code)
	assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodPost, fmt.Sprintf("/api/integrations/azure-idp/%d/sync", created.Id), nil).Code)
	assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, testAuditorUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), nil).Code)

	// Regular user and NetworkAdmin: denied on all operations (403).
	for _, userID := range []string{testRegularUserID, testNetAdminUserID} {
		assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, userID, http.MethodGet, "/api/integrations/azure-idp", nil).Code)
		assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, userID, http.MethodGet, "/api/integrations/google-idp", nil).Code)
		assert.Equal(t, http.StatusForbidden, doAPIReq(t, router, testAccountID, userID, http.MethodPost, "/api/integrations/azure-idp", azureBody).Code)
	}

	// Cross-account isolation: other account owner gets 404 on every single-item operation.
	assert.Equal(t, http.StatusNotFound, doAPIReq(t, router, testOtherAccountID, testOtherOwnerID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), nil).Code)
	assert.Equal(t, http.StatusNotFound, doAPIReq(t, router, testOtherAccountID, testOtherOwnerID, http.MethodPut, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), map[string]any{"enabled": false}).Code)
	assert.Equal(t, http.StatusNotFound, doAPIReq(t, router, testOtherAccountID, testOtherOwnerID, http.MethodPost, fmt.Sprintf("/api/integrations/azure-idp/%d/sync", created.Id), nil).Code)
	assert.Equal(t, http.StatusNotFound, doAPIReq(t, router, testOtherAccountID, testOtherOwnerID, http.MethodGet, fmt.Sprintf("/api/integrations/azure-idp/%d/logs", created.Id), nil).Code)
	assert.Equal(t, http.StatusNotFound, doAPIReq(t, router, testOtherAccountID, testOtherOwnerID, http.MethodDelete, fmt.Sprintf("/api/integrations/azure-idp/%d", created.Id), nil).Code)

	// Invalid IDs return 400.
	assert.Equal(t, http.StatusBadRequest, doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodGet, "/api/integrations/google-idp/abc", nil).Code)
	assert.Equal(t, http.StatusBadRequest, doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodGet, "/api/integrations/azure-idp/0", nil).Code)
}

func TestAPI_FailClosedWhenFieldEncryptNil(t *testing.T) {
	env := newTestEnv(t, Options{Fetcher: &stubFetcher{}}, false)
	router := newTestAPIRouter(env)

	rec := doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/azure-idp", map[string]any{
		"client_secret": base64.StdEncoding.EncodeToString([]byte("secret")),
		"client_id":     "client-1",
		"tenant_id":     "tenant-1",
	})
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "create must fail closed without encryption key")

	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/google-idp", map[string]any{
		"service_account_key": makeTestGoogleKeyB64(t, "sync@proj.iam.gserviceaccount.com"),
		"customer_id":         "C01234567",
	})
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "create must fail closed without encryption key")

	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodGet, "/api/integrations/azure-idp/1", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "metadata-only read does not require encryption key and returns 404 when missing")

	rec = doAPIReq(t, router, testAccountID, testAdminUserID, http.MethodPost, "/api/integrations/azure-idp/1/sync", nil)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "sync must fail closed without encryption key")
}
