package manager

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/modules/scim"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func newSCIMTestRouter(t *testing.T, env *testEnv) *mux.Router {
	t.Helper()
	root := mux.NewRouter()
	apiRouter := root.PathPrefix("/api").Subrouter()
	require.NoError(t, RegisterEndpoints(apiRouter, env.mgr))
	return root
}

func doAdminReq(t *testing.T, router *mux.Router, accountID, userID, method, path string, body any) *httptest.ResponseRecorder {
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

func doSCIMReq(t *testing.T, router *mux.Router, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case string:
			buf.WriteString(v)
		default:
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Host = "gannet.example.com"
	req.Header.Set("Content-Type", "application/scim+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestAPI_AdminSCIMAndOktaLifecycle(t *testing.T) {
	env := newTestEnv(t)
	router := newSCIMTestRouter(t, env)

	// Create Entra SCIM integration via /api/integrations/scim-idp (matching dashboard payload with no prefix).
	rec := doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider":            "entra",
		"group_prefixes":      []string{"nb-"},
		"user_group_prefixes": []string{},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var created api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Greater(t, created.Id, int64(0))
	assert.Equal(t, "entra", created.Provider)
	assert.True(t, created.Enabled)
	assert.Equal(t, []string{"nb-"}, created.GroupPrefixes)
	assert.NotContains(t, created.AuthToken, "*", "create must return plaintext token once")
	plainToken := created.AuthToken

	// GET list must mask the token.
	rec = doAdminReq(t, router, scimTestAccountID, scimAuditorUserID, http.MethodGet, "/api/integrations/scim-idp", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list []api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list, 1)
	assert.Contains(t, list[0].AuthToken, "*", "list must return masked token")
	assert.NotEqual(t, plainToken, list[0].AuthToken)

	// PUT partial update (toggle enabled=false only, as dashboard toggle does).
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodPut, fmt.Sprintf("/api/integrations/scim-idp/%d", created.Id), map[string]any{
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var updated api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &updated))
	assert.False(t, updated.Enabled)
	assert.Equal(t, []string{"nb-"}, updated.GroupPrefixes, "omitted fields must be preserved")
	assert.Contains(t, updated.AuthToken, "*")

	// POST token regeneration returns new plaintext token.
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodPost, fmt.Sprintf("/api/integrations/scim-idp/%d/token", created.Id), map[string]any{})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tokenResp api.ScimTokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokenResp))
	assert.NotEmpty(t, tokenResp.AuthToken)
	assert.NotEqual(t, plainToken, tokenResp.AuthToken)

	// Regular user is forbidden from reading or creating.
	rec = doAdminReq(t, router, scimTestAccountID, scimRegularUserID, http.MethodGet, "/api/integrations/scim-idp", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Okta dedicated endpoints (/api/integrations/okta-scim-idp) work seamlessly and stay isolated to provider="okta".
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodPost, "/api/integrations/okta-scim-idp", map[string]any{
		"connection_name": "my-okta",
		"group_prefixes":  []string{"okta-"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var oktaCreated api.OktaScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &oktaCreated))
	assert.Greater(t, oktaCreated.Id, int64(0))
	assert.NotContains(t, oktaCreated.AuthToken, "*")

	// Okta list returns only the Okta integration, not Entra.
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodGet, "/api/integrations/okta-scim-idp", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var oktaList []api.OktaScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &oktaList))
	require.Len(t, oktaList, 1)
	assert.Equal(t, oktaCreated.Id, oktaList[0].Id)

	// Requesting Entra's ID via Okta endpoint must return 404.
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodGet, fmt.Sprintf("/api/integrations/okta-scim-idp/%d", created.Id), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Delete both integrations.
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/scim-idp/%d", created.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{}`, rec.Body.String())

	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodDelete, fmt.Sprintf("/api/integrations/okta-scim-idp/%d", oktaCreated.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestAPI_SCIM2ProtocolEndToEnd(t *testing.T) {
	env := newTestEnv(t)
	router := newSCIMTestRouter(t, env)

	// Verify bypass paths cover all SCIM 2.0 endpoints.
	for _, p := range []string{
		"/api/scim/v2/ServiceProviderConfig",
		"/api/scim/v2/Users",
		"/api/scim/v2/Users/123",
		"/api/scim/v2/Groups",
		"/api/scim/v2/Groups/456",
	} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		bypassed := bypass.ShouldBypass(p, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), rec, req)
		assert.True(t, bypassed, "path %s must bypass JWT/PAT middleware", p)
	}

	// Create integration for SCIM requests.
	rec := doAdminReq(t, router, scimTestAccountID, scimOwnerUserID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider": "entra",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var integration api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &integration))
	token := integration.AuthToken

	// Fail-closed auth checks: missing token, wrong token.
	for _, badToken := range []string{"", "nbs_invalidtoken"} {
		r := doSCIMReq(t, router, badToken, http.MethodGet, "/api/scim/v2/Users", nil)
		assert.Equal(t, http.StatusUnauthorized, r.Code)
		assert.Contains(t, r.Header().Get("Content-Type"), "application/scim+json")
		var errResp scim.ErrorResponse
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &errResp))
		assert.Equal(t, []string{scim.SchemaError}, errResp.Schemas)
		assert.Equal(t, "401", errResp.Status)
	}

	// Discovery endpoints.
	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/ServiceProviderConfig?aadOptscim062020", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/scim+json")
	var spc scim.ServiceProviderConfig
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &spc))
	assert.True(t, spc.Patch.Supported)
	assert.True(t, spc.Filter.Supported)

	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/ResourceTypes", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var rtList scim.ListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rtList))
	assert.Equal(t, 2, rtList.TotalResults)

	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/Schemas", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var schemaList scim.ListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &schemaList))
	assert.Equal(t, 2, schemaList.TotalResults)

	// Entra test connection query (filter for nonexistent user).
	filterURL := "/api/scim/v2/Users?filter=" + url.QueryEscape(`userName eq "nonexistent@example.com"`) + "&aadOptscim062020"
	rec = doSCIMReq(t, router, token, http.MethodGet, filterURL, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var emptyList scim.ListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &emptyList))
	assert.Equal(t, 0, emptyList.TotalResults)
	assert.Empty(t, emptyList.Resources)

	// Invalid filter returns 400 with scimType=invalidFilter.
	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/Users?filter="+url.QueryEscape(`userName badop "x"`), nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var filterErr scim.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &filterErr))
	assert.Equal(t, scim.ErrorTypeInvalidFilter, filterErr.SCIMType)

	// POST /Users (create user).
	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Users", map[string]any{
		"schemas":     []string{scim.SchemaUser},
		"externalId":  "ext-jane",
		"userName":    "jane@example.com",
		"displayName": "Jane Doe",
		"name":        map[string]any{"givenName": "Jane", "familyName": "Doe"},
		"emails":      []map[string]any{{"value": "jane@example.com", "type": "work", "primary": true}},
		"active":      true,
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.NotEmpty(t, rec.Header().Get("Location"))
	var jane scim.User
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &jane))
	require.NotEmpty(t, jane.ID)
	assert.Equal(t, "jane@example.com", jane.UserName)
	require.NotNil(t, jane.Active)
	assert.True(t, *jane.Active)

	// Duplicate POST /Users returns 409 Conflict with uniqueness.
	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Users", map[string]any{
		"userName": "JANE@example.com",
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
	var dupErr scim.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &dupErr))
	assert.Equal(t, scim.ErrorTypeUniqueness, dupErr.SCIMType)

	// GET /Users with filter.
	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/Users?filter="+url.QueryEscape(`externalId eq "ext-jane"`), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var userList scim.ListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &userList))
	assert.Equal(t, 1, userList.TotalResults)

	// PUT /Users/{id}.
	rec = doSCIMReq(t, router, token, http.MethodPut, "/api/scim/v2/Users/"+jane.ID, map[string]any{
		"schemas":     []string{scim.SchemaUser},
		"externalId":  "ext-jane",
		"userName":    "jane@example.com",
		"displayName": "Jane Smith",
		"active":      true,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &jane))
	assert.Equal(t, "Jane Smith", jane.DisplayName)

	// POST /Groups and PATCH /Groups (Entra + Okta styles).
	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Groups", map[string]any{
		"schemas":     []string{scim.SchemaGroup},
		"externalId":  "ext-grp-dev",
		"displayName": "Developers",
		"members":     []map[string]any{{"value": jane.ID}},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var devGroup scim.Group
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &devGroup))
	assert.Equal(t, "Developers", devGroup.DisplayName)
	require.Len(t, devGroup.Members, 1)
	assert.Equal(t, jane.ID, devGroup.Members[0].Value)

	// Reserved group name "All" rejected.
	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Groups", map[string]any{
		"displayName": "All",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// PATCH /Groups/{id} rename + remove member using Okta-style remove with value array.
	rec = doSCIMReq(t, router, token, http.MethodPatch, "/api/scim/v2/Groups/"+devGroup.ID, map[string]any{
		"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{
			{"op": "Replace", "path": "displayName", "value": "Platform Developers"},
			{"op": "Remove", "path": "members", "value": []map[string]any{{"value": jane.ID}}},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &devGroup))
	assert.Equal(t, "Platform Developers", devGroup.DisplayName)
	assert.Empty(t, devGroup.Members)

	// PATCH /Users/{id} deactivate (offboarding).
	rec = doSCIMReq(t, router, token, http.MethodPatch, "/api/scim/v2/Users/"+jane.ID, map[string]any{
		"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{
			{"op": "Replace", "path": "active", "value": false},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &jane))
	require.NotNil(t, jane.Active)
	assert.False(t, *jane.Active)

	// DELETE /Groups/{id} and DELETE /Users/{id}.
	rec = doSCIMReq(t, router, token, http.MethodDelete, "/api/scim/v2/Groups/"+devGroup.ID, nil)
	assert.Equal(t, http.StatusNoContent, rec.Code)

	rec = doSCIMReq(t, router, token, http.MethodDelete, "/api/scim/v2/Users/"+jane.ID, nil)
	assert.Equal(t, http.StatusNoContent, rec.Code)

	// GET /api/integrations/scim-idp/{id}/logs returns recorded sync log entries.
	rec = doAdminReq(t, router, scimTestAccountID, scimAdminUserID, http.MethodGet, fmt.Sprintf("/api/integrations/scim-idp/%d/logs", integration.Id), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var logs []api.IdpIntegrationSyncLog
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &logs))
	assert.GreaterOrEqual(t, len(logs), 6)
}

func TestAPI_SCIM2PaginationAndCrossAccountIsolation(t *testing.T) {
	env := newTestEnv(t)
	router := newSCIMTestRouter(t, env)

	// Create integration in primary account (JumpCloud) and another in secondary account (Generic).
	recA := doAdminReq(t, router, scimTestAccountID, scimOwnerUserID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider": "jumpcloud",
	})
	require.Equal(t, http.StatusOK, recA.Code)
	var intA api.ScimIntegration
	require.NoError(t, json.Unmarshal(recA.Body.Bytes(), &intA))

	recB := doAdminReq(t, router, scimOtherAccountID, scimOtherOwnerID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider": "generic",
	})
	require.Equal(t, http.StatusOK, recB.Code)
	var intB api.ScimIntegration
	require.NoError(t, json.Unmarshal(recB.Body.Bytes(), &intB))

	// Create 3 users in account A.
	var userIDs []string
	for i := 1; i <= 3; i++ {
		r := doSCIMReq(t, router, intA.AuthToken, http.MethodPost, "/api/scim/v2/Users", map[string]any{
			"userName": fmt.Sprintf("user%d@example.com", i),
		})
		require.Equal(t, http.StatusCreated, r.Code)
		var u scim.User
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &u))
		userIDs = append(userIDs, u.ID)
	}

	// Pagination: startIndex=2&count=1 returns 1 item out of 3 total.
	r := doSCIMReq(t, router, intA.AuthToken, http.MethodGet, "/api/scim/v2/Users?startIndex=2&count=1", nil)
	require.Equal(t, http.StatusOK, r.Code)
	var page scim.ListResponse
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &page))
	assert.Equal(t, 3, page.TotalResults)
	assert.Equal(t, 2, page.StartIndex)
	assert.Equal(t, 1, page.ItemsPerPage)
	assert.Len(t, page.Resources, 1)

	// count=0 returns totalResults with empty Resources.
	r = doSCIMReq(t, router, intA.AuthToken, http.MethodGet, "/api/scim/v2/Users?count=0", nil)
	require.Equal(t, http.StatusOK, r.Code)
	var countOnly scim.ListResponse
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &countOnly))
	assert.Equal(t, 3, countOnly.TotalResults)
	assert.Equal(t, 0, countOnly.ItemsPerPage)
	assert.Empty(t, countOnly.Resources)

	// Account B token MUST NOT see or modify Account A's users.
	r = doSCIMReq(t, router, intB.AuthToken, http.MethodGet, "/api/scim/v2/Users/"+userIDs[0], nil)
	assert.Equal(t, http.StatusNotFound, r.Code)

	r = doSCIMReq(t, router, intB.AuthToken, http.MethodDelete, "/api/scim/v2/Users/"+userIDs[0], nil)
	assert.Equal(t, http.StatusNotFound, r.Code)

	// Create group in Account A with all 3 users, then clear all members via RFC 7644 remove without value.
	r = doSCIMReq(t, router, intA.AuthToken, http.MethodPost, "/api/scim/v2/Groups", map[string]any{
		"displayName": "AllEng",
		"members": []map[string]any{
			{"value": userIDs[0]},
			{"value": userIDs[1]},
		},
	})
	require.Equal(t, http.StatusCreated, r.Code)
	var grp scim.Group
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &grp))
	assert.Len(t, grp.Members, 2)

	// Path-less replace + clear members.
	r = doSCIMReq(t, router, intA.AuthToken, http.MethodPatch, "/api/scim/v2/Groups/"+grp.ID, map[string]any{
		"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{
			{"op": "replace", "value": map[string]any{"displayName": "CoreEng"}},
			{"op": "remove", "path": "members"},
		},
	})
	require.Equal(t, http.StatusOK, r.Code, r.Body.String())
	var patched scim.Group
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &patched))
	assert.Equal(t, "CoreEng", patched.DisplayName)
	assert.Empty(t, patched.Members)
}

func TestAPI_DexUserIDWithSlashRoundTripAndForwardedProto(t *testing.T) {
	env := newTestEnv(t)
	router := newSCIMTestRouter(t, env)

	const connectorID = "entra-conn-slash"
	const slashExtID = "entra-user-???"
	expectedDexID := dex.EncodeDexUserID(slashExtID, connectorID)
	require.Contains(t, expectedDexID, "_", "Dex base64url encoding must emit '_' instead of '/'")
	require.NotContains(t, expectedDexID, "/", "Dex base64url encoding must not contain '/'")

	rec := doAdminReq(t, router, scimTestAccountID, scimOwnerUserID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider":     "entra",
		"connector_id": connectorID,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var integration api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &integration))
	token := integration.AuthToken

	// Create user with X-Forwarded-Proto chain "https, http" -> Location should use https.
	bodyBytes, err := json.Marshal(map[string]any{
		"schemas":     []string{scim.SchemaUser},
		"externalId":  slashExtID,
		"userName":    "slash-http@example.com",
		"displayName": "Slash User",
		"active":      true,
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/scim/v2/Users", bytes.NewReader(bodyBytes))
	req.Host = "gannet.example.com"
	req.Header.Set("Content-Type", "application/scim+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Forwarded-Proto", "https, http")
	createRec := httptest.NewRecorder()
	router.ServeHTTP(createRec, req)
	require.Equal(t, http.StatusCreated, createRec.Code, createRec.Body.String())
	assert.True(t, strings.HasPrefix(createRec.Header().Get("Location"), "https://gannet.example.com/api/scim/v2/Users/"))

	var created scim.User
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &created))
	assert.NotContains(t, created.ID, "/", "SCIM user resource ID must not contain '/'")

	// Underlying Gannet user must be stored with the Dex-encoded ID containing '/'.
	gannetUser, err := env.store.GetUserByUserID(req.Context(), store.LockingStrengthNone, expectedDexID)
	require.NoError(t, err)
	assert.Equal(t, "slash-http@example.com", gannetUser.Email)

	// Full HTTP round-trip on /api/scim/v2/Users/{id} and compound group member remove filter.
	userPath := "/api/scim/v2/Users/" + created.ID
	assert.True(t, bypass.ShouldBypass(userPath, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, userPath, nil)))

	rec = doSCIMReq(t, router, token, http.MethodGet, userPath, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doSCIMReq(t, router, token, http.MethodPut, userPath, map[string]any{
		"userName":    "slash-http@example.com",
		"externalId":  slashExtID,
		"displayName": "Slash User Replaced",
		"active":      true,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Groups", map[string]any{
		"displayName": "SlashGroup",
		"members":     []map[string]any{{"value": created.ID}},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var grp scim.Group
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &grp))

	rec = doSCIMReq(t, router, token, http.MethodPatch, "/api/scim/v2/Groups/"+grp.ID, map[string]any{
		"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{
			{"op": "Remove", "path": fmt.Sprintf(`members[value eq %q and type eq "User"]`, created.ID)},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var patchedGrp scim.Group
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &patchedGrp))
	assert.Empty(t, patchedGrp.Members)

	rec = doSCIMReq(t, router, token, http.MethodDelete, userPath, nil)
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

func TestAPI_TrailingSlashBypassAndFlexibleBoolActive(t *testing.T) {
	env := newTestEnv(t)
	router := newSCIMTestRouter(t, env)

	// Verify trailing-slash paths bypass JWT middleware.
	for _, p := range []string{
		"/api/scim/v2/",
		"/api/scim/v2/Users/",
		"/api/scim/v2/Users/123/",
		"/api/scim/v2/Groups/",
		"/api/scim/v2/Groups/456/",
	} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		bypassed := bypass.ShouldBypass(p, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), rec, req)
		assert.True(t, bypassed, "trailing-slash path %s must bypass JWT/PAT middleware", p)
	}

	rec := doAdminReq(t, router, scimTestAccountID, scimOwnerUserID, http.MethodPost, "/api/integrations/scim-idp", map[string]any{
		"provider": "entra",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var integration api.ScimIntegration
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &integration))
	token := integration.AuthToken

	// POST /Users with Entra-style string boolean "False" for active.
	rec = doSCIMReq(t, router, token, http.MethodPost, "/api/scim/v2/Users", `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId": "flex-bool-1",
		"userName": "flex@example.com",
		"displayName": "Flex Bool",
		"active": "False"
	}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created scim.User
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.NotNil(t, created.Active)
	assert.False(t, *created.Active)

	// PUT /Users/{id} with Entra-style string boolean "True" for active.
	rec = doSCIMReq(t, router, token, http.MethodPut, "/api/scim/v2/Users/"+created.ID, `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId": "flex-bool-1",
		"userName": "flex@example.com",
		"displayName": "Flex Bool Active",
		"active": "True"
	}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var replaced scim.User
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &replaced))
	require.NotNil(t, replaced.Active)
	assert.True(t, *replaced.Active)

	// GET /Users/{id}/ with trailing slash is handled by StrictSlash(true) (301 to canonical path, not 401/404).
	rec = doSCIMReq(t, router, token, http.MethodGet, "/api/scim/v2/Users/"+created.ID+"/", nil)
	assert.Equal(t, http.StatusMovedPermanently, rec.Code)
	assert.Equal(t, "/api/scim/v2/Users/"+created.ID, rec.Header().Get("Location"))
}
