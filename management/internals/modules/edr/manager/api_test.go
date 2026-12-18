package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/mock_server"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/util/crypt"
)

type apiTestHarness struct {
	router      *mux.Router
	mgr         *Impl
	repo        edr.Repository
	sqlStore    *store.SqlStore
	accountID   string
	ownerID     string
	adminID     string
	auditorID   string
	userID      string
	netAdminID  string
	groupID     string
	peerID      string
	eventsMu    sync.Mutex
	auditEvents []activity.ActivityDescriber
}

func newAPITestHarness(t *testing.T, vendors VendorRegistry) *apiTestHarness {
	t.Helper()
	ctx := context.Background()

	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlStore.Close(ctx) })

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	sqlStore.SetFieldEncrypt(enc)

	const (
		accountID  = "acc-edr-1"
		ownerID    = "owner-1"
		adminID    = "admin-1"
		auditorID  = "auditor-1"
		userID     = "regular-1"
		netAdminID = "netadmin-1"
		groupID    = "grp-edr-1"
		peerID     = "peer-edr-1"
	)

	require.NoError(t, sqlStore.GetDB().Create(&types.Account{
		Id:        accountID,
		CreatedAt: time.Now().UTC(),
		Settings:  &types.Settings{},
	}).Error)
	require.NoError(t, sqlStore.SaveUsers(ctx, []*types.User{
		{Id: ownerID, AccountID: accountID, Role: types.UserRoleOwner},
		{Id: adminID, AccountID: accountID, Role: types.UserRoleAdmin},
		{Id: auditorID, AccountID: accountID, Role: types.UserRoleAuditor},
		{Id: userID, AccountID: accountID, Role: types.UserRoleUser},
		{Id: netAdminID, AccountID: accountID, Role: types.UserRoleNetworkAdmin},
	}))
	require.NoError(t, sqlStore.AddPeerToAccount(ctx, &nbpeer.Peer{
		ID:        peerID,
		AccountID: accountID,
		Key:       "peer-pub-key-1",
		Name:      "laptop-1",
		DNSLabel:  "laptop-1",
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		Status:    &nbpeer.PeerStatus{},
		Meta: nbpeer.PeerSystemMeta{
			SystemSerialNumber: "SN-TEST-001",
			SystemHardwareUUID: "4C4C4544-0042-3510-8051-B4C04F4E3332",
		},
	}))
	require.NoError(t, sqlStore.CreateGroup(ctx, &types.Group{
		ID:        groupID,
		AccountID: accountID,
		Name:      "Engineering",
		Issued:    types.GroupIssuedAPI,
		Peers:     []string{peerID},
	}))
	require.NoError(t, sqlStore.AddPeerToGroup(ctx, accountID, peerID, groupID))

	repo := NewRepository(sqlStore.Conn(), enc)
	permMgr := permissions.NewManager(sqlStore)
	mgr := NewManagerWithOptions(repo, sqlStore, permMgr, vendors, time.Hour, false)

	h := &apiTestHarness{
		router:     mux.NewRouter(),
		mgr:        mgr,
		repo:       repo,
		sqlStore:   sqlStore,
		accountID:  accountID,
		ownerID:    ownerID,
		adminID:    adminID,
		auditorID:  auditorID,
		userID:     userID,
		netAdminID: netAdminID,
		groupID:    groupID,
		peerID:     peerID,
	}

	mockAM := &mock_server.MockAccountManager{
		StoreEventFunc: func(_ context.Context, _, _, _ string, activityID activity.ActivityDescriber, _ map[string]any) {
			h.eventsMu.Lock()
			h.auditEvents = append(h.auditEvents, activityID)
			h.eventsMu.Unlock()
		},
		UpdateAccountPeersFunc: func(context.Context, string, types.UpdateReason) {},
	}
	mgr.SetAccountManager(mockAM)

	RegisterEndpoints(h.router, mgr)
	return h
}

func (h *apiTestHarness) doRequest(t *testing.T, method, path, userID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	ctx := nbcontext.SetUserAuthInContext(req.Context(), auth.UserAuth{
		AccountId: h.accountID,
		UserId:    userID,
	})
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()
	h.router.ServeHTTP(rr, req)
	return rr
}

func TestAPI_AllVendorsCRUDMaskingAndExfiltrationRejection(t *testing.T) {
	h := newAPITestHarness(t, nil)

	// 1. Falcon CRUD + secret masking + cloud_id change exfiltration rejection.
	rr := h.doRequest(t, http.MethodGet, "/integrations/edr/falcon", h.ownerID, nil)
	assert.Equal(t, http.StatusNotFound, rr.Code)

	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"client_id":           "falcon-client-secret-id",
		"secret":              "falcon-super-secret",
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 75,
		"sync_interval":       5,
		"stale_grace_minutes": 30,
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "falcon-super-secret")
	assert.NotContains(t, rr.Body.String(), "falcon-client-secret-id")

	var falconResp api.EDRFalconResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &falconResp))
	assert.Equal(t, "us-1", falconResp.CloudId)
	assert.Equal(t, 75, falconResp.ZtaScoreThreshold)
	assert.Equal(t, 24, falconResp.LastSyncedInterval)
	assert.True(t, falconResp.Enabled)
	require.Len(t, falconResp.Groups, 1)
	assert.Equal(t, h.groupID, falconResp.Groups[0].Id)

	// Update Falcon same cloud_id with omitted credentials preserves stored secrets.
	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/falcon", h.adminID, map[string]any{
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 85,
		"sync_interval":       10,
		"enabled":             true,
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	storedFalcon, err := h.repo.GetIntegration(context.Background(), edr.AccountID(h.accountID), edr.VendorFalcon)
	require.NoError(t, err)
	assert.Equal(t, "falcon-client-secret-id", storedFalcon.Credentials.ClientID)
	assert.Equal(t, "falcon-super-secret", storedFalcon.Credentials.Secret)

	// Changing cloud_id with masked/empty secrets MUST fail.
	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"cloud_id":            "eu-1",
		"client_id":           "******************************",
		"secret":              "******************************",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 85,
		"enabled":             true,
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)

	// Single active vendor enforcement: enabling Intune while Falcon is enabled fails.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/intune", h.ownerID, map[string]any{
		"client_id":            "intune-cid",
		"tenant_id":            "intune-tid",
		"secret":               "intune-secret",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)

	// Delete Falcon so we can test the other 4 vendors cleanly.
	rr = h.doRequest(t, http.MethodDelete, "/integrations/edr/falcon", h.ownerID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	// 2. Intune CRUD.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/intune", h.ownerID, map[string]any{
		"client_id":            "intune-cid",
		"tenant_id":            "intune-tid",
		"secret":               "intune-secret-val",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "intune-secret-val")
	rr = h.doRequest(t, http.MethodDelete, "/integrations/edr/intune", h.ownerID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	// 3. SentinelOne CRUD + URL change exfiltration rejection.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/sentinelone", h.ownerID, map[string]any{
		"api_url":              "https://tenant-a.sentinelone.net",
		"api_token":            "s1-secret-token",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
		"match_attributes":     map[string]any{"active_threats": 0, "infected": false},
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "s1-secret-token")

	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/sentinelone", h.ownerID, map[string]any{
		"api_url":              "https://tenant-b.sentinelone.net",
		"api_token":            "****",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
		"match_attributes":     map[string]any{"active_threats": 0},
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)
	rr = h.doRequest(t, http.MethodDelete, "/integrations/edr/sentinelone", h.ownerID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	// 4. Huntress CRUD.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/huntress", h.ownerID, map[string]any{
		"api_key":              "hk-secret-key",
		"api_secret":           "hs-secret-val",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
		"match_attributes":     map[string]any{"firewall_status": "Enabled"},
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "hk-secret-key")
	assert.NotContains(t, rr.Body.String(), "hs-secret-val")
	rr = h.doRequest(t, http.MethodDelete, "/integrations/edr/huntress", h.ownerID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	// 5. FleetDM CRUD + URL change exfiltration rejection.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/fleetdm", h.ownerID, map[string]any{
		"api_url":              "https://fleet-a.example.com",
		"api_token":            "fleet-secret-token",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
		"match_attributes":     map[string]any{"disk_encryption_enabled": true, "required_policies": []int{1, 5}},
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "fleet-secret-token")

	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/fleetdm", h.ownerID, map[string]any{
		"api_url":              "https://evil.example.com",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
		"match_attributes":     map[string]any{"disk_encryption_enabled": true},
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)

	// Verify audit events were recorded.
	h.eventsMu.Lock()
	defer h.eventsMu.Unlock()
	assert.Contains(t, h.auditEvents, activity.IntegrationCreated)
	assert.Contains(t, h.auditEvents, activity.IntegrationUpdated)
	assert.Contains(t, h.auditEvents, activity.IntegrationDeleted)
}

func TestAPI_RBACAndBypassLifecycle(t *testing.T) {
	h := newAPITestHarness(t, nil)

	// Seed an active Intune integration so peer-edr-1 is non-compliant (no synced device).
	rr := h.doRequest(t, http.MethodPost, "/integrations/edr/intune", h.ownerID, map[string]any{
		"client_id":            "cid",
		"tenant_id":            "tid",
		"secret":               "sec",
		"groups":               []string{h.groupID},
		"last_synced_interval": 24,
	})
	require.Equal(t, http.StatusOK, rr.Code)

	// Auditor: read allowed, create/update/delete/bypass denied.
	assert.Equal(t, http.StatusOK, h.doRequest(t, http.MethodGet, "/integrations/edr/intune", h.auditorID, nil).Code)
	assert.Equal(t, http.StatusOK, h.doRequest(t, http.MethodGet, "/peers/edr/bypassed", h.auditorID, nil).Code)
	assert.Equal(t, http.StatusForbidden, h.doRequest(t, http.MethodDelete, "/integrations/edr/intune", h.auditorID, nil).Code)
	assert.Equal(t, http.StatusForbidden, h.doRequest(t, http.MethodPost, "/peers/"+h.peerID+"/edr/bypass", h.auditorID, nil).Code)

	// Regular user and NetworkAdmin: completely denied.
	for _, uid := range []string{h.userID, h.netAdminID} {
		assert.Equal(t, http.StatusForbidden, h.doRequest(t, http.MethodGet, "/integrations/edr/intune", uid, nil).Code)
		assert.Equal(t, http.StatusForbidden, h.doRequest(t, http.MethodGet, "/peers/edr/bypassed", uid, nil).Code)
		assert.Equal(t, http.StatusForbidden, h.doRequest(t, http.MethodPost, "/peers/"+h.peerID+"/edr/bypass", uid, nil).Code)
	}

	// Admin can bypass non-compliant peer.
	rr = h.doRequest(t, http.MethodPost, "/peers/"+h.peerID+"/edr/bypass", h.adminID, nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var bypassResp api.BypassResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &bypassResp))
	assert.Equal(t, h.peerID, bypassResp.PeerId)

	// List bypassed peers returns the bypassed peer.
	rr = h.doRequest(t, http.MethodGet, "/peers/edr/bypassed", h.ownerID, nil)
	require.Equal(t, http.StatusOK, rr.Code)
	var list []api.BypassResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &list))
	require.Len(t, list, 1)
	assert.Equal(t, h.peerID, list[0].PeerId)

	// Revoke bypass succeeds, second revoke returns 404.
	assert.Equal(t, http.StatusOK, h.doRequest(t, http.MethodDelete, "/peers/"+h.peerID+"/edr/bypass", h.ownerID, nil).Code)
	assert.Equal(t, http.StatusNotFound, h.doRequest(t, http.MethodDelete, "/peers/"+h.peerID+"/edr/bypass", h.ownerID, nil).Code)

	// Deleting the integration makes the peer compliant -> bypass returns 400 Bad Request.
	require.Equal(t, http.StatusOK, h.doRequest(t, http.MethodDelete, "/integrations/edr/intune", h.ownerID, nil).Code)
	assert.Equal(t, http.StatusBadRequest, h.doRequest(t, http.MethodPost, "/peers/"+h.peerID+"/edr/bypass", h.ownerID, nil).Code)
}

func TestAPI_RejectsEnablingEDRWhenPeerApprovalIsEnabled(t *testing.T) {
	h := newAPITestHarness(t, nil)
	ctx := context.Background()

	// Enable Peer Approval in account settings.
	require.NoError(t, h.sqlStore.SaveAccountSettings(ctx, h.accountID, &types.Settings{
		Extra: &types.ExtraSettings{PeerApprovalEnabled: true},
	}))

	// Creating an enabled EDR integration while Peer Approval is active must be rejected.
	rr := h.doRequest(t, http.MethodPost, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"client_id":           "cid",
		"secret":              "sec",
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 50,
		"enabled":             true,
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)
	assert.Contains(t, rr.Body.String(), "peer approval")

	// Creating a disabled EDR integration is allowed, but enabling it via PUT must be rejected.
	rr = h.doRequest(t, http.MethodPost, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"client_id":           "cid",
		"secret":              "sec",
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 50,
		"enabled":             false,
	})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 50,
		"enabled":             true,
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)

	// Disabling Peer Approval allows enabling the EDR integration.
	require.NoError(t, h.sqlStore.SaveAccountSettings(ctx, h.accountID, &types.Settings{
		Extra: &types.ExtraSettings{PeerApprovalEnabled: false},
	}))
	rr = h.doRequest(t, http.MethodPut, "/integrations/edr/falcon", h.ownerID, map[string]any{
		"cloud_id":            "us-1",
		"groups":              []string{h.groupID},
		"zta_score_threshold": 50,
		"enabled":             true,
	})
	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}
