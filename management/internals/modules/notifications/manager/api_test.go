package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/util/crypt"
)

type testAPISetup struct {
	router   *mux.Router
	mgr      notifications.Manager
	repo     notifications.Repository
	sender   *recordingSender
	sqlStore *store.SqlStore
}

func newTestAPI(t *testing.T) *testAPISetup {
	t.Helper()

	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, sqlStore.Close(ctx))
	})

	// Seed users across two accounts with different roles.
	seededUsers := []*types.User{
		{Id: "owner-1", AccountID: "acc-1", Role: types.UserRoleOwner},
		{Id: "admin-1", AccountID: "acc-1", Role: types.UserRoleAdmin},
		{Id: "auditor-1", AccountID: "acc-1", Role: types.UserRoleAuditor},
		{Id: "netadm-1", AccountID: "acc-1", Role: types.UserRoleNetworkAdmin},
		{Id: "user-1", AccountID: "acc-1", Role: types.UserRoleUser},
		{Id: "owner-2", AccountID: "acc-2", Role: types.UserRoleOwner},
	}
	for _, u := range seededUsers {
		require.NoError(t, sqlStore.SaveUser(ctx, u))
	}

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	repo := NewRepository(sqlStore.Conn(), enc)
	permMgr := permissions.NewManager(sqlStore)
	sender := &recordingSender{}
	cfg := DefaultConfig()
	mgr := NewManagerWithSender(repo, permMgr, nil, cfg, sender)
	t.Cleanup(mgr.Close)

	root := mux.NewRouter()
	apiRouter := root.PathPrefix("/api").Subrouter()
	RegisterEndpoints(apiRouter, mgr)

	return &testAPISetup{
		router:   root,
		mgr:      mgr,
		repo:     repo,
		sender:   sender,
		sqlStore: sqlStore,
	}
}

func doAPIRequest(t *testing.T, router *mux.Router, method, path, accountID, userID string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, reader)
	if accountID != "" || userID != "" {
		ctx := nbcontext.SetUserAuthInContext(req.Context(), auth.UserAuth{
			AccountId: accountID,
			UserId:    userID,
		})
		req = req.WithContext(ctx)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestAPI_EventTypesAndPermissions(t *testing.T) {
	setup := newTestAPI(t)

	// Owner can read event types.
	rec := doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/types", "acc-1", "owner-1", nil)
	require.Equal(t, http.StatusOK, rec.Code)

	var typesMap map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &typesMap))
	assert.Contains(t, typesMap, "user.join")
	assert.Contains(t, typesMap, "peer.pending.approval")
	assert.Contains(t, typesMap, "peer.add")
	assert.Contains(t, typesMap, "routing.peer.delete")
	assert.Contains(t, typesMap, "service.user.create")

	// Auditor and NetworkAdmin can read types and channels, but cannot create channels.
	for _, readOnlyUser := range []string{"auditor-1", "netadm-1"} {
		rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels", "acc-1", readOnlyUser, nil)
		assert.Equal(t, http.StatusOK, rec.Code, "%s should be allowed to list channels", readOnlyUser)

		rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels", "acc-1", readOnlyUser, map[string]any{
			"type":        "email",
			"enabled":     false,
			"event_types": []string{"user.join"},
		})
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s must be forbidden from creating channels", readOnlyUser)
	}

	// Regular user is denied both read and write.
	rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/types", "acc-1", "user-1", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels", "acc-1", "user-1", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestAPI_CRUDMaskingAndSecretPreservation(t *testing.T) {
	setup := newTestAPI(t)

	// Empty list returns JSON array [] rather than null.
	rec := doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels", "acc-1", "admin-1", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "[]\n", rec.Body.String())

	// Create a webhook channel with Bearer token and custom header.
	createReq := map[string]any{
		"name":        "SIEM Webhook",
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join", "peer.add"},
		"target": map[string]any{
			"url": "https://siem.example.com/ingest",
			"headers": map[string]string{
				"Authorization": "Bearer real-jwt-token",
				"X-API-Key":     "real-api-key",
			},
		},
	}
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels", "acc-1", "admin-1", createReq)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "real-jwt-token")
	assert.NotContains(t, rec.Body.String(), "real-api-key")

	var created struct {
		ID         string   `json:"id"`
		Name       string   `json:"name"`
		Type       string   `json:"type"`
		Enabled    bool     `json:"enabled"`
		EventTypes []string `json:"event_types"`
		Target     struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"target"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.NotEmpty(t, created.ID)
	assert.Equal(t, "Bearer ****", created.Target.Headers["Authorization"])
	assert.Equal(t, "****", created.Target.Headers["X-API-Key"])

	// GET returns masked secrets too.
	rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "admin-1", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "real-jwt-token")

	// Cross-account access must return 404.
	rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels/"+created.ID, "acc-2", "owner-2", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// PUT with masked header values (like the dashboard's toggleType flow) must preserve stored secrets.
	updateReq := map[string]any{
		"name":        "SIEM Webhook",
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url": "https://siem.example.com/ingest",
			"headers": map[string]string{
				"Authorization": "Bearer ****",
				"X-API-Key":     "****",
			},
		},
	}
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "admin-1", updateReq)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Changing channel type on PUT must be rejected.
	changeTypeReq := map[string]any{
		"name":        "SIEM Webhook",
		"type":        "slack",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url": "https://hooks.slack.com/services/T1/B1/Secret",
		},
	}
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "admin-1", changeTypeReq)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)

	// Verify decrypted stored record still has the original secrets intact.
	stored, err := setup.repo.Get(context.Background(), "acc-1", notifications.ChannelID(created.ID))
	require.NoError(t, err)
	assert.Equal(t, "Bearer real-jwt-token", stored.Target.Webhook.Headers["Authorization"])
	assert.Equal(t, "real-api-key", stored.Target.Webhook.Headers["X-API-Key"])
	assert.Equal(t, []notifications.EventType{notifications.EventUserJoin}, stored.EventTypes)

	// Test endpoint delivers a synchronous test payload.
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels/"+created.ID+"/test", "acc-1", "admin-1", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 1, setup.sender.count())
	assert.Equal(t, notifications.EventTestNotification, setup.sender.snapshot()[0].payload.EventType)

	// Auditor cannot invoke test endpoint.
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels/"+created.ID+"/test", "acc-1", "auditor-1", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// DELETE removes the channel.
	rec = doAPIRequest(t, setup.router, http.MethodDelete, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "admin-1", nil)
	require.Equal(t, http.StatusOK, rec.Code)

	rec = doAPIRequest(t, setup.router, http.MethodGet, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "admin-1", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAPI_DashboardDefaultSlackLifecycle(t *testing.T) {
	setup := newTestAPI(t)

	// 1. Dashboard clicks Slack for the first time: creates disabled default channel without target.
	rec := doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels", "acc-1", "owner-1", map[string]any{
		"type":        "slack",
		"enabled":     false,
		"event_types": []string{"peer.pending.approval", "peer.add", "user.join"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var created notifications.ChannelResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.NotEmpty(t, created.ID)
	assert.Nil(t, created.Target)

	// Test endpoint rejects unconfigured channel with 422 (status.InvalidArgument).
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels/"+created.ID+"/test", "acc-1", "owner-1", nil)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)

	// 2. Dashboard connects Slack with incoming webhook URL.
	realSlackURL := "https://hooks.slack.com/services/T12345678/B12345678/SecretWebhookTokenXYZ"
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "owner-1", map[string]any{
		"type":        "slack",
		"enabled":     true,
		"event_types": []string{"peer.pending.approval", "peer.add", "user.join"},
		"target": map[string]any{
			"url": realSlackURL,
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "SecretWebhookTokenXYZ")
	assert.Contains(t, rec.Body.String(), "https://hooks.slack.com/services/T12345678/B12345678/****")

	// 3. Dashboard toggles an event type sending back the masked Slack URL.
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "owner-1", map[string]any{
		"type":        "slack",
		"enabled":     true,
		"event_types": []string{"peer.pending.approval", "user.join"},
		"target": map[string]any{
			"url": "https://hooks.slack.com/services/T12345678/B12345678/****",
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Stored Slack URL must still hold the real secret.
	stored, err := setup.repo.Get(context.Background(), "acc-1", notifications.ChannelID(created.ID))
	require.NoError(t, err)
	assert.Equal(t, realSlackURL, stored.Target.Slack.URL)

	// 4. Dashboard disconnects Slack by sending enabled=false and omitting target.
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "owner-1", map[string]any{
		"type":        "slack",
		"enabled":     false,
		"event_types": []string{"peer.pending.approval", "user.join"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	stored, err = setup.repo.Get(context.Background(), "acc-1", notifications.ChannelID(created.ID))
	require.NoError(t, err)
	assert.False(t, stored.Enabled)
	assert.Nil(t, stored.Target)
}

func TestAPI_SecurityRegressions(t *testing.T) {
	setup := newTestAPI(t)

	// Create a webhook channel with a secret header.
	rec := doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels", "acc-1", "owner-1", map[string]any{
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url":     "https://siem.example.com/ingest",
			"headers": map[string]string{"Authorization": "Bearer original-secret"},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	var created notifications.ChannelResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))

	// Attempting to change URL while submitting masked header must fail with 422.
	rec = doAPIRequest(t, setup.router, http.MethodPut, "/api/integrations/notifications/channels/"+created.ID, "acc-1", "owner-1", map[string]any{
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url":     "https://attacker.example.com/collect",
			"headers": map[string]string{"Authorization": "Bearer ****"},
		},
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)

	// TestChannel must not leak internal dial addresses or URL secrets in HTTP responses.
	setup.sender.sendFunc = func(_ context.Context, _ *notifications.Channel, _ *notifications.NotificationPayload) error {
		return errors.New("dial tcp 10.42.0.9:443: connect: connection refused for https://hooks.slack.com/services/T1/B2/SECRET999")
	}
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels/"+created.ID+"/test", "acc-1", "owner-1", nil)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "10.42.0.9")
	assert.NotContains(t, rec.Body.String(), "SECRET999")

	// Oversized request body (> 64 KiB) must be rejected with 400.
	oversized := map[string]any{
		"name":        strings.Repeat("a", 70*1024),
		"type":        "email",
		"enabled":     false,
		"event_types": []string{"user.join"},
	}
	rec = doAPIRequest(t, setup.router, http.MethodPost, "/api/integrations/notifications/channels", "acc-1", "owner-1", oversized)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestAPI_UndecryptableKeyRotationRecovery(t *testing.T) {
	ctx := context.Background()
	sqlStore, err := store.NewSqliteStore(ctx, t.TempDir(), nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sqlStore.Close(ctx)) })

	require.NoError(t, sqlStore.SaveUser(ctx, &types.User{
		Id: "owner-1", AccountID: "acc-1", Role: types.UserRoleOwner,
	}))

	oldKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	oldEnc, err := crypt.NewFieldEncrypt(oldKey)
	require.NoError(t, err)
	oldRepo := NewRepository(sqlStore.Conn(), oldEnc)

	require.NoError(t, oldRepo.Create(ctx, &notifications.Channel{
		ID:         "ch-old",
		AccountID:  "acc-1",
		Name:       "Old Webhook",
		Type:       notifications.ChannelTypeWebhook,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target: &notifications.ChannelTarget{
			Webhook: &notifications.WebhookTarget{
				URL:     "https://old.example.com/hook",
				Headers: map[string]string{"Authorization": "Bearer old-token"},
			},
		},
	}))

	// Rotate encryption key.
	newKey, err := crypt.GenerateKey()
	require.NoError(t, err)
	newEnc, err := crypt.NewFieldEncrypt(newKey)
	require.NoError(t, err)
	newRepo := NewRepository(sqlStore.Conn(), newEnc)

	// Add a healthy channel under the new key.
	require.NoError(t, newRepo.Create(ctx, &notifications.Channel{
		ID:         "ch-healthy",
		AccountID:  "acc-1",
		Name:       "Healthy Email",
		Type:       notifications.ChannelTypeEmail,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target: &notifications.ChannelTarget{
			Email: &notifications.EmailTarget{Emails: []string{"ops@example.com"}},
		},
	}))

	// ListEnabledByAccount skips corrupted channel and returns healthy channel.
	enabled, err := newRepo.ListEnabledByAccount(ctx, "acc-1")
	require.NoError(t, err)
	require.Len(t, enabled, 1)
	assert.Equal(t, notifications.ChannelID("ch-healthy"), enabled[0].ID)

	mgr := NewManagerWithSender(newRepo, permissions.NewManager(sqlStore), nil, DefaultConfig(), &recordingSender{})
	t.Cleanup(mgr.Close)

	root := mux.NewRouter()
	RegisterEndpoints(root.PathPrefix("/api").Subrouter(), mgr)

	// GET list must NOT return 500; returns both channels with corrupted target omitted.
	rec := doAPIRequest(t, root, http.MethodGet, "/api/integrations/notifications/channels", "acc-1", "owner-1", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list []notifications.ChannelResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list, 2)

	// Updating corrupted channel with masked placeholder must fail with 422.
	rec = doAPIRequest(t, root, http.MethodPut, "/api/integrations/notifications/channels/ch-old", "acc-1", "owner-1", map[string]any{
		"name":        "Old Webhook",
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url":     "https://new.example.com/hook",
			"headers": map[string]string{"Authorization": "Bearer ****"},
		},
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)

	// Updating corrupted channel with fresh credentials recovers it cleanly.
	rec = doAPIRequest(t, root, http.MethodPut, "/api/integrations/notifications/channels/ch-old", "acc-1", "owner-1", map[string]any{
		"name":        "Recovered Webhook",
		"type":        "webhook",
		"enabled":     true,
		"event_types": []string{"user.join"},
		"target": map[string]any{
			"url":     "https://new.example.com/hook",
			"headers": map[string]string{"Authorization": "Bearer fresh-token"},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	recovered, err := newRepo.Get(ctx, "acc-1", "ch-old")
	require.NoError(t, err)
	assert.Equal(t, "Bearer fresh-token", recovered.Target.Webhook.Headers["Authorization"])

	// DELETE succeeds on an undecryptable channel without decrypting it.
	require.NoError(t, oldRepo.Create(ctx, &notifications.Channel{
		ID:         "ch-delete-me",
		AccountID:  "acc-1",
		Type:       notifications.ChannelTypeEmail,
		Enabled:    true,
		EventTypes: []notifications.EventType{notifications.EventUserJoin},
		Target:     &notifications.ChannelTarget{Email: &notifications.EmailTarget{Emails: []string{"a@example.com"}}},
	}))
	rec = doAPIRequest(t, root, http.MethodDelete, "/api/integrations/notifications/channels/ch-delete-me", "acc-1", "owner-1", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
