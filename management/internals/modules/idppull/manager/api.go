package manager

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const maxAdminBodyBytes = 1 << 20 // 1 MiB

type apiHandler struct {
	manager idppull.Manager
}

// RegisterEndpoints registers Google Workspace and Entra ID pull integration routes on router.
func RegisterEndpoints(router *mux.Router, mgr idppull.Manager) {
	h := &apiHandler{manager: mgr}

	router.HandleFunc("/integrations/google-idp", h.listGoogle).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/google-idp", h.createGoogle).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/google-idp/{id}", h.getGoogle).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/google-idp/{id}", h.updateGoogle).Methods("PUT", "OPTIONS")
	router.HandleFunc("/integrations/google-idp/{id}", h.deleteGoogle).Methods("DELETE", "OPTIONS")
	router.HandleFunc("/integrations/google-idp/{id}/sync", h.syncGoogle).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/google-idp/{id}/logs", h.getGoogleLogs).Methods("GET", "OPTIONS")

	router.HandleFunc("/integrations/azure-idp", h.listAzure).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp", h.createAzure).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp/{id}", h.getAzure).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp/{id}", h.updateAzure).Methods("PUT", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp/{id}", h.deleteAzure).Methods("DELETE", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp/{id}/sync", h.syncAzure).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/azure-idp/{id}/logs", h.getAzureLogs).Methods("GET", "OPTIONS")
}

func (h *apiHandler) listGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	items, err := h.manager.ListGoogleIntegrations(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]api.GoogleIntegration, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToGoogleAPIResponse())
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *apiHandler) getGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	item, err := h.manager.GetGoogleIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, item.ToGoogleAPIResponse())
}

func (h *apiHandler) createGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.CreateGoogleIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	input := idppull.CreateGoogleInput{
		ServiceAccountKey: req.ServiceAccountKey,
		CustomerID:        req.CustomerId,
		SyncInterval:      req.SyncInterval,
	}
	if req.ConnectorId != nil {
		input.ConnectorID = *req.ConnectorId
	}
	if req.GroupPrefixes != nil {
		input.GroupPrefixes = *req.GroupPrefixes
	}
	if req.UserGroupPrefixes != nil {
		input.UserGroupPrefixes = *req.UserGroupPrefixes
	}

	created, err := h.manager.CreateGoogleIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, input)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, created.ToGoogleAPIResponse())
}

func (h *apiHandler) updateGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.UpdateGoogleIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	updated, err := h.manager.UpdateGoogleIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, idppull.UpdateGoogleInput{
		Enabled:           req.Enabled,
		ServiceAccountKey: req.ServiceAccountKey,
		CustomerID:        req.CustomerId,
		SyncInterval:      req.SyncInterval,
		ConnectorID:       req.ConnectorId,
		GroupPrefixes:     req.GroupPrefixes,
		UserGroupPrefixes: req.UserGroupPrefixes,
	})
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, updated.ToGoogleAPIResponse())
}

func (h *apiHandler) deleteGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteGoogleIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *apiHandler) syncGoogle(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.SyncGoogleIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	res := "ok"
	util.WriteJSONObject(r.Context(), w, api.SyncResult{Result: &res})
}

func (h *apiHandler) getGoogleLogs(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	logs, err := h.manager.GetGoogleSyncLogs(r.Context(), userAuth.AccountId, userAuth.UserId, id)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, syncLogsToAPI(logs))
}

func (h *apiHandler) listAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	items, err := h.manager.ListAzureIntegrations(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]api.AzureIntegration, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToAzureAPIResponse())
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *apiHandler) getAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	item, err := h.manager.GetAzureIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, item.ToAzureAPIResponse())
}

func (h *apiHandler) createAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.CreateAzureIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	input := idppull.CreateAzureInput{
		ClientSecret: req.ClientSecret,
		ClientID:     req.ClientId,
		TenantID:     req.TenantId,
		Host:         string(req.Host),
		SyncInterval: req.SyncInterval,
	}
	if req.ConnectorId != nil {
		input.ConnectorID = *req.ConnectorId
	}
	if req.GroupPrefixes != nil {
		input.GroupPrefixes = *req.GroupPrefixes
	}
	if req.UserGroupPrefixes != nil {
		input.UserGroupPrefixes = *req.UserGroupPrefixes
	}

	created, err := h.manager.CreateAzureIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, input)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, created.ToAzureAPIResponse())
}

func (h *apiHandler) updateAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.UpdateAzureIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	updated, err := h.manager.UpdateAzureIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, idppull.UpdateAzureInput{
		Enabled:           req.Enabled,
		ClientSecret:      req.ClientSecret,
		ClientID:          req.ClientId,
		TenantID:          req.TenantId,
		SyncInterval:      req.SyncInterval,
		ConnectorID:       req.ConnectorId,
		GroupPrefixes:     req.GroupPrefixes,
		UserGroupPrefixes: req.UserGroupPrefixes,
	})
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, updated.ToAzureAPIResponse())
}

func (h *apiHandler) deleteAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteAzureIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *apiHandler) syncAzure(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.SyncAzureIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	res := "ok"
	util.WriteJSONObject(r.Context(), w, api.SyncResult{Result: &res})
}

func (h *apiHandler) getAzureLogs(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	logs, err := h.manager.GetAzureSyncLogs(r.Context(), userAuth.AccountId, userAuth.UserId, id)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, syncLogsToAPI(logs))
}

func parseIntegrationIDParam(w http.ResponseWriter, r *http.Request) (idppull.IntegrationID, bool) {
	raw := mux.Vars(r)["id"]
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "invalid integration ID"), w)
		return 0, false
	}
	return idppull.IntegrationID(parsed), true
}

func syncLogsToAPI(logs []*idppull.SyncLog) []api.IdpIntegrationSyncLog {
	resp := make([]api.IdpIntegrationSyncLog, 0, len(logs))
	for _, entry := range logs {
		resp = append(resp, entry.ToAPIResponse())
	}
	return resp
}
