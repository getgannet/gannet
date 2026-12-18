package manager

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/scim"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const maxAdminBodyBytes = 1 << 20 // 1 MiB

type adminHandler struct {
	manager scim.Manager
}

// RegisterAdminEndpoints registers the SCIM and Okta SCIM admin endpoints on router.
func RegisterAdminEndpoints(router *mux.Router, mgr scim.Manager) {
	h := &adminHandler{manager: mgr}

	router.HandleFunc("/integrations/scim-idp", h.listSCIM).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp", h.createSCIM).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp/{id}", h.getSCIM).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp/{id}", h.updateSCIM).Methods("PUT", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp/{id}", h.deleteSCIM).Methods("DELETE", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp/{id}/token", h.regenerateSCIMToken).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/scim-idp/{id}/logs", h.getSCIMLogs).Methods("GET", "OPTIONS")

	router.HandleFunc("/integrations/okta-scim-idp", h.listOktaSCIM).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp", h.createOktaSCIM).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp/{id}", h.getOktaSCIM).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp/{id}", h.updateOktaSCIM).Methods("PUT", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp/{id}", h.deleteOktaSCIM).Methods("DELETE", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp/{id}/token", h.regenerateOktaSCIMToken).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/okta-scim-idp/{id}/logs", h.getOktaSCIMLogs).Methods("GET", "OPTIONS")
}

func (h *adminHandler) listSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	items, err := h.manager.ListIntegrations(r.Context(), userAuth.AccountId, userAuth.UserId, "")
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]api.ScimIntegration, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToAPIResponse(""))
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *adminHandler) getSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	item, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, "")
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, item.ToAPIResponse(""))
}

func (h *adminHandler) createSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.CreateScimIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	input := scim.CreateIntegrationInput{
		Provider: scim.Provider(req.Provider),
		Prefix:   req.Prefix,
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

	created, plainToken, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, input)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, created.ToAPIResponse(plainToken))
}

func (h *adminHandler) updateSCIM(w http.ResponseWriter, r *http.Request) {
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
	var req api.UpdateScimIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	updated, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, "", scim.UpdateIntegrationInput{
		Enabled:           req.Enabled,
		Prefix:            req.Prefix,
		ConnectorID:       req.ConnectorId,
		GroupPrefixes:     req.GroupPrefixes,
		UserGroupPrefixes: req.UserGroupPrefixes,
	})
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, updated.ToAPIResponse(""))
}

func (h *adminHandler) deleteSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, ""); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *adminHandler) regenerateSCIMToken(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	plainToken, err := h.manager.RegenerateToken(r.Context(), userAuth.AccountId, userAuth.UserId, id, "")
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, api.ScimTokenResponse{AuthToken: plainToken})
}

func (h *adminHandler) getSCIMLogs(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	logs, err := h.manager.GetSyncLogs(r.Context(), userAuth.AccountId, userAuth.UserId, id, "")
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, syncLogsToAPI(logs))
}

func (h *adminHandler) listOktaSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	items, err := h.manager.ListIntegrations(r.Context(), userAuth.AccountId, userAuth.UserId, scim.ProviderOkta)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]api.OktaScimIntegration, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToOktaAPIResponse(""))
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *adminHandler) getOktaSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	item, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, scim.ProviderOkta)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, item.ToOktaAPIResponse(""))
}

func (h *adminHandler) createOktaSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req api.CreateOktaScimIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	input := scim.CreateIntegrationInput{
		Provider: scim.ProviderOkta,
		Prefix:   req.ConnectionName,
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

	created, plainToken, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, input)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, created.ToOktaAPIResponse(plainToken))
}

func (h *adminHandler) updateOktaSCIM(w http.ResponseWriter, r *http.Request) {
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
	var req api.UpdateOktaScimIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	updated, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, scim.ProviderOkta, scim.UpdateIntegrationInput{
		Enabled:           req.Enabled,
		ConnectorID:       req.ConnectorId,
		GroupPrefixes:     req.GroupPrefixes,
		UserGroupPrefixes: req.UserGroupPrefixes,
	})
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, updated.ToOktaAPIResponse(""))
}

func (h *adminHandler) deleteOktaSCIM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id, scim.ProviderOkta); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *adminHandler) regenerateOktaSCIMToken(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	plainToken, err := h.manager.RegenerateToken(r.Context(), userAuth.AccountId, userAuth.UserId, id, scim.ProviderOkta)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, api.ScimTokenResponse{AuthToken: plainToken})
}

func (h *adminHandler) getOktaSCIMLogs(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := parseIntegrationIDParam(w, r)
	if !ok {
		return
	}

	logs, err := h.manager.GetSyncLogs(r.Context(), userAuth.AccountId, userAuth.UserId, id, scim.ProviderOkta)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, syncLogsToAPI(logs))
}

func parseIntegrationIDParam(w http.ResponseWriter, r *http.Request) (scim.IntegrationID, bool) {
	raw := mux.Vars(r)["id"]
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "invalid SCIM integration ID"), w)
		return 0, false
	}
	return scim.IntegrationID(parsed), true
}

func syncLogsToAPI(logs []*scim.SyncLog) []api.IdpIntegrationSyncLog {
	resp := make([]api.IdpIntegrationSyncLog, 0, len(logs))
	for _, entry := range logs {
		resp = append(resp, entry.ToAPIResponse())
	}
	return resp
}
