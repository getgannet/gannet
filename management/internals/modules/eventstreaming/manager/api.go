package manager

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	openAPIPathPrefix   = "/event-streaming"
	dashboardPathPrefix = "/integrations/event-streaming"
)

type handler struct {
	manager eventstreaming.Manager
}

// RegisterEndpoints mounts event streaming CRUD endpoints under both the OpenAPI path
// (/api/event-streaming) and the dashboard path (/api/integrations/event-streaming).
func RegisterEndpoints(router *mux.Router, mgr eventstreaming.Manager) {
	h := &handler{manager: mgr}

	for _, prefix := range []string{openAPIPathPrefix, dashboardPathPrefix} {
		router.HandleFunc(prefix, h.listIntegrations).Methods(http.MethodGet, http.MethodOptions)
		router.HandleFunc(prefix, h.createIntegration).Methods(http.MethodPost, http.MethodOptions)
		router.HandleFunc(prefix+"/{id}", h.getIntegration).Methods(http.MethodGet, http.MethodOptions)
		router.HandleFunc(prefix+"/{id}", h.updateIntegration).Methods(http.MethodPut, http.MethodOptions)
		router.HandleFunc(prefix+"/{id}", h.deleteIntegration).Methods(http.MethodDelete, http.MethodOptions)
	}
}

func (h *handler) listIntegrations(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	items, err := h.manager.ListIntegrations(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]*api.IntegrationResponse, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToAPIResponse())
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *handler) getIntegration(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := integrationIDFromRequest(w, r)
	if !ok {
		return
	}

	item, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, item.ToAPIResponse())
}

func (h *handler) createIntegration(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	var req api.CreateIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	created, err := h.manager.CreateIntegration(
		r.Context(),
		userAuth.AccountId,
		userAuth.UserId,
		eventstreaming.Platform(req.Platform),
		req.Config,
		req.Enabled,
	)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, created.ToAPIResponse())
}

func (h *handler) updateIntegration(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := integrationIDFromRequest(w, r)
	if !ok {
		return
	}

	var req api.CreateIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	updated, err := h.manager.UpdateIntegration(
		r.Context(),
		userAuth.AccountId,
		userAuth.UserId,
		id,
		req.Config,
		req.Enabled,
	)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, updated.ToAPIResponse())
}

func (h *handler) deleteIntegration(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	id, ok := integrationIDFromRequest(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, id); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func integrationIDFromRequest(w http.ResponseWriter, r *http.Request) (eventstreaming.IntegrationID, bool) {
	rawID := mux.Vars(r)["id"]
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "invalid event streaming integration ID"), w)
		return 0, false
	}
	return eventstreaming.IntegrationID(id), true
}
