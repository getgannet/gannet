package manager

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	openAPIPathPrefix   = "/event-streaming"
	dashboardPathPrefix = "/integrations/event-streaming"
	maxRequestBodyBytes = 128 << 10 // 128 KiB
)

type integrationRequest struct {
	Name       *string                     `json:"name,omitempty"`
	Platform   eventstreaming.Platform     `json:"platform"`
	Enabled    *bool                       `json:"enabled,omitempty"`
	EventTypes *[]eventstreaming.EventType `json:"event_types,omitempty"`
	Config     map[string]string           `json:"config,omitempty"`
}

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

	resp := make([]*eventstreaming.IntegrationResponse, 0, len(items))
	for _, item := range items {
		resp = append(resp, item.ToHTTPResponse())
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

	util.WriteJSONObject(r.Context(), w, item.ToHTTPResponse())
}

func (h *handler) createIntegration(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	req, ok := decodeIntegrationRequest(w, r)
	if !ok {
		return
	}

	var name string
	if req.Name != nil {
		name = *req.Name
	}
	var enabled bool
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var eventTypes []eventstreaming.EventType
	if req.EventTypes != nil {
		if len(*req.EventTypes) == 0 {
			util.WriteError(r.Context(), status.Errorf(status.BadRequest, "event_types must contain at least one event type"), w)
			return
		}
		eventTypes = *req.EventTypes
	}

	created, err := h.manager.CreateIntegration(
		r.Context(),
		userAuth.AccountId,
		userAuth.UserId,
		eventstreaming.CreateIntegrationInput{
			Name:       name,
			Platform:   req.Platform,
			Enabled:    enabled,
			EventTypes: eventTypes,
			Config:     req.Config,
		},
	)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, created.ToHTTPResponse())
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

	req, ok := decodeIntegrationRequest(w, r)
	if !ok {
		return
	}

	updated, err := h.manager.UpdateIntegration(
		r.Context(),
		userAuth.AccountId,
		userAuth.UserId,
		id,
		eventstreaming.UpdateIntegrationInput{
			Name:       req.Name,
			Enabled:    req.Enabled,
			EventTypes: req.EventTypes,
			Config:     req.Config,
		},
	)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, updated.ToHTTPResponse())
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

func decodeIntegrationRequest(w http.ResponseWriter, r *http.Request) (integrationRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	var req integrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			util.WriteErrorResponse("request body too large", http.StatusRequestEntityTooLarge, w)
			return integrationRequest{}, false
		}
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return integrationRequest{}, false
	}
	return req, true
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
