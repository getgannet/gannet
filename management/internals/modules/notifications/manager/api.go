package manager

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const maxChannelRequestBytes = 64 << 10

type handler struct {
	manager notifications.Manager
}

// RegisterEndpoints mounts the audit notification REST endpoints on router (under /api).
func RegisterEndpoints(router *mux.Router, mgr notifications.Manager) {
	h := &handler{manager: mgr}

	router.HandleFunc("/integrations/notifications/types", h.listEventTypes).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels", h.listChannels).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels", h.createChannel).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.getChannel).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.updateChannel).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.deleteChannel).Methods(http.MethodDelete, http.MethodOptions)
	router.HandleFunc("/integrations/notifications/channels/{channelId}/test", h.testChannel).Methods(http.MethodPost, http.MethodOptions)
}

func (h *handler) listEventTypes(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	types, err := h.manager.ListEventTypes(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, types)
}

func (h *handler) listChannels(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	channels, err := h.manager.ListChannels(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	responses := make([]*notifications.ChannelResponse, 0, len(channels))
	for _, ch := range channels {
		responses = append(responses, ch.ToAPIResponse())
	}
	util.WriteJSONObject(r.Context(), w, responses)
}

func (h *handler) createChannel(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxChannelRequestBytes)
	var req notifications.ChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	ch, err := req.ToChannel()
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}

	created, err := h.manager.CreateChannel(r.Context(), userAuth.AccountId, userAuth.UserId, ch)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, created.ToAPIResponse())
}

func (h *handler) getChannel(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	channelID, ok := channelIDFromRequest(w, r)
	if !ok {
		return
	}

	ch, err := h.manager.GetChannel(r.Context(), userAuth.AccountId, userAuth.UserId, channelID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, ch.ToAPIResponse())
}

func (h *handler) updateChannel(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	channelID, ok := channelIDFromRequest(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxChannelRequestBytes)
	var req notifications.ChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	ch, err := req.ToChannel()
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}
	ch.ID = channelID

	updated, err := h.manager.UpdateChannel(r.Context(), userAuth.AccountId, userAuth.UserId, ch)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, updated.ToAPIResponse())
}

func (h *handler) deleteChannel(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	channelID, ok := channelIDFromRequest(w, r)
	if !ok {
		return
	}

	if err := h.manager.DeleteChannel(r.Context(), userAuth.AccountId, userAuth.UserId, channelID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *handler) testChannel(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	channelID, ok := channelIDFromRequest(w, r)
	if !ok {
		return
	}

	if err := h.manager.TestChannel(r.Context(), userAuth.AccountId, userAuth.UserId, channelID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, map[string]string{"status": "ok"})
}

func channelIDFromRequest(w http.ResponseWriter, r *http.Request) (notifications.ChannelID, bool) {
	channelID := mux.Vars(r)["channelId"]
	if channelID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "notification channel ID is required"), w)
		return "", false
	}
	return notifications.ChannelID(channelID), true
}
