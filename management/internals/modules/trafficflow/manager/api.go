package manager

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

type apiHandler struct {
	manager trafficflow.Manager
}

// RegisterEndpoints mounts the network traffic event REST endpoints on router (under /api).
func RegisterEndpoints(router *mux.Router, mgr trafficflow.Manager) {
	h := &apiHandler{manager: mgr}
	router.HandleFunc("/events/network-traffic", h.listTrafficEvents).Methods(http.MethodGet, http.MethodOptions)
}

func (h *apiHandler) listTrafficEvents(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	filter, err := trafficflow.ParseFilterFromRequest(r)
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.BadRequest, "%s", err.Error()), w)
		return
	}

	events, totalRecords, err := h.manager.ListTrafficEvents(r.Context(), userAuth.AccountId, userAuth.UserId, filter)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	data := make([]api.NetworkTrafficEvent, 0, len(events))
	for _, ev := range events {
		data = append(data, ev.ToAPIResponse())
	}

	resp := &api.NetworkTrafficEventsResponse{
		Data:         data,
		Page:         filter.Page,
		PageSize:     filter.PageSize,
		TotalRecords: int(totalRecords),
		TotalPages:   totalPageCount(totalRecords, filter.PageSize),
	}

	util.WriteJSONObject(r.Context(), w, resp)
}

func totalPageCount(totalRecords int64, pageSize int) int {
	if pageSize <= 0 || totalRecords <= 0 {
		return 0
	}
	return int((totalRecords + int64(pageSize) - 1) / int64(pageSize))
}
