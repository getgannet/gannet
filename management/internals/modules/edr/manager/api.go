package manager

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const maxEDRRequestBytes = 64 << 10

type handler struct {
	manager edr.Manager
}

// RegisterEndpoints mounts the EDR integration and peer compliance bypass endpoints on router (under /api).
func RegisterEndpoints(router *mux.Router, mgr edr.Manager) {
	h := &handler{manager: mgr}

	// Vendor CRUD routes.
	router.HandleFunc("/integrations/edr/falcon", h.getFalcon).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/edr/falcon", h.createFalcon).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/edr/falcon", h.updateFalcon).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/edr/falcon", h.deleteVendor(edr.VendorFalcon)).Methods(http.MethodDelete, http.MethodOptions)

	router.HandleFunc("/integrations/edr/intune", h.getIntune).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/edr/intune", h.createIntune).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/edr/intune", h.updateIntune).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/edr/intune", h.deleteVendor(edr.VendorIntune)).Methods(http.MethodDelete, http.MethodOptions)

	router.HandleFunc("/integrations/edr/sentinelone", h.getSentinelOne).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/edr/sentinelone", h.createSentinelOne).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/edr/sentinelone", h.updateSentinelOne).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/edr/sentinelone", h.deleteVendor(edr.VendorSentinelOne)).Methods(http.MethodDelete, http.MethodOptions)

	router.HandleFunc("/integrations/edr/huntress", h.getHuntress).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/edr/huntress", h.createHuntress).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/edr/huntress", h.updateHuntress).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/edr/huntress", h.deleteVendor(edr.VendorHuntress)).Methods(http.MethodDelete, http.MethodOptions)

	router.HandleFunc("/integrations/edr/fleetdm", h.getFleetDM).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/integrations/edr/fleetdm", h.createFleetDM).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/integrations/edr/fleetdm", h.updateFleetDM).Methods(http.MethodPut, http.MethodOptions)
	router.HandleFunc("/integrations/edr/fleetdm", h.deleteVendor(edr.VendorFleetDM)).Methods(http.MethodDelete, http.MethodOptions)

	// Peer compliance bypass routes (register static path before parameterized path).
	router.HandleFunc("/peers/edr/bypassed", h.listBypassedPeers).Methods(http.MethodGet, http.MethodOptions)
	router.HandleFunc("/peers/{peerId}/edr/bypass", h.bypassPeerCompliance).Methods(http.MethodPost, http.MethodOptions)
	router.HandleFunc("/peers/{peerId}/edr/bypass", h.revokePeerBypass).Methods(http.MethodDelete, http.MethodOptions)
}

func (h *handler) getFalcon(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	integ, groups, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, edr.VendorFalcon)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFalconResponse(groups))
}

func (h *handler) createFalcon(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRFalconRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, falconRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFalconResponse(groups))
}

func (h *handler) updateFalcon(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRFalconRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, falconRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFalconResponse(groups))
}

func (h *handler) getIntune(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	integ, groups, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, edr.VendorIntune)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToIntuneResponse(groups))
}

func (h *handler) createIntune(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRIntuneRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, intuneRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToIntuneResponse(groups))
}

func (h *handler) updateIntune(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRIntuneRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, intuneRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToIntuneResponse(groups))
}

func (h *handler) getSentinelOne(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	integ, groups, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, edr.VendorSentinelOne)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToSentinelOneResponse(groups))
}

func (h *handler) createSentinelOne(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRSentinelOneRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, sentinelOneRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToSentinelOneResponse(groups))
}

func (h *handler) updateSentinelOne(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRSentinelOneRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, sentinelOneRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToSentinelOneResponse(groups))
}

func (h *handler) getHuntress(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	integ, groups, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, edr.VendorHuntress)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToHuntressResponse(groups))
}

func (h *handler) createHuntress(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRHuntressRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, huntressRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToHuntressResponse(groups))
}

func (h *handler) updateHuntress(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRHuntressRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, huntressRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToHuntressResponse(groups))
}

func (h *handler) getFleetDM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	integ, groups, err := h.manager.GetIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, edr.VendorFleetDM)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFleetDMResponse(groups))
}

func (h *handler) createFleetDM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRFleetDMRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.CreateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, fleetDMRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFleetDMResponse(groups))
}

func (h *handler) updateFleetDM(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.EDRFleetDMRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	integ, groups, err := h.manager.UpdateIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, fleetDMRequestToIntegration(req))
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, integ.ToFleetDMResponse(groups))
}

func (h *handler) deleteVendor(vendor edr.Vendor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		if err := h.manager.DeleteIntegration(r.Context(), userAuth.AccountId, userAuth.UserId, vendor); err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
	}
}

func (h *handler) listBypassedPeers(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	bypasses, err := h.manager.ListBypassedPeers(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	resp := make([]api.BypassResponse, 0, len(bypasses))
	for _, b := range bypasses {
		resp = append(resp, api.BypassResponse{PeerId: string(b.PeerID)})
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *handler) bypassPeerCompliance(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	peerID := mux.Vars(r)["peerId"]
	if peerID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "peer ID is required"), w)
		return
	}
	bypass, err := h.manager.BypassPeerCompliance(r.Context(), userAuth.AccountId, userAuth.UserId, peerID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, api.BypassResponse{PeerId: string(bypass.PeerID)})
}

func (h *handler) revokePeerBypass(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	peerID := mux.Vars(r)["peerId"]
	if peerID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "peer ID is required"), w)
		return
	}
	if err := h.manager.RevokePeerBypass(r.Context(), userAuth.AccountId, userAuth.UserId, peerID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxEDRRequestBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return false
	}
	return true
}

func derefBool(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func derefInt(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}

func falconRequestToIntegration(req api.EDRFalconRequest) *edr.Integration {
	return &edr.Integration{
		Vendor:             edr.VendorFalcon,
		Enabled:            derefBool(req.Enabled, true),
		Groups:             toGroupIDs(req.Groups),
		CloudID:            req.CloudId,
		ZtaScoreThreshold:  req.ZtaScoreThreshold,
		LastSyncedInterval: req.LastSyncedInterval,
		SyncInterval:       derefInt(req.SyncInterval, 0),
		StaleGraceMinutes:  derefInt(req.StaleGraceMinutes, 0),
		StaleGraceNewPeers: derefBool(req.StaleGraceNewPeers, false),
		Credentials: &edr.Credentials{
			ClientID: req.ClientId,
			Secret:   req.Secret,
		},
	}
}

func intuneRequestToIntegration(req api.EDRIntuneRequest) *edr.Integration {
	return &edr.Integration{
		Vendor:             edr.VendorIntune,
		Enabled:            derefBool(req.Enabled, true),
		Groups:             toGroupIDs(req.Groups),
		ClientID:           req.ClientId,
		TenantID:           req.TenantId,
		LastSyncedInterval: req.LastSyncedInterval,
		SyncInterval:       derefInt(req.SyncInterval, 0),
		StaleGraceMinutes:  derefInt(req.StaleGraceMinutes, 0),
		StaleGraceNewPeers: derefBool(req.StaleGraceNewPeers, false),
		Credentials: &edr.Credentials{
			Secret: req.Secret,
		},
	}
}

func sentinelOneRequestToIntegration(req api.EDRSentinelOneRequest) *edr.Integration {
	attrs := req.MatchAttributes
	return &edr.Integration{
		Vendor:             edr.VendorSentinelOne,
		Enabled:            derefBool(req.Enabled, true),
		Groups:             toGroupIDs(req.Groups),
		APIURL:             req.ApiUrl,
		LastSyncedInterval: req.LastSyncedInterval,
		SyncInterval:       derefInt(req.SyncInterval, 0),
		StaleGraceMinutes:  derefInt(req.StaleGraceMinutes, 0),
		StaleGraceNewPeers: derefBool(req.StaleGraceNewPeers, false),
		MatchAttributes: &edr.MatchAttributes{
			SentinelOne: &attrs,
		},
		Credentials: &edr.Credentials{
			APIToken: req.ApiToken,
		},
	}
}

func huntressRequestToIntegration(req api.EDRHuntressRequest) *edr.Integration {
	attrs := req.MatchAttributes
	return &edr.Integration{
		Vendor:             edr.VendorHuntress,
		Enabled:            derefBool(req.Enabled, true),
		Groups:             toGroupIDs(req.Groups),
		LastSyncedInterval: req.LastSyncedInterval,
		SyncInterval:       derefInt(req.SyncInterval, 0),
		StaleGraceMinutes:  derefInt(req.StaleGraceMinutes, 0),
		StaleGraceNewPeers: derefBool(req.StaleGraceNewPeers, false),
		MatchAttributes: &edr.MatchAttributes{
			Huntress: &attrs,
		},
		Credentials: &edr.Credentials{
			APIKey:    req.ApiKey,
			APISecret: req.ApiSecret,
		},
	}
}

func fleetDMRequestToIntegration(req api.EDRFleetDMRequest) *edr.Integration {
	attrs := req.MatchAttributes
	return &edr.Integration{
		Vendor:             edr.VendorFleetDM,
		Enabled:            derefBool(req.Enabled, true),
		Groups:             toGroupIDs(req.Groups),
		APIURL:             req.ApiUrl,
		LastSyncedInterval: req.LastSyncedInterval,
		SyncInterval:       derefInt(req.SyncInterval, 0),
		StaleGraceMinutes:  derefInt(req.StaleGraceMinutes, 0),
		StaleGraceNewPeers: derefBool(req.StaleGraceNewPeers, false),
		MatchAttributes: &edr.MatchAttributes{
			FleetDM: &attrs,
		},
		Credentials: &edr.Credentials{
			APIToken: req.ApiToken,
		},
	}
}
