package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/scim"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
)

const maxSCIMBodyBytes = 1 << 20 // 1 MiB

type integrationContextKey struct{}

type scimHandler struct {
	manager scim.Manager
}

// RegisterEndpoints registers both the admin SCIM endpoints (behind standard
// JWT/PAT auth) and the inbound SCIM 2.0 endpoints (authenticated by
// per-integration SCIM bearer tokens).
func RegisterEndpoints(apiRouter *mux.Router, mgr scim.Manager) error {
	for _, pattern := range []string{
		"/api/scim/v2",
		"/api/scim/v2/*",
		"/api/scim/v2/*/*",
	} {
		if err := bypass.AddBypassPath(pattern); err != nil {
			return fmt.Errorf("register SCIM bypass path %s: %w", pattern, err)
		}
	}

	RegisterAdminEndpoints(apiRouter, mgr)
	RegisterSCIMProtocolEndpoints(apiRouter, mgr)
	return nil
}

// RegisterSCIMProtocolEndpoints mounts the RFC 7644 SCIM 2.0 endpoints under
// /scim/v2 on apiRouter, protected by per-integration SCIM bearer-token auth.
func RegisterSCIMProtocolEndpoints(apiRouter *mux.Router, mgr scim.Manager) {
	h := &scimHandler{manager: mgr}

	sub := apiRouter.PathPrefix("/scim/v2").Subrouter()
	sub.Use(h.authMiddleware)

	sub.HandleFunc("/ServiceProviderConfig", h.serviceProviderConfig).Methods(http.MethodGet)
	sub.HandleFunc("/ResourceTypes", h.resourceTypes).Methods(http.MethodGet)
	sub.HandleFunc("/ResourceTypes/{id}", h.resourceTypeByID).Methods(http.MethodGet)
	sub.HandleFunc("/Schemas", h.schemas).Methods(http.MethodGet)
	sub.HandleFunc("/Schemas/{id}", h.schemaByID).Methods(http.MethodGet)

	sub.HandleFunc("/Users", h.listUsers).Methods(http.MethodGet)
	sub.HandleFunc("/Users/", h.listUsers).Methods(http.MethodGet)
	sub.HandleFunc("/Users", h.createUser).Methods(http.MethodPost)
	sub.HandleFunc("/Users/", h.createUser).Methods(http.MethodPost)
	sub.HandleFunc("/Users/{id}", h.getUser).Methods(http.MethodGet)
	sub.HandleFunc("/Users/{id}", h.replaceUser).Methods(http.MethodPut)
	sub.HandleFunc("/Users/{id}", h.patchUser).Methods(http.MethodPatch)
	sub.HandleFunc("/Users/{id}", h.deleteUser).Methods(http.MethodDelete)

	sub.HandleFunc("/Groups", h.listGroups).Methods(http.MethodGet)
	sub.HandleFunc("/Groups/", h.listGroups).Methods(http.MethodGet)
	sub.HandleFunc("/Groups", h.createGroup).Methods(http.MethodPost)
	sub.HandleFunc("/Groups/", h.createGroup).Methods(http.MethodPost)
	sub.HandleFunc("/Groups/{id}", h.getGroup).Methods(http.MethodGet)
	sub.HandleFunc("/Groups/{id}", h.replaceGroup).Methods(http.MethodPut)
	sub.HandleFunc("/Groups/{id}", h.patchGroup).Methods(http.MethodPatch)
	sub.HandleFunc("/Groups/{id}", h.deleteGroup).Methods(http.MethodDelete)

	sub.NotFoundHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.authenticateRequest(w, r); !ok {
			return
		}
		scim.WriteError(w, http.StatusNotFound, "", "SCIM resource not found")
	})
	sub.MethodNotAllowedHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.authenticateRequest(w, r); !ok {
			return
		}
		scim.WriteError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	})
}

func (h *scimHandler) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		integration, ok := h.authenticateRequest(w, r)
		if !ok {
			return
		}
		ctx := context.WithValue(r.Context(), integrationContextKey{}, integration)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *scimHandler) authenticateRequest(w http.ResponseWriter, r *http.Request) (*scim.Integration, bool) {
	token, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		scim.WriteError(w, http.StatusUnauthorized, "", "missing or invalid Authorization bearer header")
		return nil, false
	}

	integration, err := h.manager.AuthenticateBearerToken(r.Context(), token)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, err)
		return nil, false
	}
	return integration, true
}

func integrationFromContext(ctx context.Context) (*scim.Integration, bool) {
	val, ok := ctx.Value(integrationContextKey{}).(*scim.Integration)
	return val, ok && val != nil
}

func (h *scimHandler) serviceProviderConfig(w http.ResponseWriter, r *http.Request) {
	scim.WriteJSON(w, http.StatusOK, scim.BuildServiceProviderConfig(scimBaseURL(r)))
}

func (h *scimHandler) resourceTypes(w http.ResponseWriter, r *http.Request) {
	types := scim.BuildResourceTypes(scimBaseURL(r))
	resources := make([]any, 0, len(types))
	for _, rt := range types {
		resources = append(resources, rt)
	}
	scim.WriteJSON(w, http.StatusOK, scim.ListResponse{
		Schemas:      []string{scim.SchemaListResponse},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

func (h *scimHandler) resourceTypeByID(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	for _, rt := range scim.BuildResourceTypes(scimBaseURL(r)) {
		if strings.EqualFold(rt.ID, id) {
			scim.WriteJSON(w, http.StatusOK, rt)
			return
		}
	}
	scim.WriteError(w, http.StatusNotFound, "", "resource type not found")
}

func (h *scimHandler) schemas(w http.ResponseWriter, r *http.Request) {
	schemas := scim.BuildSchemas(scimBaseURL(r))
	resources := make([]any, 0, len(schemas))
	for _, s := range schemas {
		resources = append(resources, s)
	}
	scim.WriteJSON(w, http.StatusOK, scim.ListResponse{
		Schemas:      []string{scim.SchemaListResponse},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

func (h *scimHandler) schemaByID(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	for _, s := range scim.BuildSchemas(scimBaseURL(r)) {
		if s.ID == id {
			scim.WriteJSON(w, http.StatusOK, s)
			return
		}
	}
	scim.WriteError(w, http.StatusNotFound, "", "schema not found")
}

func (h *scimHandler) listUsers(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	startIndex, count, err := parsePaginationParams(r)
	if err != nil {
		writeSCIMError(w, err)
		return
	}

	resp, err := h.manager.ListSCIMUsers(r.Context(), integration, r.URL.Query().Get("filter"), startIndex, count, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, resp)
}

func (h *scimHandler) getUser(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	user, err := h.manager.GetSCIMUser(r.Context(), integration, mux.Vars(r)["id"], scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, user)
}

func (h *scimHandler) createUser(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.User
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	created, err := h.manager.CreateSCIMUser(r.Context(), integration, &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	if created.Meta != nil && created.Meta.Location != "" {
		w.Header().Set("Location", created.Meta.Location)
	}
	scim.WriteJSON(w, http.StatusCreated, created)
}

func (h *scimHandler) replaceUser(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.User
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	updated, err := h.manager.ReplaceSCIMUser(r.Context(), integration, mux.Vars(r)["id"], &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, updated)
}

func (h *scimHandler) patchUser(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.PatchRequest
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	updated, err := h.manager.PatchSCIMUser(r.Context(), integration, mux.Vars(r)["id"], &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, updated)
}

func (h *scimHandler) deleteUser(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	if err := h.manager.DeleteSCIMUser(r.Context(), integration, mux.Vars(r)["id"]); err != nil {
		writeSCIMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *scimHandler) listGroups(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	startIndex, count, err := parsePaginationParams(r)
	if err != nil {
		writeSCIMError(w, err)
		return
	}

	resp, err := h.manager.ListSCIMGroups(r.Context(), integration, r.URL.Query().Get("filter"), startIndex, count, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, resp)
}

func (h *scimHandler) getGroup(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	group, err := h.manager.GetSCIMGroup(r.Context(), integration, mux.Vars(r)["id"], scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, group)
}

func (h *scimHandler) createGroup(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.Group
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	created, err := h.manager.CreateSCIMGroup(r.Context(), integration, &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	if created.Meta != nil && created.Meta.Location != "" {
		w.Header().Set("Location", created.Meta.Location)
	}
	scim.WriteJSON(w, http.StatusCreated, created)
}

func (h *scimHandler) replaceGroup(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.Group
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	updated, err := h.manager.ReplaceSCIMGroup(r.Context(), integration, mux.Vars(r)["id"], &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, updated)
}

func (h *scimHandler) patchGroup(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	var req scim.PatchRequest
	if err := decodeSCIMJSON(w, r, &req); err != nil {
		writeSCIMError(w, err)
		return
	}

	updated, err := h.manager.PatchSCIMGroup(r.Context(), integration, mux.Vars(r)["id"], &req, scimBaseURL(r))
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	scim.WriteJSON(w, http.StatusOK, updated)
}

func (h *scimHandler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	integration, ok := integrationFromContext(r.Context())
	if !ok {
		scim.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
		return
	}

	if err := h.manager.DeleteSCIMGroup(r.Context(), integration, mux.Vars(r)["id"]); err != nil {
		writeSCIMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func extractBearerToken(header string) (string, bool) {
	scheme, rest, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "bearer") {
		return "", false
	}
	token := strings.TrimSpace(rest)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func decodeSCIMJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidSyntax, "invalid SCIM JSON payload")
	}
	return nil
}

func parsePaginationParams(r *http.Request) (startIndex, count int, err error) {
	startIndex = 1
	count = scim.DefaultPageSize

	if raw := strings.TrimSpace(r.URL.Query().Get("startIndex")); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil {
			return 0, 0, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "startIndex must be an integer")
		}
		if v < 1 {
			v = 1
		}
		startIndex = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("count")); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil {
			return 0, 0, scim.NewProtocolError(http.StatusBadRequest, scim.ErrorTypeInvalidValue, "count must be an integer")
		}
		if v < 0 {
			v = 0
		}
		if v > scim.MaxPageSize {
			v = scim.MaxPageSize
		}
		count = v
	}
	return startIndex, count, nil
}

func scimBaseURL(r *http.Request) string {
	if r == nil || r.Host == "" {
		return "/api/scim/v2"
	}
	scheme := "http"
	firstProto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(firstProto), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/api/scim/v2"
}

func writeSCIMError(w http.ResponseWriter, err error) {
	var protoErr *scim.ProtocolError
	if errors.As(err, &protoErr) {
		scim.WriteError(w, protoErr.Status, protoErr.SCIMType, protoErr.Detail)
		return
	}
	scim.WriteError(w, http.StatusInternalServerError, "", "internal server error")
}
