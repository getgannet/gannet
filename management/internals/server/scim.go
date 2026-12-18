package server

import (
	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/scim"
	scimmanager "github.com/netbirdio/netbird/management/internals/modules/scim/manager"
)

// SCIMManager returns the SCIM integration and provisioning manager singleton.
func (s *BaseServer) SCIMManager() scim.Manager {
	return Create(s, func() scim.Manager {
		return scimmanager.NewManager(
			scimmanager.NewRepository(s.DBConn()),
			s.DBConn(),
			s.Store(),
			s.AccountManager(),
			s.PermissionsManager(),
		)
	})
}

func (s *BaseServer) registerSCIMEndpoints(apiRouter *mux.Router) error {
	return scimmanager.RegisterEndpoints(apiRouter, s.SCIMManager())
}
