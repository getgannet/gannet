package server

import (
	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/idppull"
	idppullmanager "github.com/netbirdio/netbird/management/internals/modules/idppull/manager"
)

// IdpPullManager returns the Google Workspace and Entra ID pull sync manager singleton.
func (s *BaseServer) IdpPullManager() idppull.Manager {
	return Create(s, func() idppull.Manager {
		// Ensure core store migrations have run before scheduler queries hit idp_pull_* tables.
		_ = s.Store()
		mgr := idppullmanager.NewManager(
			idppullmanager.NewRepository(s.DBConn(), s.FieldEncrypt()),
			s.DBConn(),
			s.Store(),
			s.AccountManager(),
			s.PermissionsManager(),
			idppullmanager.Options{},
		)
		if !s.isHAEnabled() {
			mgr.Start()
		}
		s.idpPullStop = mgr.Stop
		s.OnStop(mgr.Stop)
		return mgr
	})
}

func (s *BaseServer) registerIdpPullEndpoints(apiRouter *mux.Router) {
	idppullmanager.RegisterEndpoints(apiRouter, s.IdpPullManager())
}
