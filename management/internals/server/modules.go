package server

import (
	"context"
	"os"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/ha/fanout"
	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork"
	"github.com/netbirdio/netbird/management/internals/modules/edr"
	edrmanager "github.com/netbirdio/netbird/management/internals/modules/edr/manager"
	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	eventstreamingmanager "github.com/netbirdio/netbird/management/internals/modules/eventstreaming/manager"
	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	exitnodesmanager "github.com/netbirdio/netbird/management/internals/modules/exitnodes/manager"
	"github.com/netbirdio/netbird/management/internals/modules/notifications"
	notificationsmanager "github.com/netbirdio/netbird/management/internals/modules/notifications/manager"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/domain/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbreverseproxy "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service/manager"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	trafficflowmanager "github.com/netbirdio/netbird/management/internals/modules/trafficflow/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones"
	zonesManager "github.com/netbirdio/netbird/management/internals/modules/zones/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones/records"
	recordsManager "github.com/netbirdio/netbird/management/internals/modules/zones/records/manager"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/networks"
	"github.com/netbirdio/netbird/management/server/networks/resources"
	"github.com/netbirdio/netbird/management/server/networks/routers"
	"github.com/netbirdio/netbird/management/server/types"

	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/users"
)

const (
	geolocationDisabledKey = "NB_DISABLE_GEOLOCATION"
)

func (s *BaseServer) GeoLocationManager() geolocation.Geolocation {
	if os.Getenv(geolocationDisabledKey) == "true" {
		log.Info("geolocation service is disabled, skipping initialization")
		return nil
	}

	return Create(s, func() geolocation.Geolocation {
		geo, err := geolocation.NewGeolocation(context.Background(), s.Config.Datadir, !s.disableGeoliteUpdate)
		if err != nil {
			log.Fatalf("could not initialize geolocation service: %v", err)
		}

		log.Infof("geolocation service has been initialized from %s", s.Config.Datadir)

		return geo
	})
}

func (s *BaseServer) PermissionsManager() permissions.Manager {
	return Create(s, func() permissions.Manager {
		return permissions.NewManager(s.Store())
	})
}

func (s *BaseServer) UsersManager() users.Manager {
	return Create(s, func() users.Manager {
		return users.NewManager(s.Store())
	})
}

func (s *BaseServer) SettingsManager() settings.Manager {
	return Create(s, func() settings.Manager {
		extraSettingsManager := s.TrafficFlowManager().ExtraSettingsManager()

		idpConfig := settings.IdpConfig{}
		if s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled {
			idpConfig.EmbeddedIdpEnabled = true
			idpConfig.LocalAuthDisabled = s.Config.EmbeddedIdP.LocalAuthDisabled
		}

		return settings.NewManager(s.Store(), s.UsersManager(), extraSettingsManager, s.PermissionsManager(), idpConfig)
	})
}

func (s *BaseServer) PeersManager() peers.Manager {
	return Create(s, func() peers.Manager {
		manager := peers.NewManager(s.Store(), s.PermissionsManager(), s.PeerLiveness())
		s.AfterInit(func(s *BaseServer) {
			manager.SetNetworkMapController(s.NetworkMapController())
			manager.SetIntegratedPeerValidator(s.IntegratedValidator())
			manager.SetAccountManager(s.AccountManager())
		})
		return manager
	})
}

func (s *BaseServer) AccountManager() account.Manager {
	return Create(s, func() account.Manager {
		accountManager, err := server.BuildManager(context.Background(), s.Config, s.Store(), s.NetworkMapController(), s.JobManager(), s.IdpManager(), s.mgmtSingleAccModeDomain, s.EventStore(), s.GeoLocationManager(), s.userDeleteFromIDPEnabled, s.IntegratedValidator(), s.Metrics(), s.SettingsManager(), s.PermissionsManager(), s.Config.DisableDefaultPolicy, s.CacheStore(), s.PeerLiveness())
		if err != nil {
			log.Fatalf("failed to create account service: %v", err)
		}
		s.configureHAAccountSchedulers(accountManager)

		s.AfterInit(func(s *BaseServer) {
			accountManager.SetServiceManager(s.ServiceManager())
			accountManager.AddAccountDeletionHook(s.AgentNetworkManager().RemoveAccountGateway)
			scimMgr := s.SCIMManager()
			idpPullMgr := s.IdpPullManager()
			scimMgr.SetExternalActiveCheck(idpPullMgr.HasActiveIntegration)
			idpPullMgr.SetExternalActiveCheck(scimMgr.HasActiveIntegration)
			accountManager.AddAccountDeletionHook(scimMgr.OnAccountDeleted)
			accountManager.AddAccountDeletionHook(idpPullMgr.OnAccountDeleted)
			accountManager.AddAccountDeletionHook(s.EventStreamingManager().DeleteAccountIntegrations)

			tfMgr := s.TrafficFlowManager()
			emailMappingResolver := newEmailMappingResolver(tfMgr.ExtraSettingsManager())
			tfMgr.SetOnEmailMappingChanged(emailMappingResolver.Invalidate)
			accountManager.AddEventHook(forwardAuditEventToStreaming(s.EventStreamingDispatcher(), s.Store(), emailMappingResolver))

			notifMgr := s.NotificationsManager()
			accountManager.AddEventHook(notifMgr.NotifyEvent)
			accountManager.AddRoutingPeerDisconnectedHook(notifMgr.NotifyEvent)
			idpPullMgr.SetTokenExpiredNotifier(notifMgr.NotifyEvent)
			accountManager.AddAccountDeletionHook(notifMgr.DeleteAccountChannels)

			edrMgr := s.edrManagerImpl()
			edrMgr.SetAccountManager(accountManager)
			edrMgr.SetTokenExpiredNotifier(notifMgr.NotifyEvent)
			if iv, ok := s.IntegratedValidator().(*validator.IntegratedValidatorImpl); ok {
				iv.SetEDRValidator(edrMgr)
				edrMgr.SetPeerValidationChangeNotifier(iv.NotifyPeerValidationChanged)
				edrMgr.SetPeerInvalidationNotifier(iv.NotifyPeersInvalidated)
			}
			accountManager.AddAccountDeletionHook(edrMgr.DeleteAccountData)

			tfMgr.AddEventHook(forwardTrafficEventToStreaming(s.EventStreamingDispatcher(), emailMappingResolver))
			accountManager.AddAccountDeletionHook(tfMgr.DeleteAccountData)
			if secretsMgr, ok := s.SecretsManager().(*nbgrpc.TimeBasedAuthSecretsManager); ok {
				if coord := s.HAFanoutCoordinator(); coord != nil {
					coord.RegisterFlowConfigUpdater(func(pushCtx context.Context, accountID fanout.AccountID) {
						secretsMgr.PushFlowConfig(pushCtx, string(accountID))
					})
					tfMgr.SetOnFlowSettingsChanged(func(pushCtx context.Context, accountID string) {
						secretsMgr.PushFlowConfig(pushCtx, accountID)
						coord.PublishFlowConfigUpdated(pushCtx, fanout.AccountID(accountID))
					})
				} else {
					tfMgr.SetOnFlowSettingsChanged(secretsMgr.PushFlowConfig)
				}
				accountManager.AddGroupMembershipHook(tfMgr.NotifyFlowGroupMembershipChanged)
			}
		})

		return accountManager
	})
}

func isMFAEnabledForAccount(accounts []*types.Account) bool {
	if len(accounts) != 1 {
		return false
	}

	settings := accounts[0].Settings
	return settings != nil && settings.LocalMfaEnabled
}

func (s *BaseServer) IdpManager() idp.Manager {
	return Create(s, func() idp.Manager {
		// Use embedded IdP service if embedded Dex is configured and enabled.
		// Legacy IdpManager won't be used anymore even if configured.
		embeddedEnabled := s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled
		if embeddedEnabled {
			var embeddedMgr *idp.EmbeddedIdPManager
			err := s.withHAAuthStoreLock(context.Background(), func(lockCtx context.Context) error {
				var createErr error
				embeddedMgr, createErr = idp.NewEmbeddedIdPManager(lockCtx, s.Config.EmbeddedIdP, s.Metrics())
				return createErr
			})
			if err != nil {
				log.Fatalf("failed to create embedded IDP service: %v", err)
			}

			if val := isMFAEnabledForAccount(s.Store().GetAllAccounts(context.Background())); val {
				if err := embeddedMgr.SetMFAEnabled(context.Background(), val); err != nil {
					log.Errorf("failed to set MFA enabled on embedded IDP: %v", err)
				}
			}

			return embeddedMgr
		}

		// Fall back to external IdP service
		if s.Config.IdpManagerConfig != nil {
			idpManager, err := idp.NewManager(context.Background(), *s.Config.IdpManagerConfig, s.Metrics())
			if err != nil {
				log.Fatalf("failed to create IDP service: %v", err)
			}

			return idpManager
		}

		return nil
	})
}

// OAuthConfigProvider is only relevant when we have an embedded IdP service. Otherwise must be nil
func (s *BaseServer) OAuthConfigProvider() idp.OAuthConfigProvider {
	if s.Config.EmbeddedIdP == nil || !s.Config.EmbeddedIdP.Enabled {
		return nil
	}

	idpManager := s.IdpManager()
	if idpManager == nil {
		return nil
	}

	// Reuse the EmbeddedIdPManager instance from IdpManager
	// EmbeddedIdPManager implements both idp.Manager and idp.OAuthConfigProvider
	if provider, ok := idpManager.(idp.OAuthConfigProvider); ok {
		return provider
	}
	return nil
}

func (s *BaseServer) GroupsManager() groups.Manager {
	return Create(s, func() groups.Manager {
		return groups.NewManager(s.Store(), s.PermissionsManager(), s.AccountManager())
	})
}

func (s *BaseServer) ResourcesManager() resources.Manager {
	return Create(s, func() resources.Manager {
		return resources.NewManager(s.Store(), s.PermissionsManager(), s.GroupsManager(), s.AccountManager(), s.ServiceManager())
	})
}

func (s *BaseServer) RoutesManager() routers.Manager {
	return Create(s, func() routers.Manager {
		return routers.NewManager(s.Store(), s.PermissionsManager(), s.AccountManager())
	})
}

func (s *BaseServer) NetworksManager() networks.Manager {
	return Create(s, func() networks.Manager {
		return networks.NewManager(s.Store(), s.PermissionsManager(), s.ResourcesManager(), s.RoutesManager(), s.AccountManager())
	})
}

func (s *BaseServer) AgentNetworkManager() agentnetwork.Manager {
	return Create(s, func() agentnetwork.Manager {
		mgr := agentnetwork.NewManager(
			s.Store(),
			s.PermissionsManager(),
			s.AccountManager(),
			s.ServiceProxyController(),
		)
		if !s.isHAEnabled() {
			// Sweep expired agent-network access logs per account retention,
			// reusing the reverse-proxy cleanup interval config.
			mgr.StartAccessLogCleanup(
				context.Background(),
				s.Config.ReverseProxy.AccessLogCleanupIntervalHours,
			)
		}
		return mgr
	})
}

func (s *BaseServer) ZonesManager() zones.Manager {
	return Create(s, func() zones.Manager {
		return zonesManager.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager(), s.DNSDomain())
	})
}

func (s *BaseServer) ExitNodesManager() exitnodes.Manager {
	return Create(s, func() exitnodes.Manager {
		return exitnodesmanager.NewManager(exitnodesmanager.NewRepository(s.DBConn()), s.DBConn(), s.Store(), s.AccountManager(), s.PermissionsManager())
	})
}

// EventStreamingRepository returns the encrypted SQL repository for event streaming integrations.
func (s *BaseServer) EventStreamingRepository() eventstreaming.Repository {
	return Create(s, func() eventstreaming.Repository {
		// Ensure core store migrations have run before queries hit event_streaming_integrations.
		_ = s.Store()
		return eventstreaming.NewRepository(s.DBConn(), s.FieldEncrypt())
	})
}

// EventStreamingDispatcher returns the bounded async dispatcher that delivers saved audit events.
func (s *BaseServer) EventStreamingDispatcher() *eventstreaming.Dispatcher {
	return Create(s, func() *eventstreaming.Dispatcher {
		dispatcher := eventstreaming.NewDispatcher(s.EventStreamingRepository(), eventstreaming.DispatcherOptions{
			Meter:             s.Metrics().GetMeter(),
			ValidationOptions: eventstreaming.DefaultValidationOptions(),
		})
		s.eventStreamingStop = dispatcher.Stop
		s.OnStop(dispatcher.Stop)
		return dispatcher
	})
}

// EventStreamingManager returns the permission-checked manager for event streaming integrations.
func (s *BaseServer) EventStreamingManager() eventstreaming.Manager {
	return Create(s, func() eventstreaming.Manager {
		mgr := eventstreamingmanager.NewManager(
			s.EventStreamingRepository(),
			s.EventStreamingDispatcher(),
			s.AccountManager(),
			s.PermissionsManager(),
			eventstreaming.DefaultValidationOptions(),
		)
		if s.isHAEnabled() {
			mgr.SetOnIntegrationChanged(func(ctx context.Context, accountID string) {
				if coord := s.HAFanoutCoordinator(); coord != nil {
					coord.PublishCacheInvalidated(ctx, fanout.AccountID(accountID), "event_streaming", "update")
				}
			})
		}
		return mgr
	})
}

func (s *BaseServer) RecordsManager() records.Manager {
	return Create(s, func() records.Manager {
		return recordsManager.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager())
	})
}

func (s *BaseServer) ServiceManager() service.Manager {
	return Create(s, func() service.Manager {
		return nbreverseproxy.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager(), s.ServiceProxyController(), s.ProxyManager(), s.ReverseProxyDomainManager())
	})
}

func (s *BaseServer) ProxyManager() proxy.Manager {
	return Create(s, func() proxy.Manager {
		manager, err := proxymanager.NewManager(s.Store(), s.Metrics().GetMeter())
		if err != nil {
			log.Fatalf("failed to create proxy manager: %v", err)
		}
		return manager
	})
}

func (s *BaseServer) ReverseProxyDomainManager() *manager.Manager {
	return Create(s, func() *manager.Manager {
		m := manager.NewManager(s.Store(), s.ProxyManager(), s.PermissionsManager(), s.AccountManager())
		return &m
	})
}

// NotificationsManager returns the audit notifications manager backed by the shared DB connection.
func (s *BaseServer) NotificationsManager() notifications.Manager {
	return Create(s, func() notifications.Manager {
		repo := notificationsmanager.NewRepository(s.DBConn(), s.FieldEncrypt())
		cfg := notificationsmanager.ConfigFromEnv(s.Config.SMTP)
		mgr := notificationsmanager.NewManager(repo, s.PermissionsManager(), s.AccountManager(), cfg)
		s.notificationsStop = mgr.Close
		s.OnStop(mgr.Close)
		return mgr
	})
}

// EDRManager returns the EDR and MDM integrations manager backed by the shared DB connection.
func (s *BaseServer) EDRManager() edr.Manager {
	return s.edrManagerImpl()
}

func (s *BaseServer) edrManagerImpl() *edrmanager.Impl {
	return Create(s, func() *edrmanager.Impl {
		repo := edrmanager.NewRepository(s.DBConn(), s.FieldEncrypt())
		mgr := edrmanager.NewManagerWithSchedulerEnabled(repo, s.Store(), s.PermissionsManager(), !s.isHAEnabled())
		s.edrStop = mgr.Stop
		s.OnStop(mgr.Stop)
		return mgr
	})
}

// TrafficFlowManager returns the traffic-flow logging and gRPC receiver manager.
// Flow settings stay on the shared DBConn while SQLite deployments store high-volume
// network_traffic_events on a dedicated WAL-mode SQLite connection closed after mgr.Close().
func (s *BaseServer) TrafficFlowManager() trafficflow.Manager {
	return Create(s, func() trafficflow.Manager {
		mainConn := s.DBConn()
		eventsConn := s.TrafficFlowDBConn()
		repo := trafficflowmanager.NewSplitRepository(mainConn, eventsConn)
		cfg := trafficflowmanager.ConfigFromEnv(s.Config, s.mgmtPort)
		cfg.DisableRetentionLoop = s.isHAEnabled()
		mgr := trafficflowmanager.NewManager(repo, s.Store(), s.PermissionsManager(), s.GeoLocationManager(), cfg)
		restore := nbgrpc.SetFlowConfigProvider(mgr)
		var stopOnce sync.Once
		stop := func() {
			stopOnce.Do(func() {
				restore()
				mgr.Close()
				if eventsConn != mainConn {
					if err := eventsConn.Close(); err != nil {
						log.Debugf("close traffic flow events database connection: %v", err)
					}
				}
			})
		}
		s.trafficFlowStop = stop
		s.OnStop(stop)
		return mgr
	})
}
