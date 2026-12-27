package manager

import (
	"context"
	"errors"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/durationpb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtproto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

type managerImpl struct {
	repo               trafficflow.Repository
	store              store.Store
	permissionsManager permissions.Manager
	cfg                Config
	signer             *trafficflow.TokenSigner
	extraSettings      *extraSettingsManager
	enricher           *Enricher
	worker             *Worker
	grpcServer         *GRPCServer
	now                func() time.Time
}

// NewManager creates a traffic-flow manager with token signing, persistent flow settings,
// bounded async ingestion, periodic retention cleanup, and a gRPC FlowServiceServer.
// Call Close on shutdown before closing the underlying database.
func NewManager(
	repo trafficflow.Repository,
	st store.Store,
	permissionsManager permissions.Manager,
	geo geolocation.Geolocation,
	cfg Config,
) trafficflow.Manager {
	cfg = cfg.withDefaults()

	var signer *trafficflow.TokenSigner
	if cfg.SigningSecret != "" {
		var err error
		signer, err = trafficflow.NewTokenSigner(cfg.SigningSecret, cfg.TokenTTL)
		if err != nil {
			log.Warnf("initialize traffic flow token signer: %v", err)
		}
	} else {
		log.Warn("traffic flow token signing disabled: datastore encryption key is empty")
	}

	enricher := NewEnricher(st, geo, cfg.EnricherTTL)
	worker := NewWorker(repo, enricher, cfg)
	extraMgr := newExtraSettingsManager(repo, cfg.ReceiverURL)
	grpcSrv := NewGRPCServer(signer, repo, st, worker)

	return &managerImpl{
		repo:               repo,
		store:              st,
		permissionsManager: permissionsManager,
		cfg:                cfg,
		signer:             signer,
		extraSettings:      extraMgr,
		enricher:           enricher,
		worker:             worker,
		grpcServer:         grpcSrv,
		now:                time.Now,
	}
}

func (m *managerImpl) ExtraSettingsManager() extra_settings.Manager {
	return m.extraSettings
}

func (m *managerImpl) GRPCServer() flowproto.FlowServiceServer {
	return m.grpcServer
}

// TokenTTL returns the configured flow token validity duration for periodic peer refresh scheduling.
func (m *managerImpl) TokenTTL() time.Duration {
	return m.cfg.TokenTTL
}

// BuildFlowConfig constructs the wire FlowConfig advertised to a peer in NetbirdConfig.
// It always populates Interval because the NetBird client rejects a non-nil FlowConfig with a nil Interval.
// When flow logging is disabled, the peer is outside FlowGroups, the receiver URL is unset,
// or signing fails, it fails closed and returns Enabled=false with no credentials.
func (m *managerImpl) BuildFlowConfig(accountID, peerID string, peerGroups []string, extraSettings *types.ExtraSettings) *mgmtproto.FlowConfig {
	disabled := &mgmtproto.FlowConfig{
		Enabled:  false,
		Interval: durationpb.New(m.cfg.FlowInterval),
	}

	if extraSettings == nil || !extraSettings.FlowEnabled {
		return disabled
	}

	fs := trafficflow.FlowSettingsFromExtra(trafficflow.AccountID(accountID), extraSettings)
	if !fs.PeerEnabled(peerGroups) {
		return disabled
	}

	if m.cfg.ReceiverURL == "" {
		log.WithFields(log.Fields{"account_id": accountID, "peer_id": peerID}).
			Warn("traffic flow enabled but receiver URL is not configured; set NB_FLOW_RECEIVER_URL")
		return disabled
	}

	if m.signer == nil {
		log.WithFields(log.Fields{"account_id": accountID, "peer_id": peerID}).
			Warn("traffic flow enabled but token signer is not configured; failing closed")
		return disabled
	}

	payload, sig, err := m.signer.Sign(trafficflow.AccountID(accountID), trafficflow.PeerID(peerID), m.now())
	if err != nil {
		log.WithFields(log.Fields{"account_id": accountID, "peer_id": peerID}).
			Warnf("sign peer flow token: %v", err)
		return disabled
	}

	return &mgmtproto.FlowConfig{
		Url:                m.cfg.ReceiverURL,
		TokenPayload:       payload,
		TokenSignature:     sig,
		Interval:           durationpb.New(m.cfg.FlowInterval),
		Enabled:            true,
		Counters:           extraSettings.FlowPacketCounterEnabled,
		ExitNodeCollection: extraSettings.FlowENCollectionEnabled,
		DnsCollection:      extraSettings.FlowDnsCollectionEnabled,
	}
}

func (m *managerImpl) ListTrafficEvents(ctx context.Context, accountID, userID string, filter trafficflow.TrafficEventFilter) ([]*trafficflow.TrafficEvent, int64, error) {
	ctx, err := m.validateReadPermission(ctx, accountID, userID)
	if err != nil {
		return nil, 0, err
	}

	return m.repo.ListByAccount(ctx, trafficflow.AccountID(accountID), filter)
}

func (m *managerImpl) AddEventHook(hook trafficflow.EventHook) {
	if m.worker != nil {
		m.worker.AddEventHook(hook)
	}
}

func (m *managerImpl) SetOnFlowSettingsChanged(fn func(ctx context.Context, accountID string)) {
	m.extraSettings.SetOnChanged(fn)
}

func (m *managerImpl) SetOnEmailMappingChanged(fn func(accountID string)) {
	m.extraSettings.SetOnEmailMappingChanged(fn)
}

func (m *managerImpl) NotifyFlowGroupMembershipChanged(ctx context.Context, accountID, groupID string) {
	m.extraSettings.NotifyFlowGroupMembershipChanged(ctx, accountID, groupID)
}

func (m *managerImpl) DeleteAccountData(ctx context.Context, accountID string) error {
	aid := trafficflow.AccountID(accountID)
	if m.enricher != nil {
		m.enricher.InvalidateAccount(aid)
	}
	errSettings := m.repo.DeleteFlowSettingsByAccount(ctx, aid)
	errEvents := m.repo.DeleteEventsByAccount(ctx, aid)
	return errors.Join(errSettings, errEvents)
}

// InvalidateAccountCache evicts cached enrichment metadata for accountID.
func (m *managerImpl) InvalidateAccountCache(accountID string) {
	if m.enricher != nil {
		m.enricher.InvalidateAccount(trafficflow.AccountID(accountID))
	}
}

// CleanupExpiredEvents deletes traffic events older than the configured retention period.
func (m *managerImpl) CleanupExpiredEvents(ctx context.Context) error {
	if m.worker == nil {
		return nil
	}
	_, err := m.worker.CleanupOnce(ctx)
	return err
}

// RetentionConfig returns the configured retention days and cleanup interval.
func (m *managerImpl) RetentionConfig() (int, time.Duration) {
	return m.cfg.RetentionDays, m.cfg.CleanupInterval
}

func (m *managerImpl) Close() {
	if m.worker != nil {
		m.worker.Stop()
	}
}

func (m *managerImpl) validateReadPermission(ctx context.Context, accountID, userID string) (context.Context, error) {
	if m.permissionsManager == nil {
		return ctx, status.NewPermissionDeniedError()
	}
	allowed, ctx, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.TrafficEvents, operations.Read)
	if err != nil {
		return ctx, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return ctx, status.NewPermissionDeniedError()
	}
	return ctx, nil
}
