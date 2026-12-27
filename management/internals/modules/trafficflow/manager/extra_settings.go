package manager

import (
	"context"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/types"
)

const flowSettingsChangePushTimeout = 30 * time.Second

type extraSettingsManager struct {
	repo        trafficflow.Repository
	receiverURL string

	mu                    sync.RWMutex
	onChanged             func(ctx context.Context, accountID string)
	onEmailMappingChanged func(accountID string)
}

var _ extra_settings.Manager = (*extraSettingsManager)(nil)

func newExtraSettingsManager(repo trafficflow.Repository, receiverURL string) *extraSettingsManager {
	return &extraSettingsManager{
		repo:        repo,
		receiverURL: receiverURL,
	}
}

func (m *extraSettingsManager) SetOnChanged(fn func(ctx context.Context, accountID string)) {
	m.mu.Lock()
	m.onChanged = fn
	m.mu.Unlock()
}

// SetOnEmailMappingChanged registers a callback invoked whenever an account's
// user_email_mapping_enabled setting changes.
func (m *extraSettingsManager) SetOnEmailMappingChanged(fn func(accountID string)) {
	m.mu.Lock()
	m.onEmailMappingChanged = fn
	m.mu.Unlock()
}

// GetExtraSettings loads the persisted traffic-flow settings for accountID.
func (m *extraSettingsManager) GetExtraSettings(ctx context.Context, accountID string) (*types.ExtraSettings, error) {
	fs, err := m.repo.GetFlowSettings(ctx, trafficflow.AccountID(accountID))
	if err != nil {
		return nil, err
	}
	return fs.ToExtraSettings(), nil
}

// UpdateExtraSettings persists flow settings for accountID and reports whether any flow
// setting changed so callers can fan out peer updates.
// FlowENCollectionEnabled and FlowDnsCollectionEnabled are not yet exposed in the OpenAPI
// AccountExtraSettings schema, so existing true values are preserved when omitted as false.
func (m *extraSettingsManager) UpdateExtraSettings(ctx context.Context, accountID, _ string, extraSettings *types.ExtraSettings) (bool, error) {
	aid := trafficflow.AccountID(accountID)
	existing, err := m.repo.GetFlowSettings(ctx, aid)
	if err != nil {
		return false, err
	}

	next := trafficflow.FlowSettingsFromExtra(aid, extraSettings)
	if !next.ExitNodeCollection && existing.ExitNodeCollection {
		next.ExitNodeCollection = true
	}
	if !next.DNSCollection && existing.DNSCollection {
		next.DNSCollection = true
	}
	if !next.UserEmailMapping && (extraSettings == nil || !extraSettings.UserEmailMappingSet) {
		next.UserEmailMapping = existing.UserEmailMapping
	}

	flowChanged := !trafficflow.FlowSettingsEqual(existing, next)
	emailMappingChanged := existing.UserEmailMapping != next.UserEmailMapping

	if !flowChanged && !emailMappingChanged {
		return false, nil
	}

	if err := m.repo.SaveFlowSettings(ctx, next); err != nil {
		return false, err
	}

	if emailMappingChanged {
		m.mu.RLock()
		emailCb := m.onEmailMappingChanged
		m.mu.RUnlock()
		if emailCb != nil {
			emailCb(accountID)
		}
	}

	if next.FlowEnabled && m.receiverURL == "" {
		log.WithContext(ctx).WithField("account_id", accountID).
			Warn("traffic flow enabled for account, but receiver URL is empty; set NB_FLOW_RECEIVER_URL or configure LetsEncryptDomain, EmbeddedIdP, or AuthCallbackURL")
	}

	if flowChanged {
		m.notifyChanged(ctx, accountID)
	}

	return flowChanged, nil
}

// NotifyFlowGroupMembershipChanged triggers a FlowConfig push for accountID when flow
// logging is enabled and groupID is referenced in the account's flow_groups.
func (m *extraSettingsManager) NotifyFlowGroupMembershipChanged(ctx context.Context, accountID, groupID string) {
	if accountID == "" || groupID == "" {
		return
	}
	fs, err := m.repo.GetFlowSettings(ctx, trafficflow.AccountID(accountID))
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "group_id": groupID}).
			Warnf("load flow settings after group membership change: %v", err)
		return
	}
	if !fs.FlowEnabled || !slices.Contains(fs.FlowGroups, groupID) {
		return
	}
	m.notifyChanged(ctx, accountID)
}

func (m *extraSettingsManager) notifyChanged(ctx context.Context, accountID string) {
	m.mu.RLock()
	cb := m.onChanged
	m.mu.RUnlock()
	if cb == nil {
		return
	}
	go func(baseCtx context.Context, id string) {
		pushCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), flowSettingsChangePushTimeout)
		defer cancel()
		cb(pushCtx, id)
	}(ctx, accountID)
}
