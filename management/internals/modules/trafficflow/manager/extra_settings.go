package manager

import (
	"context"
	"sync"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/types"
)

type extraSettingsManager struct {
	repo trafficflow.Repository

	mu        sync.RWMutex
	onChanged func(ctx context.Context, accountID string)
}

var _ extra_settings.Manager = (*extraSettingsManager)(nil)

func newExtraSettingsManager(repo trafficflow.Repository) *extraSettingsManager {
	return &extraSettingsManager{repo: repo}
}

func (m *extraSettingsManager) SetOnChanged(fn func(ctx context.Context, accountID string)) {
	m.mu.Lock()
	m.onChanged = fn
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
func (m *extraSettingsManager) UpdateExtraSettings(ctx context.Context, accountID, _ string, extraSettings *types.ExtraSettings) (bool, error) {
	aid := trafficflow.AccountID(accountID)
	existing, err := m.repo.GetFlowSettings(ctx, aid)
	if err != nil {
		return false, err
	}

	next := trafficflow.FlowSettingsFromExtra(aid, extraSettings)
	flowChanged := !trafficflow.FlowSettingsEqual(existing, next)
	emailMappingChanged := existing.UserEmailMapping != next.UserEmailMapping

	if !flowChanged && !emailMappingChanged {
		return false, nil
	}

	if err := m.repo.SaveFlowSettings(ctx, next); err != nil {
		return false, err
	}

	if flowChanged {
		m.mu.RLock()
		cb := m.onChanged
		m.mu.RUnlock()
		if cb != nil {
			go cb(context.WithoutCancel(ctx), accountID)
		}
	}

	return flowChanged, nil
}
