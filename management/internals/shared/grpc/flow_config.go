package grpc

import (
	"context"
	"sync/atomic"
	"time"

	integrationsConfig "github.com/netbirdio/management-integrations/integrations/config"

	nbContext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// FlowConfigProvider builds the per-peer FlowConfig attached to NetbirdConfig responses.
type FlowConfigProvider interface {
	BuildFlowConfig(accountID, peerID string, peerGroups []string, extraSettings *types.ExtraSettings) *proto.FlowConfig
}

type flowTokenTTLProvider interface {
	TokenTTL() time.Duration
}

type flowConfigProviderHolder struct {
	provider FlowConfigProvider
}

var defaultFlowConfigProvider atomic.Pointer[flowConfigProviderHolder]

// defaultFlowTokenTTL returns the registered FlowConfigProvider's token TTL if available.
func defaultFlowTokenTTL() time.Duration {
	holder := defaultFlowConfigProvider.Load()
	if holder == nil || holder.provider == nil {
		return 0
	}
	if ttlProvider, ok := holder.provider.(flowTokenTTLProvider); ok {
		return ttlProvider.TokenTTL()
	}
	return 0
}

// SetFlowConfigProvider installs the FlowConfigProvider used when constructing NetbirdConfig
// responses and returns a function that restores the previous provider.
func SetFlowConfigProvider(provider FlowConfigProvider) func() {
	var next *flowConfigProviderHolder
	if provider != nil {
		next = &flowConfigProviderHolder{provider: provider}
	}
	prev := defaultFlowConfigProvider.Swap(next)
	return func() {
		defaultFlowConfigProvider.Store(prev)
	}
}

// accountIDFromContext returns the account ID stored on ctx, or empty when absent or unknown.
func accountIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	val, ok := ctx.Value(nbContext.AccountIDKey).(string)
	if !ok || val == "" || val == "UNKNOWN" {
		return ""
	}
	return val
}

// extendNetBirdConfig applies upstream integration hooks and, when nbConfig is non-nil
// and a FlowConfigProvider is registered, populates nbConfig.Flow.
// A nil nbConfig is preserved as nil so fan-out network-map updates never emit a partial
// NetbirdConfig that would wipe the peer's relay URLs.
func extendNetBirdConfig(accountID, peerID string, peerGroups []string, nbConfig *proto.NetbirdConfig, extraSettings *types.ExtraSettings) *proto.NetbirdConfig {
	nbConfig = integrationsConfig.ExtendNetBirdConfig(peerID, peerGroups, nbConfig, extraSettings)
	if nbConfig == nil {
		return nil
	}
	if holder := defaultFlowConfigProvider.Load(); holder != nil && holder.provider != nil {
		nbConfig.Flow = holder.provider.BuildFlowConfig(accountID, peerID, peerGroups, extraSettings)
	}
	return nbConfig
}
