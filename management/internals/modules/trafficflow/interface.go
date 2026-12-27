package trafficflow

import (
	"context"
	"time"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtproto "github.com/netbirdio/netbird/shared/management/proto"
)

// Repository persists and queries traffic flow events and per-account flow settings.
type Repository interface {
	GetFlowSettings(ctx context.Context, accountID AccountID) (*FlowSettings, error)
	SaveFlowSettings(ctx context.Context, settings *FlowSettings) error
	DeleteFlowSettingsByAccount(ctx context.Context, accountID AccountID) error

	CreateBatch(ctx context.Context, events []*TrafficEvent) error
	ListByAccount(ctx context.Context, accountID AccountID, filter TrafficEventFilter) ([]*TrafficEvent, int64, error)
	DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error)
	DeleteEventsByAccount(ctx context.Context, accountID AccountID) error
}

// Manager orchestrates traffic-flow settings persistence, peer FlowConfig signing,
// gRPC flow event ingestion, enrichment, retention cleanup, and REST querying.
type Manager interface {
	// ExtraSettingsManager returns the extra_settings.Manager implementation backed by persistent flow settings.
	ExtraSettingsManager() extra_settings.Manager
	// GRPCServer returns the flow.FlowServiceServer implementation for receiving peer flow streams.
	GRPCServer() flowproto.FlowServiceServer
	// BuildFlowConfig constructs the wire FlowConfig for a peer given its groups and account extra settings.
	BuildFlowConfig(accountID, peerID string, peerGroups []string, extraSettings *types.ExtraSettings) *mgmtproto.FlowConfig
	// ListTrafficEvents returns paginated, filtered network traffic events after enforcing RBAC.
	ListTrafficEvents(ctx context.Context, accountID, userID string, filter TrafficEventFilter) ([]*TrafficEvent, int64, error)
	// AddEventHook registers a callback invoked asynchronously after each traffic event is persisted.
	AddEventHook(hook EventHook)
	// SetOnFlowSettingsChanged registers a callback invoked when an account's flow settings change.
	SetOnFlowSettingsChanged(fn func(ctx context.Context, accountID string))
	// SetOnEmailMappingChanged registers a callback invoked when an account's user_email_mapping_enabled changes.
	SetOnEmailMappingChanged(fn func(accountID string))
	// NotifyFlowGroupMembershipChanged pushes updated FlowConfig when groupID is in the account's flow_groups.
	NotifyFlowGroupMembershipChanged(ctx context.Context, accountID, groupID string)
	// DeleteAccountData removes all flow settings and traffic events owned by accountID.
	DeleteAccountData(ctx context.Context, accountID string) error
	// InvalidateAccountCache evicts cached enrichment metadata for accountID.
	InvalidateAccountCache(accountID string)
	// CleanupExpiredEvents deletes traffic events older than the configured retention period.
	CleanupExpiredEvents(ctx context.Context) error
	// RetentionConfig returns the configured retention days and cleanup interval.
	RetentionConfig() (retentionDays int, cleanupInterval time.Duration)
	// Close stops ingestion and retention background workers cleanly. It is idempotent.
	Close()
}
