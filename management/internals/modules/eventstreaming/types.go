// Package eventstreaming implements audit event streaming integrations and async delivery.
package eventstreaming

import (
	"context"
	"maps"
	"time"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

// IntegrationID uniquely identifies an event streaming integration.
type IntegrationID int64

// Platform identifies a supported event streaming destination.
type Platform string

const (
	// PlatformDatadog streams events to Datadog Logs HTTP Intake API v2.
	PlatformDatadog Platform = "datadog"
	// PlatformS3 streams events as JSON objects into an Amazon S3 bucket.
	PlatformS3 Platform = "s3"
	// PlatformFirehose streams events to an Amazon Data Firehose delivery stream.
	PlatformFirehose Platform = "firehose"
	// PlatformGenericHTTP streams events to a custom HTTP(S) webhook endpoint.
	PlatformGenericHTTP Platform = "generic_http"
)

// Valid reports whether p is a supported event streaming platform.
func (p Platform) Valid() bool {
	switch p {
	case PlatformDatadog, PlatformS3, PlatformFirehose, PlatformGenericHTTP:
		return true
	default:
		return false
	}
}

// Integration represents a persisted event streaming destination for an account.
type Integration struct {
	ID              IntegrationID     `gorm:"primaryKey;autoIncrement"`
	AccountID       string            `gorm:"index:idx_event_streaming_account;not null"`
	Platform        Platform          `gorm:"type:varchar(64);not null"`
	Enabled         bool              `gorm:"not null"`
	EncryptedConfig string            `gorm:"column:config;type:text;not null"`
	Config          map[string]string `gorm:"-"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TableName returns the database table name for Integration records.
func (Integration) TableName() string {
	return "event_streaming_integrations"
}

// Copy returns a deep copy of the integration.
func (i *Integration) Copy() *Integration {
	if i == nil {
		return nil
	}
	cp := *i
	if i.Config != nil {
		cp.Config = maps.Clone(i.Config)
	}
	return &cp
}

// MaskedCopy returns a copy of the integration with sensitive config values masked.
func (i *Integration) MaskedCopy() *Integration {
	cp := i.Copy()
	if cp == nil {
		return nil
	}
	cp.EncryptedConfig = ""
	cp.Config = MaskConfig(cp.Platform, cp.Config)
	return cp
}

// EventMeta returns non-secret audit metadata describing the integration.
func (i *Integration) EventMeta() map[string]any {
	return map[string]any{
		"platform":       string(i.Platform),
		"integration_id": int64(i.ID),
		"enabled":        i.Enabled,
	}
}

// ToAPIResponse converts a masked integration into the OpenAPI IntegrationResponse shape.
func (i *Integration) ToAPIResponse() *api.IntegrationResponse {
	masked := i.MaskedCopy()
	id := int64(masked.ID)
	accountID := masked.AccountID
	enabled := masked.Enabled
	platform := api.IntegrationResponsePlatform(masked.Platform)
	createdAt := masked.CreatedAt
	updatedAt := masked.UpdatedAt
	cfg := masked.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	return &api.IntegrationResponse{
		Id:        &id,
		AccountId: &accountID,
		Enabled:   &enabled,
		Platform:  &platform,
		CreatedAt: &createdAt,
		UpdatedAt: &updatedAt,
		Config:    &cfg,
	}
}

// NewNotFoundError returns a standardized not-found status error for an integration ID.
func NewNotFoundError(id IntegrationID) error {
	return status.Errorf(status.NotFound, "event streaming integration %d not found", id)
}

// StreamEvent is the canonical audit event payload delivered to streaming destinations.
// Exported field names match the custom body template variables documented for generic HTTP.
type StreamEvent struct {
	ID             uint64         `json:"id"`
	Timestamp      time.Time      `json:"timestamp"`
	Activity       string         `json:"activity"`
	ActivityCode   string         `json:"activity_code"`
	Message        string         `json:"message"`
	AccountID      string         `json:"account_id"`
	InitiatorID    string         `json:"initiator_id"`
	InitiatorName  string         `json:"initiator_name,omitempty"`
	InitiatorEmail string         `json:"initiator_email,omitempty"`
	TargetID       string         `json:"target_id"`
	Meta           map[string]any `json:"meta,omitempty"`
}

// NewStreamEvent builds a StreamEvent from a stored activity.Event.
func NewStreamEvent(event *activity.Event) StreamEvent {
	var meta map[string]any
	if len(event.Meta) > 0 {
		meta = maps.Clone(event.Meta)
	}
	msg := event.Activity.Message()
	return StreamEvent{
		ID:             event.ID,
		Timestamp:      event.Timestamp.UTC(),
		Activity:       msg,
		ActivityCode:   event.Activity.StringCode(),
		Message:        msg,
		AccountID:      event.AccountID,
		InitiatorID:    event.InitiatorID,
		InitiatorName:  event.InitiatorName,
		InitiatorEmail: event.InitiatorEmail,
		TargetID:       event.TargetID,
		Meta:           meta,
	}
}

// Repository persists event streaming integrations with encrypted configuration.
type Repository interface {
	ListByAccount(ctx context.Context, accountID string) ([]*Integration, error)
	ListEnabledByAccount(ctx context.Context, accountID string) ([]*Integration, error)
	Get(ctx context.Context, accountID string, id IntegrationID) (*Integration, error)
	Create(ctx context.Context, integration *Integration) (*Integration, error)
	Update(ctx context.Context, integration *Integration) (*Integration, error)
	Delete(ctx context.Context, accountID string, id IntegrationID) error
	DeleteByAccount(ctx context.Context, accountID string) error
}

// EventSink accepts saved audit events for asynchronous delivery.
type EventSink interface {
	Enqueue(event *activity.Event) bool
	InvalidateAccount(accountID string)
	Stop()
}

// Manager handles permission-checked CRUD operations for event streaming integrations.
type Manager interface {
	ListIntegrations(ctx context.Context, accountID, userID string) ([]*Integration, error)
	GetIntegration(ctx context.Context, accountID, userID string, id IntegrationID) (*Integration, error)
	CreateIntegration(ctx context.Context, accountID, userID string, platform Platform, config map[string]string, enabled bool) (*Integration, error)
	UpdateIntegration(ctx context.Context, accountID, userID string, id IntegrationID, config map[string]string, enabled bool) (*Integration, error)
	DeleteIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	DeleteAccountIntegrations(ctx context.Context, accountID string) error
}
