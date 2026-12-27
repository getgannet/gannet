// Package eventstreaming implements audit event streaming integrations and async delivery.
package eventstreaming

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	// MaxNameLength limits the optional event streaming integration name length.
	MaxNameLength = 255

	// NetworkTrafficActivityCode is the activity code used for streamed network traffic events.
	NetworkTrafficActivityCode = "network.traffic"
)

// IntegrationID uniquely identifies an event streaming integration.
type IntegrationID int64

// EventType identifies a category of events an integration can subscribe to.
type EventType string

const (
	// EventTypeActivity represents audit activity events.
	EventTypeActivity EventType = "activity"
	// EventTypeNetworkTraffic represents network traffic flow events.
	EventTypeNetworkTraffic EventType = "network_traffic"
)

// Valid reports whether e is a supported streamable event type.
func (e EventType) Valid() bool {
	switch e {
	case EventTypeActivity, EventTypeNetworkTraffic:
		return true
	default:
		return false
	}
}

// DefaultEventTypes returns the backward-compatible default set of event types
// used when an integration has no explicit event_types configured.
func DefaultEventTypes() []EventType {
	return []EventType{EventTypeActivity, EventTypeNetworkTraffic}
}

// NormalizeEventTypes validates and deduplicates event types in canonical order.
// An empty slice returns DefaultEventTypes for legacy callers.
func NormalizeEventTypes(types []EventType) ([]EventType, error) {
	if len(types) == 0 {
		return DefaultEventTypes(), nil
	}
	return ValidateExplicitEventTypes(types)
}

// ValidateExplicitEventTypes validates a caller-supplied non-empty event type list
// and returns it deduplicated in canonical order.
func ValidateExplicitEventTypes(types []EventType) ([]EventType, error) {
	if len(types) == 0 {
		return nil, fmt.Errorf("event_types must contain at least one event type")
	}
	selected := make(map[EventType]struct{}, len(types))
	for _, raw := range types {
		et := EventType(strings.TrimSpace(string(raw)))
		if !et.Valid() {
			return nil, fmt.Errorf("unsupported event type %q", raw)
		}
		selected[et] = struct{}{}
	}
	out := make([]EventType, 0, len(selected))
	for _, canonical := range DefaultEventTypes() {
		if _, ok := selected[canonical]; ok {
			out = append(out, canonical)
		}
	}
	return out, nil
}

// ValidateName normalizes and validates an optional integration display name.
func ValidateName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if utf8.RuneCountInString(name) > MaxNameLength {
		return "", fmt.Errorf("name must be at most %d characters", MaxNameLength)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("name contains invalid control characters")
		}
	}
	return name, nil
}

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
	Name            string            `gorm:"type:varchar(255);not null;default:''"`
	Platform        Platform          `gorm:"type:varchar(64);not null"`
	Enabled         bool              `gorm:"not null"`
	EventTypes      []EventType       `gorm:"column:event_types;serializer:json"`
	EncryptedConfig string            `gorm:"column:config;type:text;not null"`
	Config          map[string]string `gorm:"-"`
	ConfigCorrupted bool              `gorm:"-"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TableName returns the database table name for Integration records.
func (Integration) TableName() string {
	return "event_streaming_integrations"
}

// EffectiveEventTypes returns the integration's configured event types, falling back
// to DefaultEventTypes for legacy rows that predate event type selection.
func (i *Integration) EffectiveEventTypes() []EventType {
	if i == nil || len(i.EventTypes) == 0 {
		return DefaultEventTypes()
	}
	return slices.Clone(i.EventTypes)
}

// SubscribesTo reports whether the integration should receive events of eventType.
func (i *Integration) SubscribesTo(eventType EventType) bool {
	if i == nil || !eventType.Valid() {
		return false
	}
	return slices.Contains(i.EffectiveEventTypes(), eventType)
}

// Copy returns a deep copy of the integration.
func (i *Integration) Copy() *Integration {
	if i == nil {
		return nil
	}
	cp := *i
	cp.EventTypes = slices.Clone(i.EventTypes)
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
	if cp.ConfigCorrupted {
		cp.Config = map[string]string{}
		return cp
	}
	cp.Config = MaskConfig(cp.Platform, cp.Config)
	return cp
}

// EventMeta returns non-secret audit metadata describing the integration.
func (i *Integration) EventMeta() map[string]any {
	meta := map[string]any{
		"platform":       string(i.Platform),
		"integration_id": int64(i.ID),
		"enabled":        i.Enabled,
	}
	if i.Name != "" {
		meta["name"] = i.Name
	}
	return meta
}

// IntegrationResponse is the REST JSON payload returned for an event streaming integration.
// It is a superset of api.IntegrationResponse with name and event_types for dashboard support.
type IntegrationResponse struct {
	ID         int64             `json:"id"`
	AccountID  string            `json:"account_id"`
	Name       string            `json:"name,omitempty"`
	Enabled    bool              `json:"enabled"`
	Platform   Platform          `json:"platform"`
	EventTypes []EventType       `json:"event_types"`
	Config     map[string]string `json:"config"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

// ToHTTPResponse converts a masked integration into the HTTP response shape.
func (i *Integration) ToHTTPResponse() *IntegrationResponse {
	masked := i.MaskedCopy()
	cfg := masked.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	return &IntegrationResponse{
		ID:         int64(masked.ID),
		AccountID:  masked.AccountID,
		Name:       masked.Name,
		Enabled:    masked.Enabled,
		Platform:   masked.Platform,
		EventTypes: masked.EffectiveEventTypes(),
		Config:     cfg,
		CreatedAt:  masked.CreatedAt,
		UpdatedAt:  masked.UpdatedAt,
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
	EventID        string         `json:"event_id,omitempty"`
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
	EventType      EventType      `json:"-"`
}

// CanonicalEventID returns EventID when set (e.g. traffic event UUID), otherwise the decimal ID.
func (e StreamEvent) CanonicalEventID() string {
	if e.EventID != "" {
		return e.EventID
	}
	return fmt.Sprintf("%d", e.ID)
}

// EffectiveEventType returns the streamable category for e.
func (e StreamEvent) EffectiveEventType() EventType {
	if e.EventType.Valid() {
		return e.EventType
	}
	if e.ActivityCode == NetworkTrafficActivityCode {
		return EventTypeNetworkTraffic
	}
	return EventTypeActivity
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
		EventType:      EventTypeActivity,
	}
}

// CreateIntegrationInput holds inputs for creating a new event streaming integration.
type CreateIntegrationInput struct {
	Name       string
	Platform   Platform
	Enabled    bool
	EventTypes []EventType
	Config     map[string]string
}

// UpdateIntegrationInput holds optional partial-update fields for an event streaming integration.
// Nil pointer fields preserve existing values, and an empty Config preserves the stored config.
type UpdateIntegrationInput struct {
	Name       *string
	Enabled    *bool
	EventTypes *[]EventType
	Config     map[string]string
}

// Repository persists event streaming integrations with encrypted configuration.
type Repository interface {
	ListByAccount(ctx context.Context, accountID string) ([]*Integration, error)
	ListEnabledByAccount(ctx context.Context, accountID string) ([]*Integration, error)
	Get(ctx context.Context, accountID string, id IntegrationID) (*Integration, error)
	GetMetadata(ctx context.Context, accountID string, id IntegrationID) (*Integration, error)
	Create(ctx context.Context, integration *Integration) (*Integration, error)
	Update(ctx context.Context, integration *Integration) (*Integration, error)
	UpdateMetadata(ctx context.Context, integration *Integration) (*Integration, error)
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
	CreateIntegration(ctx context.Context, accountID, userID string, input CreateIntegrationInput) (*Integration, error)
	UpdateIntegration(ctx context.Context, accountID, userID string, id IntegrationID, input UpdateIntegrationInput) (*Integration, error)
	DeleteIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	DeleteAccountIntegrations(ctx context.Context, accountID string) error
	SetOnIntegrationChanged(fn func(ctx context.Context, accountID string))
}
