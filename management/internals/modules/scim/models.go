// Package scim defines the domain models, SCIM 2.0 protocol types, filter
// parser, and service interfaces for SCIM user and group provisioning.
package scim

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

// IntegrationID uniquely identifies a SCIM integration.
type IntegrationID int64

// Provider identifies a SCIM identity provider flavor.
type Provider string

const (
	// ProviderGeneric identifies a generic SCIM 2.0 identity provider.
	ProviderGeneric Provider = "generic"
	// ProviderEntra identifies Microsoft Entra ID SCIM provisioning.
	ProviderEntra Provider = "entra"
	// ProviderJumpcloud identifies JumpCloud SCIM provisioning.
	ProviderJumpcloud Provider = "jumpcloud"
	// ProviderOkta identifies Okta SCIM provisioning.
	ProviderOkta Provider = "okta"
)

// LogLevel identifies the severity of a SCIM synchronization log entry.
type LogLevel string

const (
	// LogLevelInfo indicates an informational sync log entry.
	LogLevelInfo LogLevel = "info"
	// LogLevelWarning indicates a non-fatal warning during sync.
	LogLevelWarning LogLevel = "warning"
	// LogLevelError indicates an error during sync.
	LogLevelError LogLevel = "error"
)

const (
	// MaxSyncLogsPerIntegration bounds the number of retained sync log rows per integration.
	MaxSyncLogsPerIntegration = 200
	// MaxProviderLength is the maximum rune length of a provider identifier.
	MaxProviderLength = 64
	// MaxPrefixLength is the maximum rune length of an integration prefix or filter prefix.
	MaxPrefixLength = 255

	bearerPrefix      = "nbs_"
	bearerRandomBytes = 32
	maskedVisibleLen  = 7
	maskedTotalLen    = 42
)

// Integration stores a per-account SCIM provisioning configuration.
type Integration struct {
	ID                IntegrationID `gorm:"primaryKey;autoIncrement"`
	AccountID         string        `gorm:"not null;index;uniqueIndex:idx_scim_integrations_account_provider,priority:1"`
	Provider          Provider      `gorm:"not null;uniqueIndex:idx_scim_integrations_account_provider,priority:2"`
	Prefix            string        `gorm:"not null;default:''"`
	ConnectorID       string        `gorm:"not null;default:''"`
	Enabled           bool          `gorm:"not null"`
	GroupPrefixes     []string      `gorm:"serializer:json"`
	UserGroupPrefixes []string      `gorm:"serializer:json"`
	AuthTokenHash     string        `gorm:"not null;uniqueIndex:idx_scim_integrations_token_hash"`
	AuthTokenPrefix   string        `gorm:"not null;default:''"`
	LastSyncedAt      *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// TableName returns the database table name for SCIM integrations.
func (Integration) TableName() string {
	return "scim_integrations"
}

// Copy returns a deep copy of the integration.
func (i *Integration) Copy() *Integration {
	if i == nil {
		return nil
	}
	cp := *i
	cp.GroupPrefixes = append([]string(nil), i.GroupPrefixes...)
	cp.UserGroupPrefixes = append([]string(nil), i.UserGroupPrefixes...)
	if i.LastSyncedAt != nil {
		ts := *i.LastSyncedAt
		cp.LastSyncedAt = &ts
	}
	return &cp
}

// MaskedToken returns a redacted display form of the integration's bearer token.
func (i *Integration) MaskedToken() string {
	return MaskBearerPrefix(i.AuthTokenPrefix)
}

// ToAPIResponse converts the integration into the public OpenAPI representation.
// If plainToken is non-empty, it is returned once; otherwise a masked token is returned.
func (i *Integration) ToAPIResponse(plainToken string) api.ScimIntegration {
	token := i.MaskedToken()
	if plainToken != "" {
		token = plainToken
	}

	groupPrefixes := i.GroupPrefixes
	if groupPrefixes == nil {
		groupPrefixes = []string{}
	}
	userGroupPrefixes := i.UserGroupPrefixes
	if userGroupPrefixes == nil {
		userGroupPrefixes = []string{}
	}

	var lastSynced time.Time
	if i.LastSyncedAt != nil {
		lastSynced = i.LastSyncedAt.UTC()
	}

	resp := api.ScimIntegration{
		Id:                int64(i.ID),
		Provider:          string(i.Provider),
		Prefix:            i.Prefix,
		Enabled:           i.Enabled,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		AuthToken:         token,
		LastSyncedAt:      lastSynced,
	}
	if i.ConnectorID != "" {
		connID := i.ConnectorID
		resp.ConnectorId = &connID
	}
	return resp
}

// ToOktaAPIResponse converts an Okta SCIM integration into the Okta OpenAPI representation.
func (i *Integration) ToOktaAPIResponse(plainToken string) api.OktaScimIntegration {
	token := i.MaskedToken()
	if plainToken != "" {
		token = plainToken
	}

	groupPrefixes := i.GroupPrefixes
	if groupPrefixes == nil {
		groupPrefixes = []string{}
	}
	userGroupPrefixes := i.UserGroupPrefixes
	if userGroupPrefixes == nil {
		userGroupPrefixes = []string{}
	}

	var lastSynced time.Time
	if i.LastSyncedAt != nil {
		lastSynced = i.LastSyncedAt.UTC()
	}

	resp := api.OktaScimIntegration{
		Id:                int64(i.ID),
		Enabled:           i.Enabled,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		AuthToken:         token,
		LastSyncedAt:      lastSynced,
	}
	if i.ConnectorID != "" {
		connID := i.ConnectorID
		resp.ConnectorId = &connID
	}
	return resp
}

// MatchesGroupPrefix reports whether displayName should be synced as a Gannet group.
// When GroupPrefixes is empty, all groups match. Matching is case-sensitive.
func (i *Integration) MatchesGroupPrefix(displayName string) bool {
	if len(i.GroupPrefixes) == 0 {
		return true
	}
	for _, prefix := range i.GroupPrefixes {
		if prefix != "" && strings.HasPrefix(displayName, prefix) {
			return true
		}
	}
	return false
}

// MatchesUserGroupPrefix reports whether a group displayName qualifies its members
// for user provisioning. When UserGroupPrefixes is empty, all users qualify.
// Matching is case-sensitive.
func (i *Integration) MatchesUserGroupPrefix(displayName string) bool {
	if len(i.UserGroupPrefixes) == 0 {
		return true
	}
	for _, prefix := range i.UserGroupPrefixes {
		if prefix != "" && strings.HasPrefix(displayName, prefix) {
			return true
		}
	}
	return false
}

// IntegrationRefType returns the integration_reference type tag for this integration.
func (i *Integration) IntegrationRefType() string {
	return "scim_" + string(i.Provider)
}

// SyncLog records a single SCIM provisioning audit log entry.
type SyncLog struct {
	ID            int64         `gorm:"primaryKey;autoIncrement"`
	IntegrationID IntegrationID `gorm:"not null;index:idx_scim_sync_logs_int_ts,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	Level         LogLevel      `gorm:"not null;default:'info'"`
	Message       string        `gorm:"not null"`
	Timestamp     time.Time     `gorm:"not null;index:idx_scim_sync_logs_int_ts,priority:2"`
}

// TableName returns the database table name for SCIM sync logs.
func (SyncLog) TableName() string {
	return "scim_sync_logs"
}

// ToAPIResponse converts the sync log entry into the OpenAPI representation.
func (l *SyncLog) ToAPIResponse() api.IdpIntegrationSyncLog {
	return api.IdpIntegrationSyncLog{
		Id:        l.ID,
		Level:     string(l.Level),
		Message:   l.Message,
		Timestamp: l.Timestamp.UTC(),
	}
}

// UserMapping links an inbound SCIM User resource to a Gannet user within an integration.
type UserMapping struct {
	ID            string        `gorm:"primaryKey"`
	IntegrationID IntegrationID `gorm:"not null;index;uniqueIndex:idx_scim_user_map_int_user,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	UserID        string        `gorm:"not null;uniqueIndex:idx_scim_user_map_int_user,priority:2"`
	ExternalID    string        `gorm:"not null;default:'';index"`
	UserName      string        `gorm:"not null;index"`
	DisplayName   string        `gorm:"not null;default:''"`
	GivenName     string        `gorm:"not null;default:''"`
	FamilyName    string        `gorm:"not null;default:''"`
	Email         string        `gorm:"not null;default:''"`
	Active        bool          `gorm:"not null"`
	Provisioned   bool          `gorm:"not null"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TableName returns the database table name for SCIM user mappings.
func (UserMapping) TableName() string {
	return "scim_user_mappings"
}

// Copy returns a shallow copy of the user mapping.
func (u *UserMapping) Copy() *UserMapping {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

// EffectiveName returns the best human-readable name for the mapped user.
func (u *UserMapping) EffectiveName() string {
	if name := strings.TrimSpace(u.DisplayName); name != "" {
		return name
	}
	combined := strings.TrimSpace(u.GivenName + " " + u.FamilyName)
	if combined != "" {
		return combined
	}
	return u.UserName
}

// EffectiveEmail returns the best email address for the mapped user.
func (u *UserMapping) EffectiveEmail() string {
	if email := strings.TrimSpace(u.Email); email != "" {
		return email
	}
	return strings.TrimSpace(u.UserName)
}

// GroupMapping links an inbound SCIM Group resource to a Gannet group within an integration.
type GroupMapping struct {
	ID            string        `gorm:"primaryKey"`
	IntegrationID IntegrationID `gorm:"not null;index;uniqueIndex:idx_scim_group_map_int_name,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	GroupID       string        `gorm:"not null;default:'';index"`
	ExternalID    string        `gorm:"not null;default:'';index"`
	DisplayName   string        `gorm:"not null;uniqueIndex:idx_scim_group_map_int_name,priority:2"`
	MemberIDs     []string      `gorm:"serializer:json"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TableName returns the database table name for SCIM group mappings.
func (GroupMapping) TableName() string {
	return "scim_group_mappings"
}

// Copy returns a deep copy of the group mapping.
func (g *GroupMapping) Copy() *GroupMapping {
	if g == nil {
		return nil
	}
	cp := *g
	cp.MemberIDs = append([]string(nil), g.MemberIDs...)
	return &cp
}

// NormalizeProvider validates and normalizes a SCIM provider string.
func NormalizeProvider(raw string) (Provider, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "", errors.New("provider is required")
	}
	if utf8.RuneCountInString(p) > MaxProviderLength {
		return "", fmt.Errorf("provider must be at most %d characters", MaxProviderLength)
	}
	for _, r := range p {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		if !isLower && !isDigit && r != '-' && r != '_' {
			return "", fmt.Errorf("provider contains invalid character %q", r)
		}
	}
	return Provider(p), nil
}

// SanitizePrefixes trims whitespace, removes empty entries, deduplicates, and validates length.
func SanitizePrefixes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if utf8.RuneCountInString(trimmed) > MaxPrefixLength {
			return nil, fmt.Errorf("prefix exceeds maximum length of %d characters", MaxPrefixLength)
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out, nil
}

// GenerateBearerSecret creates a cryptographically random SCIM bearer token,
// returning its plaintext value, SHA-256 hex digest, and visible display prefix.
func GenerateBearerSecret() (plain string, digest string, prefix string, err error) {
	buf := make([]byte, bearerRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("read random bytes: %w", err)
	}
	plain = bearerPrefix + base64.RawURLEncoding.EncodeToString(buf)
	digest = HashBearerSecret(plain)
	prefix = plain
	if len(prefix) > maskedVisibleLen {
		prefix = prefix[:maskedVisibleLen]
	}
	return plain, digest, prefix, nil
}

// HashBearerSecret returns the lowercase hex-encoded SHA-256 hash of a bearer token.
func HashBearerSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// VerifyBearerSecret compares a stored SHA-256 hex digest against a presented
// bearer token using constant-time comparison.
func VerifyBearerSecret(storedHash, presentedSecret string) bool {
	if storedHash == "" || presentedSecret == "" {
		return false
	}
	presentedHash := HashBearerSecret(presentedSecret)
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(presentedHash)) == 1
}

// MaskBearerPrefix formats a stored token prefix into a redacted display string.
func MaskBearerPrefix(prefix string) string {
	if prefix == "" {
		return strings.Repeat("*", maskedTotalLen)
	}
	if len(prefix) >= maskedTotalLen {
		return prefix[:maskedVisibleLen] + strings.Repeat("*", maskedTotalLen-maskedVisibleLen)
	}
	return prefix + strings.Repeat("*", maskedTotalLen-len(prefix))
}

// CreateIntegrationInput holds inputs for creating a SCIM integration.
type CreateIntegrationInput struct {
	Provider          Provider
	Prefix            string
	ConnectorID       string
	GroupPrefixes     []string
	UserGroupPrefixes []string
}

// UpdateIntegrationInput holds optional partial-update fields for a SCIM integration.
type UpdateIntegrationInput struct {
	Enabled           *bool
	Prefix            *string
	ConnectorID       *string
	GroupPrefixes     *[]string
	UserGroupPrefixes *[]string
}

// NewIntegrationNotFoundError returns a NotFound status error for a SCIM integration.
func NewIntegrationNotFoundError(id IntegrationID) error {
	return status.Errorf(status.NotFound, "SCIM integration %d not found", id)
}

// Repository defines persistence operations for SCIM integrations, logs, and mappings.
type Repository interface {
	WithTx(tx *db.Tx) Repository

	ListIntegrations(ctx context.Context, accountID string) ([]*Integration, error)
	GetIntegration(ctx context.Context, accountID string, id IntegrationID) (*Integration, error)
	GetIntegrationByTokenHash(ctx context.Context, tokenHash string) (*Integration, error)
	CreateIntegration(ctx context.Context, integration *Integration) error
	UpdateIntegration(ctx context.Context, integration *Integration) error
	UpdateIntegrationToken(ctx context.Context, accountID string, id IntegrationID, tokenHash, tokenPrefix string, updatedAt time.Time) error
	TouchLastSyncedAt(ctx context.Context, accountID string, id IntegrationID, syncedAt time.Time) error
	DeleteIntegration(ctx context.Context, accountID string, id IntegrationID) error

	AddSyncLog(ctx context.Context, entry *SyncLog, maxPerIntegration int) error
	ListSyncLogs(ctx context.Context, accountID string, integrationID IntegrationID, limit int) ([]*SyncLog, error)

	ListUserMappings(ctx context.Context, accountID string, integrationID IntegrationID) ([]*UserMapping, error)
	GetUserMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) (*UserMapping, error)
	GetUserMappingByUserName(ctx context.Context, accountID string, integrationID IntegrationID, userName string) (*UserMapping, error)
	GetUserMappingByExternalID(ctx context.Context, accountID string, integrationID IntegrationID, externalID string) (*UserMapping, error)
	CreateUserMapping(ctx context.Context, mapping *UserMapping) error
	UpdateUserMapping(ctx context.Context, mapping *UserMapping) error
	DeleteUserMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) error

	ListGroupMappings(ctx context.Context, accountID string, integrationID IntegrationID) ([]*GroupMapping, error)
	GetGroupMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) (*GroupMapping, error)
	GetGroupMappingByDisplayName(ctx context.Context, accountID string, integrationID IntegrationID, displayName string) (*GroupMapping, error)
	CreateGroupMapping(ctx context.Context, mapping *GroupMapping) error
	UpdateGroupMapping(ctx context.Context, mapping *GroupMapping) error
	DeleteGroupMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) error
}

// Manager orchestrates SCIM integration administration and inbound SCIM 2.0 provisioning.
type Manager interface {
	// Admin operations (authenticated via JWT/PAT and gated by modules.Idp RBAC).
	ListIntegrations(ctx context.Context, accountID, userID string, providerFilter Provider) ([]*Integration, error)
	GetIntegration(ctx context.Context, accountID, userID string, id IntegrationID, providerFilter Provider) (*Integration, error)
	CreateIntegration(ctx context.Context, accountID, userID string, input CreateIntegrationInput) (*Integration, string, error)
	UpdateIntegration(ctx context.Context, accountID, userID string, id IntegrationID, providerFilter Provider, input UpdateIntegrationInput) (*Integration, error)
	DeleteIntegration(ctx context.Context, accountID, userID string, id IntegrationID, providerFilter Provider) error
	RegenerateToken(ctx context.Context, accountID, userID string, id IntegrationID, providerFilter Provider) (string, error)
	GetSyncLogs(ctx context.Context, accountID, userID string, id IntegrationID, providerFilter Provider) ([]*SyncLog, error)

	// Inbound SCIM 2.0 authentication.
	AuthenticateBearerToken(ctx context.Context, token string) (*Integration, error)

	// OnAccountDeleted releases in-memory state associated with a deleted account.
	OnAccountDeleted(ctx context.Context, accountID string) error

	// SetExternalActiveCheck registers a callback that reports whether another IdP
	// synchronization integration (e.g. Google Workspace or Entra ID pull sync) is enabled.
	SetExternalActiveCheck(fn func(ctx context.Context, accountID string) (bool, error))
	// HasActiveIntegration reports whether accountID currently has any enabled SCIM integration.
	HasActiveIntegration(ctx context.Context, accountID string) (bool, error)

	// Inbound SCIM 2.0 User operations.
	ListSCIMUsers(ctx context.Context, integration *Integration, filterExpr string, startIndex, count int, baseURL string) (*ListResponse, error)
	GetSCIMUser(ctx context.Context, integration *Integration, id string, baseURL string) (*User, error)
	CreateSCIMUser(ctx context.Context, integration *Integration, req *User, baseURL string) (*User, error)
	ReplaceSCIMUser(ctx context.Context, integration *Integration, id string, req *User, baseURL string) (*User, error)
	PatchSCIMUser(ctx context.Context, integration *Integration, id string, req *PatchRequest, baseURL string) (*User, error)
	DeleteSCIMUser(ctx context.Context, integration *Integration, id string) error

	// Inbound SCIM 2.0 Group operations.
	ListSCIMGroups(ctx context.Context, integration *Integration, filterExpr string, startIndex, count int, baseURL string) (*ListResponse, error)
	GetSCIMGroup(ctx context.Context, integration *Integration, id string, baseURL string) (*Group, error)
	CreateSCIMGroup(ctx context.Context, integration *Integration, req *Group, baseURL string) (*Group, error)
	ReplaceSCIMGroup(ctx context.Context, integration *Integration, id string, req *Group, baseURL string) (*Group, error)
	PatchSCIMGroup(ctx context.Context, integration *Integration, id string, req *PatchRequest, baseURL string) (*Group, error)
	DeleteSCIMGroup(ctx context.Context, integration *Integration, id string) error
}
