// Package idppull defines domain models, validation helpers, provider API clients,
// and service interfaces for pull-based identity provider synchronization
// (Google Workspace Admin SDK Directory API and Microsoft Entra ID Graph API).
package idppull

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

// IntegrationID uniquely identifies a pull-based IdP integration.
type IntegrationID int64

// Provider identifies the external identity provider backend.
type Provider string

const (
	// ProviderGoogle identifies Google Workspace Admin SDK Directory API sync.
	ProviderGoogle Provider = "google"
	// ProviderAzure identifies Microsoft Entra ID (Azure AD) Graph API sync.
	ProviderAzure Provider = "azure"
)

// AzureHost identifies the Microsoft cloud domain for Entra ID Graph API sync.
type AzureHost string

const (
	// AzureHostMicrosoftCom targets the global Microsoft commercial cloud.
	AzureHostMicrosoftCom AzureHost = "microsoft.com"
	// AzureHostMicrosoftUS targets the Microsoft Azure US Government cloud.
	AzureHostMicrosoftUS AzureHost = "microsoft.us"
)

// LogLevel identifies the severity of an IdP pull synchronization log entry.
type LogLevel string

const (
	// LogLevelInfo indicates an informational sync log entry.
	LogLevelInfo LogLevel = "info"
	// LogLevelWarning indicates a non-fatal warning during sync.
	LogLevelWarning LogLevel = "warning"
	// LogLevelError indicates a failed synchronization attempt.
	LogLevelError LogLevel = "error"
)

const (
	// DefaultSyncInterval is the default sync interval in seconds when omitted on creation.
	DefaultSyncInterval = 300
	// MinSyncInterval is the minimum allowed sync interval in seconds.
	MinSyncInterval = 300
	// MaxSyncInterval is the maximum allowed sync interval in seconds (30 days).
	MaxSyncInterval = 30 * 24 * 60 * 60
	// MaxSyncLogsPerIntegration bounds retained sync log entries per integration.
	MaxSyncLogsPerIntegration = 200
	// MaxPrefixLength is the maximum rune length of a group prefix or connector ID.
	MaxPrefixLength = 255
	// MaxPrefixes bounds the number of prefix entries per filter list.
	MaxPrefixes = 100
	// MaxIdentifierLength bounds external tenant, client, and customer identifiers.
	MaxIdentifierLength = 128
	// MaxCredentialBytes bounds decoded credential payloads (service account JSON or client secret).
	MaxCredentialBytes = 64 << 10 // 64 KiB
	// MinRSABits is the minimum accepted RSA key size for Google service account keys.
	MinRSABits = 2048
)

// Integration stores a per-account pull-based IdP sync configuration.
type Integration struct {
	ID                  IntegrationID `gorm:"primaryKey;autoIncrement"`
	AccountID           string        `gorm:"not null;index;uniqueIndex:idx_idp_pull_integrations_account_provider,priority:1"`
	Provider            Provider      `gorm:"not null;uniqueIndex:idx_idp_pull_integrations_account_provider,priority:2"`
	Enabled             bool          `gorm:"not null"`
	SyncInterval        int           `gorm:"not null;default:300"`
	ConnectorID         string        `gorm:"not null;default:''"`
	GroupPrefixes       []string      `gorm:"serializer:json"`
	UserGroupPrefixes   []string      `gorm:"serializer:json"`
	CustomerID          string        `gorm:"not null;default:''"`
	TenantID            string        `gorm:"not null;default:''"`
	ClientID            string        `gorm:"not null;default:''"`
	Host                AzureHost     `gorm:"not null;default:''"`
	EncryptedCredential string        `gorm:"column:encrypted_credential;not null;default:''"`
	Credential          string        `gorm:"-"`
	LastSyncedAt        *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// TableName returns the database table name for pull-based IdP integrations.
func (Integration) TableName() string {
	return "idp_pull_integrations"
}

// IntegrationSchedule holds non-secret scheduling metadata for an enabled integration.
type IntegrationSchedule struct {
	ID           IntegrationID
	AccountID    string
	Provider     Provider
	SyncInterval int
	LastSyncedAt *time.Time
	CreatedAt    time.Time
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

// ToGoogleAPIResponse converts a Google integration into the OpenAPI response model.
// It never includes the service account key.
func (i *Integration) ToGoogleAPIResponse() api.GoogleIntegration {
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

	resp := api.GoogleIntegration{
		Id:                int64(i.ID),
		CustomerId:        i.CustomerID,
		SyncInterval:      i.SyncInterval,
		Enabled:           i.Enabled,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
		LastSyncedAt:      lastSynced,
	}
	if i.ConnectorID != "" {
		connID := i.ConnectorID
		resp.ConnectorId = &connID
	}
	return resp
}

// ToAzureAPIResponse converts an Azure integration into the OpenAPI response model.
// It never includes the client secret.
func (i *Integration) ToAzureAPIResponse() api.AzureIntegration {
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

	host := string(i.Host)
	if host == "" {
		host = string(AzureHostMicrosoftCom)
	}

	resp := api.AzureIntegration{
		Id:                int64(i.ID),
		ClientId:          i.ClientID,
		TenantId:          i.TenantID,
		Host:              host,
		SyncInterval:      i.SyncInterval,
		Enabled:           i.Enabled,
		GroupPrefixes:     groupPrefixes,
		UserGroupPrefixes: userGroupPrefixes,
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

// MatchesUserGroupPrefix reports whether displayName qualifies its members for user sync.
// When UserGroupPrefixes is empty, all users qualify. Matching is case-sensitive.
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
	switch i.Provider {
	case ProviderGoogle:
		return "google_workspace"
	case ProviderAzure:
		return "azure_ad"
	default:
		return "idp_pull_" + string(i.Provider)
	}
}

// SyncLog records a single synchronization audit log entry for an IdP pull integration.
type SyncLog struct {
	ID            int64         `gorm:"primaryKey;autoIncrement"`
	IntegrationID IntegrationID `gorm:"not null;index:idx_idp_pull_sync_logs_int_ts,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	Level         LogLevel      `gorm:"not null;default:'info'"`
	Message       string        `gorm:"not null"`
	Timestamp     time.Time     `gorm:"not null;index:idx_idp_pull_sync_logs_int_ts,priority:2"`
}

// TableName returns the database table name for IdP pull sync logs.
func (SyncLog) TableName() string {
	return "idp_pull_sync_logs"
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

// UserMapping links an external IdP user ID to a Gannet user within an integration.
type UserMapping struct {
	ID            string        `gorm:"primaryKey"`
	IntegrationID IntegrationID `gorm:"not null;index;uniqueIndex:idx_idp_pull_user_map_int_ext,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	ExternalID    string        `gorm:"not null;uniqueIndex:idx_idp_pull_user_map_int_ext,priority:2"`
	UserID        string        `gorm:"not null;index"`
	Email         string        `gorm:"not null;default:''"`
	Name          string        `gorm:"not null;default:''"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TableName returns the database table name for IdP pull user mappings.
func (UserMapping) TableName() string {
	return "idp_pull_user_mappings"
}

// GroupMapping links an external IdP group ID to a Gannet group within an integration.
type GroupMapping struct {
	ID            string        `gorm:"primaryKey"`
	IntegrationID IntegrationID `gorm:"not null;index;uniqueIndex:idx_idp_pull_group_map_int_ext,priority:1"`
	AccountID     string        `gorm:"not null;index"`
	ExternalID    string        `gorm:"not null;uniqueIndex:idx_idp_pull_group_map_int_ext,priority:2"`
	GroupID       string        `gorm:"not null;index"`
	DisplayName   string        `gorm:"not null;default:''"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TableName returns the database table name for IdP pull group mappings.
func (GroupMapping) TableName() string {
	return "idp_pull_group_mappings"
}

// GoogleServiceAccountKey holds the parsed fields from a Google service account JSON key.
type GoogleServiceAccountKey struct {
	Type         string          `json:"type"`
	ProjectID    string          `json:"project_id"`
	PrivateKeyID string          `json:"private_key_id"`
	PrivateKey   string          `json:"private_key"`
	ClientEmail  string          `json:"client_email"`
	ParsedKey    *rsa.PrivateKey `json:"-"`
}

// RemoteUser represents a user fetched from an external identity provider.
type RemoteUser struct {
	ExternalID string
	Email      string
	Name       string
	Active     bool
}

// RemoteGroup represents a group and its user members fetched from an external identity provider.
type RemoteGroup struct {
	ExternalID        string
	Name              string
	MemberExternalIDs []string
}

// RemoteDirectorySnapshot represents a consistent snapshot fetched from an external directory.
type RemoteDirectorySnapshot struct {
	Users  []RemoteUser
	Groups []RemoteGroup
}

// GoogleFetchConfig holds the inputs required to fetch a Google Workspace directory snapshot.
type GoogleFetchConfig struct {
	CustomerID        string
	ServiceAccountKey string
	GroupPrefixes     []string
	UserGroupPrefixes []string
}

// AzureFetchConfig holds the inputs required to fetch an Entra ID directory snapshot.
type AzureFetchConfig struct {
	TenantID          string
	ClientID          string
	ClientSecret      string
	Host              AzureHost
	GroupPrefixes     []string
	UserGroupPrefixes []string
}

// Fetcher pulls directory snapshots from external identity providers.
type Fetcher interface {
	FetchGoogle(ctx context.Context, cfg GoogleFetchConfig) (*RemoteDirectorySnapshot, error)
	FetchAzure(ctx context.Context, cfg AzureFetchConfig) (*RemoteDirectorySnapshot, error)
}

// CreateGoogleInput holds inputs for creating a Google Workspace integration.
type CreateGoogleInput struct {
	ServiceAccountKey string
	CustomerID        string
	SyncInterval      *int
	ConnectorID       string
	GroupPrefixes     []string
	UserGroupPrefixes []string
}

// UpdateGoogleInput holds optional partial-update fields for a Google Workspace integration.
type UpdateGoogleInput struct {
	Enabled           *bool
	ServiceAccountKey *string
	CustomerID        *string
	SyncInterval      *int
	ConnectorID       *string
	GroupPrefixes     *[]string
	UserGroupPrefixes *[]string
}

// CreateAzureInput holds inputs for creating an Entra ID integration.
type CreateAzureInput struct {
	ClientSecret      string
	ClientID          string
	TenantID          string
	Host              string
	SyncInterval      *int
	ConnectorID       string
	GroupPrefixes     []string
	UserGroupPrefixes []string
}

// UpdateAzureInput holds optional partial-update fields for an Entra ID integration.
type UpdateAzureInput struct {
	Enabled           *bool
	ClientSecret      *string
	ClientID          *string
	TenantID          *string
	SyncInterval      *int
	ConnectorID       *string
	GroupPrefixes     *[]string
	UserGroupPrefixes *[]string
}

// NewIntegrationNotFoundError returns a NotFound status error for an IdP pull integration.
func NewIntegrationNotFoundError(id IntegrationID) error {
	return status.Errorf(status.NotFound, "IdP integration %d not found", id)
}

// ValidateCustomerID validates and trims a Google Workspace customer ID.
func ValidateCustomerID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("customer_id is required")
	}
	if len(trimmed) > MaxIdentifierLength {
		return "", fmt.Errorf("customer_id must be at most %d characters", MaxIdentifierLength)
	}
	for _, r := range trimmed {
		if !isSafeIdentifierRune(r) {
			return "", fmt.Errorf("customer_id contains invalid character %q", r)
		}
	}
	if strings.Contains(trimmed, "..") || trimmed[0] == '.' || trimmed[len(trimmed)-1] == '.' {
		return "", errors.New("customer_id has invalid format")
	}
	return trimmed, nil
}

// ValidateTenantID validates and trims an Entra ID tenant ID or verified tenant domain.
func ValidateTenantID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("tenant_id is required")
	}
	if len(trimmed) > MaxIdentifierLength {
		return "", fmt.Errorf("tenant_id must be at most %d characters", MaxIdentifierLength)
	}
	for _, r := range trimmed {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '-' && r != '.' {
			return "", fmt.Errorf("tenant_id contains invalid character %q", r)
		}
	}
	if strings.Contains(trimmed, "..") ||
		trimmed[0] == '.' || trimmed[len(trimmed)-1] == '.' ||
		trimmed[0] == '-' || trimmed[len(trimmed)-1] == '-' {
		return "", errors.New("tenant_id has invalid format")
	}
	return trimmed, nil
}

// ValidateClientID validates and trims an Entra ID application (client) ID.
func ValidateClientID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("client_id is required")
	}
	if len(trimmed) > MaxIdentifierLength {
		return "", fmt.Errorf("client_id must be at most %d characters", MaxIdentifierLength)
	}
	for _, r := range trimmed {
		if !isSafeIdentifierRune(r) {
			return "", fmt.Errorf("client_id contains invalid character %q", r)
		}
	}
	return trimmed, nil
}

// NormalizeAzureHost validates and normalizes an Azure host domain.
// When empty, it defaults to microsoft.com for compatibility with clients that omit host.
func NormalizeAzureHost(raw string) (AzureHost, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return AzureHostMicrosoftCom, nil
	}
	switch AzureHost(trimmed) {
	case AzureHostMicrosoftCom:
		return AzureHostMicrosoftCom, nil
	case AzureHostMicrosoftUS:
		return AzureHostMicrosoftUS, nil
	default:
		return "", fmt.Errorf("unsupported Azure host %q: must be microsoft.com or microsoft.us", raw)
	}
}

// ValidateSyncInterval checks that a sync interval is within allowed bounds.
func ValidateSyncInterval(val *int, defaultIfNil bool) (int, error) {
	if val == nil {
		if defaultIfNil {
			return DefaultSyncInterval, nil
		}
		return 0, nil
	}
	if *val < MinSyncInterval {
		return 0, fmt.Errorf("sync_interval must be at least %d seconds", MinSyncInterval)
	}
	if *val > MaxSyncInterval {
		return 0, fmt.Errorf("sync_interval must be at most %d seconds", MaxSyncInterval)
	}
	return *val, nil
}

// SanitizePrefixes trims whitespace, removes empty entries, deduplicates, and checks limits.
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
		if len(out) > MaxPrefixes {
			return nil, fmt.Errorf("at most %d prefixes are allowed", MaxPrefixes)
		}
	}
	return out, nil
}

// DecodeGoogleServiceAccountKey decodes a base64-encoded Google service account JSON key
// and validates its structure and RSA private key.
func DecodeGoogleServiceAccountKey(b64 string) (string, *GoogleServiceAccountKey, error) {
	trimmed := strings.TrimSpace(b64)
	if trimmed == "" {
		return "", nil, errors.New("service_account_key is required")
	}
	if base64.StdEncoding.DecodedLen(len(trimmed)) > MaxCredentialBytes {
		return "", nil, errors.New("service_account_key exceeds maximum allowed size")
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return "", nil, errors.New("service_account_key must be valid base64")
	}
	if len(decoded) == 0 || len(decoded) > MaxCredentialBytes {
		return "", nil, errors.New("service_account_key has invalid length")
	}

	parsed, err := ParseGoogleServiceAccountKey(string(decoded))
	if err != nil {
		return "", nil, err
	}
	return string(decoded), parsed, nil
}

// ParseGoogleServiceAccountKey parses and validates a raw Google service account JSON document.
func ParseGoogleServiceAccountKey(rawJSON string) (*GoogleServiceAccountKey, error) {
	if len(rawJSON) == 0 || len(rawJSON) > MaxCredentialBytes {
		return nil, errors.New("service_account_key has invalid length")
	}
	var key GoogleServiceAccountKey
	if err := json.Unmarshal([]byte(rawJSON), &key); err != nil {
		return nil, errors.New("service_account_key must be valid JSON")
	}
	if key.Type != "service_account" {
		return nil, errors.New("service_account_key type must be service_account")
	}
	key.ClientEmail = strings.TrimSpace(key.ClientEmail)
	if !isValidServiceAccountEmail(key.ClientEmail) {
		return nil, errors.New("service_account_key client_email is missing or invalid")
	}
	privKey, err := parseRSAPrivateKeyPEM(key.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("service_account_key private_key: %w", err)
	}
	key.ParsedKey = privKey
	return &key, nil
}

// DecodeAzureClientSecret decodes and validates a base64-encoded Azure AD client secret.
func DecodeAzureClientSecret(b64 string) (string, error) {
	trimmed := strings.TrimSpace(b64)
	if trimmed == "" {
		return "", errors.New("client_secret is required")
	}
	if base64.StdEncoding.DecodedLen(len(trimmed)) > MaxCredentialBytes {
		return "", errors.New("client_secret exceeds maximum allowed size")
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return "", errors.New("client_secret must be valid base64")
	}
	secret := string(decoded)
	if strings.TrimSpace(secret) == "" {
		return "", errors.New("client_secret must not be empty")
	}
	if len(secret) > MaxCredentialBytes {
		return "", errors.New("client_secret exceeds maximum allowed size")
	}
	for _, r := range secret {
		if r == 0 || r == '\r' || r == '\n' {
			return "", errors.New("client_secret contains invalid control characters")
		}
	}
	return secret, nil
}

func parseRSAPrivateKeyPEM(pemData string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("invalid PEM encoding")
	}

	var rsaKey *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		k, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key must be RSA")
		}
		rsaKey = k
	} else if parsed, pkcs1Err := x509.ParsePKCS1PrivateKey(block.Bytes); pkcs1Err == nil {
		rsaKey = parsed
	} else {
		return nil, errors.New("unsupported or invalid RSA private key")
	}

	if rsaKey.N.BitLen() < MinRSABits {
		return nil, fmt.Errorf("RSA key must be at least %d bits", MinRSABits)
	}
	return rsaKey, nil
}

func isSafeIdentifierRune(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '-' || r == '_' || r == '.'
}

func isValidServiceAccountEmail(email string) bool {
	if email == "" || len(email) > 320 {
		return false
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return false
	}
	for _, r := range email {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Repository defines persistence operations for pull-based IdP integrations, logs, and mappings.
type Repository interface {
	WithTx(tx *db.Tx) Repository

	ListIntegrations(ctx context.Context, accountID string, provider Provider) ([]*Integration, error)
	ListEnabledSchedules(ctx context.Context) ([]IntegrationSchedule, error)
	GetIntegration(ctx context.Context, accountID string, id IntegrationID, provider Provider) (*Integration, error)
	GetIntegrationWithCredential(ctx context.Context, accountID string, id IntegrationID, provider Provider) (*Integration, error)
	CreateIntegration(ctx context.Context, integration *Integration) error
	UpdateIntegration(ctx context.Context, integration *Integration) error
	TouchLastSyncedAt(ctx context.Context, accountID string, id IntegrationID, syncedAt time.Time) error
	DeleteIntegration(ctx context.Context, accountID string, id IntegrationID) error

	AddSyncLog(ctx context.Context, entry *SyncLog, maxPerIntegration int) error
	ListSyncLogs(ctx context.Context, accountID string, integrationID IntegrationID, limit int) ([]*SyncLog, error)

	ListUserMappings(ctx context.Context, accountID string, integrationID IntegrationID) ([]*UserMapping, error)
	CreateUserMapping(ctx context.Context, mapping *UserMapping) error
	UpdateUserMapping(ctx context.Context, mapping *UserMapping) error
	DeleteUserMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) error

	ListGroupMappings(ctx context.Context, accountID string, integrationID IntegrationID) ([]*GroupMapping, error)
	CreateGroupMapping(ctx context.Context, mapping *GroupMapping) error
	UpdateGroupMapping(ctx context.Context, mapping *GroupMapping) error
	DeleteGroupMapping(ctx context.Context, accountID string, integrationID IntegrationID, id string) error
}

// Manager orchestrates Google Workspace and Entra ID pull integration CRUD,
// manual synchronization, and scheduled background synchronization.
type Manager interface {
	Start()
	RunScheduler(ctx context.Context)
	Stop()

	// OnAccountDeleted stops in-flight syncs and releases in-memory state for a deleted account.
	OnAccountDeleted(ctx context.Context, accountID string) error

	// SetExternalActiveCheck registers a callback that reports whether another IdP
	// synchronization integration (e.g. SCIM) is enabled for an account.
	SetExternalActiveCheck(fn func(ctx context.Context, accountID string) (bool, error))
	// HasActiveIntegration reports whether accountID currently has any enabled pull IdP integration.
	HasActiveIntegration(ctx context.Context, accountID string) (bool, error)
	// SetTokenExpiredNotifier registers a callback invoked when provider credentials fail authentication.
	SetTokenExpiredNotifier(fn func(*activity.Event))

	// Google Workspace integration endpoints.
	ListGoogleIntegrations(ctx context.Context, accountID, userID string) ([]*Integration, error)
	GetGoogleIntegration(ctx context.Context, accountID, userID string, id IntegrationID) (*Integration, error)
	CreateGoogleIntegration(ctx context.Context, accountID, userID string, input CreateGoogleInput) (*Integration, error)
	UpdateGoogleIntegration(ctx context.Context, accountID, userID string, id IntegrationID, input UpdateGoogleInput) (*Integration, error)
	DeleteGoogleIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	SyncGoogleIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	GetGoogleSyncLogs(ctx context.Context, accountID, userID string, id IntegrationID) ([]*SyncLog, error)

	// Microsoft Entra ID integration endpoints.
	ListAzureIntegrations(ctx context.Context, accountID, userID string) ([]*Integration, error)
	GetAzureIntegration(ctx context.Context, accountID, userID string, id IntegrationID) (*Integration, error)
	CreateAzureIntegration(ctx context.Context, accountID, userID string, input CreateAzureInput) (*Integration, error)
	UpdateAzureIntegration(ctx context.Context, accountID, userID string, id IntegrationID, input UpdateAzureInput) (*Integration, error)
	DeleteAzureIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	SyncAzureIntegration(ctx context.Context, accountID, userID string, id IntegrationID) error
	GetAzureSyncLogs(ctx context.Context, accountID, userID string, id IntegrationID) ([]*SyncLog, error)
}
