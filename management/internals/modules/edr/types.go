package edr

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	// MaskValue replaces sensitive credential values in logs or masked placeholders.
	MaskValue = "****"

	// DefaultSyncIntervalMinutes is the default polling frequency for EDR vendors.
	DefaultSyncIntervalMinutes = 1
	// MinSyncIntervalMinutes is the minimum allowed polling frequency in minutes.
	MinSyncIntervalMinutes = 1
	// MaxSyncIntervalMinutes is the maximum allowed polling frequency in minutes (24h).
	MaxSyncIntervalMinutes = 1440

	// DefaultLastSyncedIntervalHours is the default device check-in freshness window in hours.
	DefaultLastSyncedIntervalHours = 24
	// MinLastSyncedIntervalHours is the minimum device check-in freshness window in hours.
	MinLastSyncedIntervalHours = 24
	// MaxLastSyncedIntervalHours is the maximum device check-in freshness window in hours (365 days).
	MaxLastSyncedIntervalHours = 8760

	// MaxStaleGraceMinutes is the maximum grace period for stale check-ins in minutes.
	MaxStaleGraceMinutes = 240

	// MaxZtaScore is the upper bound for CrowdStrike Zero Trust Assessment scores.
	MaxZtaScore = 100

	// MaxURLLength caps configured vendor base URL lengths.
	MaxURLLength = 2048

	// MaxSecretLength caps individual vendor credential field lengths.
	MaxSecretLength = 4096
)

// AccountID identifies the account that owns an EDR integration.
type AccountID string

// PeerID identifies a peer evaluated for EDR compliance.
type PeerID string

// GroupID identifies a peer group targeted by an EDR integration.
type GroupID string

// DeviceID identifies a device record reported by an EDR vendor.
type DeviceID string

// Vendor identifies a supported EDR or MDM integration vendor.
type Vendor string

const (
	VendorFalcon      Vendor = "falcon"
	VendorIntune      Vendor = "intune"
	VendorSentinelOne Vendor = "sentinelone"
	VendorHuntress    Vendor = "huntress"
	VendorFleetDM     Vendor = "fleetdm"
)

// Valid reports whether v is a supported EDR vendor.
func (v Vendor) Valid() bool {
	switch v {
	case VendorFalcon, VendorIntune, VendorSentinelOne, VendorHuntress, VendorFleetDM:
		return true
	default:
		return false
	}
}

// DisplayName returns the human-readable vendor name for messages and audit logs.
func (v Vendor) DisplayName() string {
	switch v {
	case VendorFalcon:
		return "CrowdStrike Falcon"
	case VendorIntune:
		return "Microsoft Intune"
	case VendorSentinelOne:
		return "SentinelOne"
	case VendorHuntress:
		return "Huntress"
	case VendorFleetDM:
		return "FleetDM"
	default:
		return string(v)
	}
}

// Credentials holds sensitive vendor authentication credentials encrypted at rest.
type Credentials struct {
	ClientID  string `json:"client_id,omitempty"`
	Secret    string `json:"secret,omitempty"`
	APIToken  string `json:"api_token,omitempty"`
	APIKey    string `json:"api_key,omitempty"`
	APISecret string `json:"api_secret,omitempty"`
}

// Copy returns a copy of Credentials.
func (c *Credentials) Copy() *Credentials {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

// MatchAttributes holds vendor-specific device compliance matching rules.
type MatchAttributes struct {
	SentinelOne *api.SentinelOneMatchAttributes `json:"sentinelone,omitempty"`
	Huntress    *api.HuntressMatchAttributes    `json:"huntress,omitempty"`
	FleetDM     *api.FleetDMMatchAttributes     `json:"fleetdm,omitempty"`
}

// Copy returns a deep copy of MatchAttributes.
func (m *MatchAttributes) Copy() *MatchAttributes {
	if m == nil {
		return nil
	}
	cp := &MatchAttributes{}
	if m.SentinelOne != nil {
		s := *m.SentinelOne
		if s.ActiveThreats != nil {
			v := *s.ActiveThreats
			s.ActiveThreats = &v
		}
		if s.EncryptedApplications != nil {
			v := *s.EncryptedApplications
			s.EncryptedApplications = &v
		}
		if s.FirewallEnabled != nil {
			v := *s.FirewallEnabled
			s.FirewallEnabled = &v
		}
		if s.Infected != nil {
			v := *s.Infected
			s.Infected = &v
		}
		if s.IsActive != nil {
			v := *s.IsActive
			s.IsActive = &v
		}
		if s.IsUpToDate != nil {
			v := *s.IsUpToDate
			s.IsUpToDate = &v
		}
		if s.NetworkStatus != nil {
			v := *s.NetworkStatus
			s.NetworkStatus = &v
		}
		if s.OperationalState != nil {
			v := *s.OperationalState
			s.OperationalState = &v
		}
		cp.SentinelOne = &s
	}
	if m.Huntress != nil {
		h := *m.Huntress
		if h.DefenderPolicyStatus != nil {
			v := *h.DefenderPolicyStatus
			h.DefenderPolicyStatus = &v
		}
		if h.DefenderStatus != nil {
			v := *h.DefenderStatus
			h.DefenderStatus = &v
		}
		if h.DefenderSubstatus != nil {
			v := *h.DefenderSubstatus
			h.DefenderSubstatus = &v
		}
		if h.FirewallStatus != nil {
			v := *h.FirewallStatus
			h.FirewallStatus = &v
		}
		cp.Huntress = &h
	}
	if m.FleetDM != nil {
		f := *m.FleetDM
		if f.DiskEncryptionEnabled != nil {
			v := *f.DiskEncryptionEnabled
			f.DiskEncryptionEnabled = &v
		}
		if f.FailingPoliciesCountMax != nil {
			v := *f.FailingPoliciesCountMax
			f.FailingPoliciesCountMax = &v
		}
		if f.VulnerableSoftwareCountMax != nil {
			v := *f.VulnerableSoftwareCountMax
			f.VulnerableSoftwareCountMax = &v
		}
		if f.StatusOnline != nil {
			v := *f.StatusOnline
			f.StatusOnline = &v
		}
		if f.RequiredPolicies != nil {
			cloned := slices.Clone(*f.RequiredPolicies)
			f.RequiredPolicies = &cloned
		}
		cp.FleetDM = &f
	}
	return cp
}

// Integration represents a persisted per-account EDR/MDM vendor integration.
type Integration struct {
	ID                   int64            `gorm:"primaryKey;autoIncrement"`
	AccountID            AccountID        `gorm:"uniqueIndex:idx_edr_integrations_account_vendor;index;not null"`
	Vendor               Vendor           `gorm:"uniqueIndex:idx_edr_integrations_account_vendor;not null"`
	Enabled              bool             `gorm:"not null"`
	Groups               []GroupID        `gorm:"serializer:json"`
	SyncInterval         int              `gorm:"not null;default:1"`
	LastSyncedInterval   int              `gorm:"not null;default:24"`
	StaleGraceMinutes    int              `gorm:"not null;default:0"`
	StaleGraceNewPeers   bool             `gorm:"not null;default:false"`
	ZtaScoreThreshold    int              `gorm:"not null;default:0"`
	CloudID              string           `gorm:"not null;default:''"`
	APIURL               string           `gorm:"column:api_url;not null;default:''"`
	TenantID             string           `gorm:"not null;default:''"`
	ClientID             string           `gorm:"not null;default:''"`
	MatchAttributesJSON  string           `gorm:"column:match_attributes;type:text"`
	CredentialsEncrypted string           `gorm:"column:credentials;type:text"`
	Credentials          *Credentials     `gorm:"-"`
	MatchAttributes      *MatchAttributes `gorm:"-"`
	LastSyncedAt         *time.Time
	CreatedBy            string `gorm:"not null;default:''"`
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// TableName returns the database table name for EDR integrations.
func (Integration) TableName() string {
	return "edr_integrations"
}

// Copy returns a deep copy of Integration.
func (i *Integration) Copy() *Integration {
	if i == nil {
		return nil
	}
	cp := *i
	cp.Groups = slices.Clone(i.Groups)
	cp.Credentials = i.Credentials.Copy()
	cp.MatchAttributes = i.MatchAttributes.Copy()
	if i.LastSyncedAt != nil {
		t := *i.LastSyncedAt
		cp.LastSyncedAt = &t
	}
	return &cp
}

// EventMeta returns safe audit log metadata without any credentials.
func (i *Integration) EventMeta() map[string]any {
	return map[string]any{
		"integration_type": "edr",
		"vendor":           string(i.Vendor),
		"enabled":          i.Enabled,
	}
}

// LastSyncedAtTime returns the last sync timestamp or zero time if not synced yet.
func (i *Integration) LastSyncedAtTime() time.Time {
	if i.LastSyncedAt == nil {
		return time.Time{}
	}
	return i.LastSyncedAt.UTC()
}

// ToFalconResponse converts the integration into its API response shape without secrets.
func (i *Integration) ToFalconResponse(groups []api.Group) *api.EDRFalconResponse {
	if groups == nil {
		groups = []api.Group{}
	}
	return &api.EDRFalconResponse{
		Id:                 i.ID,
		AccountId:          string(i.AccountID),
		CloudId:            i.CloudID,
		CreatedAt:          i.CreatedAt.UTC(),
		CreatedBy:          i.CreatedBy,
		Enabled:            i.Enabled,
		Groups:             groups,
		LastSyncedAt:       i.LastSyncedAtTime(),
		LastSyncedInterval: i.LastSyncedInterval,
		StaleGraceMinutes:  i.StaleGraceMinutes,
		StaleGraceNewPeers: i.StaleGraceNewPeers,
		SyncInterval:       i.SyncInterval,
		UpdatedAt:          i.UpdatedAt.UTC(),
		ZtaScoreThreshold:  i.ZtaScoreThreshold,
	}
}

// ToIntuneResponse converts the integration into its API response shape without secrets.
func (i *Integration) ToIntuneResponse(groups []api.Group) *api.EDRIntuneResponse {
	if groups == nil {
		groups = []api.Group{}
	}
	return &api.EDRIntuneResponse{
		Id:                 i.ID,
		AccountId:          string(i.AccountID),
		ClientId:           i.ClientID,
		TenantId:           i.TenantID,
		CreatedAt:          i.CreatedAt.UTC(),
		CreatedBy:          i.CreatedBy,
		Enabled:            i.Enabled,
		Groups:             groups,
		LastSyncedAt:       i.LastSyncedAtTime(),
		LastSyncedInterval: i.LastSyncedInterval,
		StaleGraceMinutes:  i.StaleGraceMinutes,
		StaleGraceNewPeers: i.StaleGraceNewPeers,
		SyncInterval:       i.SyncInterval,
		UpdatedAt:          i.UpdatedAt.UTC(),
	}
}

// ToSentinelOneResponse converts the integration into its API response shape without secrets.
func (i *Integration) ToSentinelOneResponse(groups []api.Group) *api.EDRSentinelOneResponse {
	if groups == nil {
		groups = []api.Group{}
	}
	var attrs api.SentinelOneMatchAttributes
	if i.MatchAttributes != nil && i.MatchAttributes.SentinelOne != nil {
		attrs = *i.MatchAttributes.Copy().SentinelOne
	}
	return &api.EDRSentinelOneResponse{
		Id:                 i.ID,
		AccountId:          string(i.AccountID),
		ApiUrl:             i.APIURL,
		CreatedAt:          i.CreatedAt.UTC(),
		CreatedBy:          i.CreatedBy,
		Enabled:            i.Enabled,
		Groups:             groups,
		LastSyncedAt:       i.LastSyncedAtTime(),
		LastSyncedInterval: i.LastSyncedInterval,
		MatchAttributes:    attrs,
		StaleGraceMinutes:  i.StaleGraceMinutes,
		StaleGraceNewPeers: i.StaleGraceNewPeers,
		SyncInterval:       i.SyncInterval,
		UpdatedAt:          i.UpdatedAt.UTC(),
	}
}

// ToHuntressResponse converts the integration into its API response shape without secrets.
func (i *Integration) ToHuntressResponse(groups []api.Group) *api.EDRHuntressResponse {
	if groups == nil {
		groups = []api.Group{}
	}
	var attrs api.HuntressMatchAttributes
	if i.MatchAttributes != nil && i.MatchAttributes.Huntress != nil {
		attrs = *i.MatchAttributes.Copy().Huntress
	}
	return &api.EDRHuntressResponse{
		Id:                 i.ID,
		AccountId:          string(i.AccountID),
		CreatedAt:          i.CreatedAt.UTC(),
		CreatedBy:          i.CreatedBy,
		Enabled:            i.Enabled,
		Groups:             groups,
		LastSyncedAt:       i.LastSyncedAtTime(),
		LastSyncedInterval: i.LastSyncedInterval,
		MatchAttributes:    attrs,
		StaleGraceMinutes:  i.StaleGraceMinutes,
		StaleGraceNewPeers: i.StaleGraceNewPeers,
		SyncInterval:       i.SyncInterval,
		UpdatedAt:          i.UpdatedAt.UTC(),
	}
}

// ToFleetDMResponse converts the integration into its API response shape without secrets.
func (i *Integration) ToFleetDMResponse(groups []api.Group) *api.EDRFleetDMResponse {
	if groups == nil {
		groups = []api.Group{}
	}
	var attrs api.FleetDMMatchAttributes
	if i.MatchAttributes != nil && i.MatchAttributes.FleetDM != nil {
		attrs = *i.MatchAttributes.Copy().FleetDM
	}
	return &api.EDRFleetDMResponse{
		Id:                 i.ID,
		AccountId:          string(i.AccountID),
		ApiUrl:             i.APIURL,
		CreatedAt:          i.CreatedAt.UTC(),
		CreatedBy:          i.CreatedBy,
		Enabled:            i.Enabled,
		Groups:             groups,
		LastSyncedAt:       i.LastSyncedAtTime(),
		LastSyncedInterval: i.LastSyncedInterval,
		MatchAttributes:    attrs,
		StaleGraceMinutes:  i.StaleGraceMinutes,
		StaleGraceNewPeers: i.StaleGraceNewPeers,
		SyncInterval:       i.SyncInterval,
		UpdatedAt:          i.UpdatedAt.UTC(),
	}
}

// DeviceAttributes holds structured vendor attributes stored as JSON in Device.RawStatus
// so compliance rules can be re-evaluated immediately when match_attributes change.
type DeviceAttributes struct {
	// Intune
	ComplianceState string `json:"compliance_state,omitempty"`

	// SentinelOne
	ActiveThreats         int    `json:"active_threats,omitempty"`
	EncryptedApplications bool   `json:"encrypted_applications,omitempty"`
	FirewallEnabled       bool   `json:"firewall_enabled,omitempty"`
	Infected              bool   `json:"infected,omitempty"`
	IsActive              bool   `json:"is_active,omitempty"`
	IsUpToDate            bool   `json:"is_up_to_date,omitempty"`
	NetworkStatus         string `json:"network_status,omitempty"`
	OperationalState      string `json:"operational_state,omitempty"`

	// Huntress
	DefenderPolicyStatus string `json:"defender_policy_status,omitempty"`
	DefenderStatus       string `json:"defender_status,omitempty"`
	DefenderSubstatus    string `json:"defender_substatus,omitempty"`
	FirewallStatus       string `json:"firewall_status,omitempty"`

	// FleetDM
	DiskEncryptionEnabled   bool   `json:"disk_encryption_enabled,omitempty"`
	Status                  string `json:"status,omitempty"`
	FailingPoliciesCount    int    `json:"failing_policies_count,omitempty"`
	VulnerableSoftwareCount int    `json:"vulnerable_software_count,omitempty"`
	PassingPolicyIDs        []int  `json:"passing_policy_ids,omitempty"`
	FailingPolicyIDs        []int  `json:"failing_policy_ids,omitempty"`
}

// Device represents a cached compliance record synced from an EDR/MDM vendor.
type Device struct {
	AccountID    AccountID `gorm:"primaryKey"`
	Vendor       Vendor    `gorm:"primaryKey"`
	DeviceID     DeviceID  `gorm:"primaryKey"`
	SerialNumber string    `gorm:"index"`
	HardwareUUID string    `gorm:"index"`
	Hostname     string
	Compliant    bool `gorm:"not null"`
	ZtaScore     int  `gorm:"not null;default:-1"`
	LastSeen     *time.Time
	RawStatus    string    `gorm:"type:text"`
	SyncedAt     time.Time `gorm:"not null"`
}

// TableName returns the database table name for cached EDR devices.
func (Device) TableName() string {
	return "edr_devices"
}

// SetAttributes marshals attrs into Device.RawStatus.
func (d *Device) SetAttributes(attrs DeviceAttributes) error {
	raw, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	d.RawStatus = string(raw)
	return nil
}

// ParseAttributes decodes Device.RawStatus into DeviceAttributes.
func (d *Device) ParseAttributes() (DeviceAttributes, bool) {
	if d == nil || d.RawStatus == "" {
		return DeviceAttributes{}, false
	}
	var attrs DeviceAttributes
	if err := json.Unmarshal([]byte(d.RawStatus), &attrs); err != nil {
		return DeviceAttributes{}, false
	}
	return attrs, true
}

// PeerBypass represents an administrator-granted compliance bypass for a peer.
type PeerBypass struct {
	AccountID  AccountID `gorm:"primaryKey"`
	PeerID     PeerID    `gorm:"primaryKey"`
	BypassedBy string    `gorm:"not null;default:''"`
	CreatedAt  time.Time
}

// TableName returns the database table name for EDR peer compliance bypasses.
func (PeerBypass) TableName() string {
	return "edr_peer_bypasses"
}
