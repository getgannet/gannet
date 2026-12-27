package edr

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	log "github.com/sirupsen/logrus"
)

// EnvAllowPrivateURLs allows FleetDM integrations to target private RFC1918/ULA/CGNAT addresses.
const EnvAllowPrivateURLs = "NB_EDR_ALLOW_PRIVATE_URLS"

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	falconCloudBaseURLs = map[string]string{
		"us-1":     "https://api.crowdstrike.com",
		"us-2":     "https://api.us-2.crowdstrike.com",
		"eu-1":     "https://api.eu-1.crowdstrike.com",
		"us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
		"us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
	}
)

// AllowPrivateURLsFromEnv reports whether NB_EDR_ALLOW_PRIVATE_URLS enables private
// RFC1918/ULA/CGNAT destinations for self-hosted EDR servers.
func AllowPrivateURLsFromEnv() bool {
	val := os.Getenv(EnvAllowPrivateURLs)
	if val == "" {
		return false
	}
	allowed, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvAllowPrivateURLs, err)
		return false
	}
	return allowed
}

// IsLocalhostHost reports whether host refers to localhost or a *.localhost name.
func IsLocalhostHost(host string) bool {
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return normalized == "localhost" || strings.HasSuffix(normalized, ".localhost")
}

// IsDisallowedIP reports whether ip is blocked by the EDR outbound SSRF policy.
// Invalid, loopback, unspecified, link-local, interface-local, and multicast addresses
// are unconditionally denied. Private RFC1918/ULA and CGNAT (100.64.0.0/10) addresses
// are denied unless allowPrivate is true.
func IsDisallowedIP(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() ||
		ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() {
		return true
	}
	if !allowPrivate && (ip.IsPrivate() || cgnatPrefix.Contains(ip)) {
		return true
	}
	return false
}

// FalconBaseURL returns the official CrowdStrike API base URL for cloudID.
func FalconBaseURL(cloudID string) (string, bool) {
	baseURL, ok := falconCloudBaseURLs[strings.ToLower(strings.TrimSpace(cloudID))]
	return baseURL, ok
}

// IsMaskedSecret reports whether val is empty or a masked secret sentinel.
func IsMaskedSecret(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == MaskValue {
		return true
	}
	if len(trimmed) < 4 {
		return false
	}
	for _, r := range trimmed {
		if r != '*' {
			return false
		}
	}
	return true
}

// ContainsControlChars reports whether s contains ASCII control characters.
func ContainsControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ValidateSentinelOneURL validates and normalizes a SentinelOne tenant console URL.
func ValidateSentinelOneURL(rawURL string) (string, error) {
	u, err := parseStrictHTTPSURL(rawURL, "SentinelOne API URL")
	if err != nil {
		return "", err
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", errors.New("SentinelOne API URL must use default HTTPS port 443")
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, ".sentinelone.net") || len(host) <= len(".sentinelone.net") {
		return "", errors.New("SentinelOne API URL host must be a *.sentinelone.net tenant domain")
	}
	prefix := strings.TrimSuffix(host, ".sentinelone.net")
	if strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") || strings.Contains(prefix, "..") {
		return "", errors.New("SentinelOne API URL host is invalid")
	}
	return normalizedBaseURL(u), nil
}

// ValidateFleetDMURL validates and normalizes a FleetDM server URL using the
// environment SSRF policy (NB_EDR_ALLOW_PRIVATE_URLS).
func ValidateFleetDMURL(rawURL string) (string, error) {
	return ValidateFleetDMURLWithOptions(rawURL, AllowPrivateURLsFromEnv())
}

// ValidateFleetDMURLWithOptions validates and normalizes a FleetDM server URL,
// rejecting localhost, loopback, unspecified, link-local, and multicast targets,
// and rejecting private/CGNAT literals unless allowPrivate is true.
func ValidateFleetDMURLWithOptions(rawURL string, allowPrivate bool) (string, error) {
	u, err := parseStrictHTTPSURL(rawURL, "FleetDM server URL")
	if err != nil {
		return "", err
	}
	host := strings.ToLower(u.Hostname())
	if IsLocalhostHost(host) {
		return "", errors.New("FleetDM server URL cannot target localhost")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsDisallowedIP(addr, allowPrivate) {
			return "", errors.New("FleetDM server URL destination IP address is not allowed")
		}
	}
	return normalizedBaseURL(u), nil
}

// ValidateIntuneTenantID validates an Azure AD / Entra ID tenant identifier.
func ValidateIntuneTenantID(tenantID string) error {
	trimmed := strings.TrimSpace(tenantID)
	if trimmed == "" {
		return errors.New("tenant_id is required")
	}
	if len(trimmed) > 255 || ContainsControlChars(trimmed) {
		return errors.New("tenant_id is invalid")
	}
	if strings.ContainsAny(trimmed, "/\\?#@ ") || strings.Contains(trimmed, "..") {
		return errors.New("tenant_id contains invalid characters")
	}
	return nil
}

func parseStrictHTTPSURL(rawURL, label string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%s is required", label)
	}
	if len(trimmed) > MaxURLLength {
		return nil, fmt.Errorf("%s must be at most %d bytes", label, MaxURLLength)
	}
	if ContainsControlChars(trimmed) {
		return nil, fmt.Errorf("%s contains invalid control characters", label)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", label, err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return nil, fmt.Errorf("%s must use https scheme", label)
	}
	if parsed.Hostname() == "" {
		return nil, fmt.Errorf("%s must include a host", label)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%s must not include embedded credentials", label)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("%s must not include query parameters or fragments", label)
	}
	if hasDotPathSegment(parsed.Path) || hasDotPathSegment(parsed.EscapedPath()) {
		return nil, fmt.Errorf("%s path must not contain dot segments", label)
	}
	return parsed, nil
}

func normalizedBaseURL(u *url.URL) string {
	cleaned := *u
	cleaned.Scheme = "https"
	cleaned.Host = strings.ToLower(cleaned.Host)
	cleaned.Path = strings.TrimRight(cleaned.Path, "/")
	cleaned.RawPath = ""
	cleaned.RawQuery = ""
	cleaned.Fragment = ""
	cleaned.User = nil
	return cleaned.String()
}

func hasDotPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// NeedsStoredCredentials reports whether an update payload omits or masks any vendor
// credential field and therefore requires loading stored credentials to merge.
func (i *Integration) NeedsStoredCredentials() bool {
	if i == nil {
		return true
	}
	if i.Credentials == nil {
		return true
	}
	switch i.Vendor {
	case VendorFalcon:
		return IsMaskedSecret(i.Credentials.ClientID) || IsMaskedSecret(i.Credentials.Secret)
	case VendorIntune:
		return IsMaskedSecret(i.Credentials.Secret)
	case VendorSentinelOne, VendorFleetDM:
		return IsMaskedSecret(i.Credentials.APIToken)
	case VendorHuntress:
		return IsMaskedSecret(i.Credentials.APIKey) || IsMaskedSecret(i.Credentials.APISecret)
	default:
		return true
	}
}

// MergeSecretsFrom preserves stored credentials on update when the vendor
// endpoint, cloud region, or tenant has not changed. Changing the destination
// endpoint with empty or masked credentials is rejected to prevent credential
// exfiltration to a different host.
func (i *Integration) MergeSecretsFrom(existing *Integration) error {
	if i == nil || existing == nil || i.Vendor != existing.Vendor {
		return nil
	}
	if i.Credentials == nil {
		i.Credentials = &Credentials{}
	}
	if existing.Credentials == nil {
		return nil
	}

	switch i.Vendor {
	case VendorFalcon:
		incomingCloud := strings.ToLower(strings.TrimSpace(i.CloudID))
		existingCloud := strings.ToLower(strings.TrimSpace(existing.CloudID))
		if incomingCloud != existingCloud {
			if IsMaskedSecret(i.Credentials.ClientID) || IsMaskedSecret(i.Credentials.Secret) {
				return errors.New("cannot reuse stored credentials when changing CrowdStrike cloud_id; provide client_id and secret for the new region")
			}
			return nil
		}
		if IsMaskedSecret(i.Credentials.ClientID) {
			i.Credentials.ClientID = existing.Credentials.ClientID
		}
		if IsMaskedSecret(i.Credentials.Secret) {
			i.Credentials.Secret = existing.Credentials.Secret
		}

	case VendorIntune:
		incomingTenant := strings.TrimSpace(i.TenantID)
		existingTenant := strings.TrimSpace(existing.TenantID)
		if !strings.EqualFold(incomingTenant, existingTenant) {
			if IsMaskedSecret(i.Credentials.Secret) {
				return errors.New("cannot reuse stored secret when changing Intune tenant_id; provide secret for the new tenant")
			}
			return nil
		}
		if IsMaskedSecret(i.Credentials.Secret) {
			i.Credentials.Secret = existing.Credentials.Secret
		}

	case VendorSentinelOne:
		incomingURL, err := ValidateSentinelOneURL(i.APIURL)
		if err != nil {
			return err
		}
		if incomingURL != existing.APIURL {
			if IsMaskedSecret(i.Credentials.APIToken) {
				return errors.New("cannot reuse stored api_token when changing SentinelOne api_url; provide api_token for the new endpoint")
			}
			return nil
		}
		if IsMaskedSecret(i.Credentials.APIToken) {
			i.Credentials.APIToken = existing.Credentials.APIToken
		}

	case VendorFleetDM:
		incomingURL, err := ValidateFleetDMURL(i.APIURL)
		if err != nil {
			return err
		}
		if incomingURL != existing.APIURL {
			if IsMaskedSecret(i.Credentials.APIToken) {
				return errors.New("cannot reuse stored api_token when changing FleetDM api_url; provide api_token for the new endpoint")
			}
			return nil
		}
		if IsMaskedSecret(i.Credentials.APIToken) {
			i.Credentials.APIToken = existing.Credentials.APIToken
		}

	case VendorHuntress:
		if IsMaskedSecret(i.Credentials.APIKey) {
			i.Credentials.APIKey = existing.Credentials.APIKey
		}
		if IsMaskedSecret(i.Credentials.APISecret) {
			i.Credentials.APISecret = existing.Credentials.APISecret
		}
	}

	return nil
}

// Validate normalizes and validates an EDR integration configuration.
func (i *Integration) Validate() error {
	if i == nil {
		return errors.New("integration is required")
	}
	if !i.Vendor.Valid() {
		return fmt.Errorf("unsupported EDR vendor %q", i.Vendor)
	}

	if err := i.validateCommonFields(); err != nil {
		return err
	}

	switch i.Vendor {
	case VendorFalcon:
		return i.validateFalcon()
	case VendorIntune:
		return i.validateIntune()
	case VendorSentinelOne:
		return i.validateSentinelOne()
	case VendorHuntress:
		return i.validateHuntress()
	case VendorFleetDM:
		return i.validateFleetDM()
	default:
		return fmt.Errorf("unsupported EDR vendor %q", i.Vendor)
	}
}

func (i *Integration) validateCommonFields() error {
	if len(i.Groups) == 0 {
		return errors.New("at least one group must be specified")
	}
	seen := make(map[GroupID]struct{}, len(i.Groups))
	normalized := make([]GroupID, 0, len(i.Groups))
	for _, g := range i.Groups {
		trimmed := GroupID(strings.TrimSpace(string(g)))
		if trimmed == "" {
			return errors.New("group ID cannot be empty")
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		normalized = append(normalized, trimmed)
	}
	i.Groups = normalized

	if i.SyncInterval == 0 {
		i.SyncInterval = DefaultSyncIntervalMinutes
	}
	if i.SyncInterval < MinSyncIntervalMinutes || i.SyncInterval > MaxSyncIntervalMinutes {
		return fmt.Errorf("sync_interval must be between %d and %d minutes", MinSyncIntervalMinutes, MaxSyncIntervalMinutes)
	}

	if i.LastSyncedInterval == 0 {
		i.LastSyncedInterval = DefaultLastSyncedIntervalHours
	}
	if i.LastSyncedInterval < MinLastSyncedIntervalHours || i.LastSyncedInterval > MaxLastSyncedIntervalHours {
		return fmt.Errorf("last_synced_interval must be between %d and %d hours", MinLastSyncedIntervalHours, MaxLastSyncedIntervalHours)
	}

	if i.StaleGraceMinutes < 0 || i.StaleGraceMinutes > MaxStaleGraceMinutes {
		return fmt.Errorf("stale_grace_minutes must be between 0 and %d", MaxStaleGraceMinutes)
	}
	if i.StaleGraceMinutes == 0 {
		i.StaleGraceNewPeers = false
	}

	if i.Credentials == nil {
		return errors.New("credentials are required")
	}
	return nil
}

func (i *Integration) validateFalcon() error {
	i.CloudID = strings.ToLower(strings.TrimSpace(i.CloudID))
	if _, ok := FalconBaseURL(i.CloudID); !ok {
		return fmt.Errorf("unsupported CrowdStrike cloud_id %q", i.CloudID)
	}
	if err := validateSecretField("client_id", i.Credentials.ClientID); err != nil {
		return err
	}
	if err := validateSecretField("secret", i.Credentials.Secret); err != nil {
		return err
	}
	if i.ZtaScoreThreshold < 0 || i.ZtaScoreThreshold > MaxZtaScore {
		return fmt.Errorf("zta_score_threshold must be between 0 and %d", MaxZtaScore)
	}
	i.Credentials.ClientID = strings.TrimSpace(i.Credentials.ClientID)
	i.Credentials.Secret = strings.TrimSpace(i.Credentials.Secret)
	return nil
}

func (i *Integration) validateIntune() error {
	if err := ValidateIntuneTenantID(i.TenantID); err != nil {
		return err
	}
	i.TenantID = strings.TrimSpace(i.TenantID)
	i.ClientID = strings.TrimSpace(i.ClientID)
	if i.ClientID == "" || ContainsControlChars(i.ClientID) {
		return errors.New("client_id is required")
	}
	if err := validateSecretField("secret", i.Credentials.Secret); err != nil {
		return err
	}
	i.Credentials.Secret = strings.TrimSpace(i.Credentials.Secret)
	return nil
}

func (i *Integration) validateSentinelOne() error {
	normalized, err := ValidateSentinelOneURL(i.APIURL)
	if err != nil {
		return err
	}
	i.APIURL = normalized
	if err := validateSecretField("api_token", i.Credentials.APIToken); err != nil {
		return err
	}
	i.Credentials.APIToken = strings.TrimSpace(i.Credentials.APIToken)
	if i.MatchAttributes != nil && i.MatchAttributes.SentinelOne != nil {
		attrs := i.MatchAttributes.SentinelOne
		if attrs.ActiveThreats != nil && *attrs.ActiveThreats < 0 {
			return errors.New("active_threats must be non-negative")
		}
		if attrs.NetworkStatus != nil {
			switch strings.ToLower(string(*attrs.NetworkStatus)) {
			case "connected", "disconnected", "quarantined":
			default:
				return fmt.Errorf("unsupported SentinelOne network_status %q", *attrs.NetworkStatus)
			}
		}
	}
	return nil
}

func (i *Integration) validateHuntress() error {
	if err := validateSecretField("api_key", i.Credentials.APIKey); err != nil {
		return err
	}
	if err := validateSecretField("api_secret", i.Credentials.APISecret); err != nil {
		return err
	}
	i.Credentials.APIKey = strings.TrimSpace(i.Credentials.APIKey)
	i.Credentials.APISecret = strings.TrimSpace(i.Credentials.APISecret)
	return nil
}

func (i *Integration) validateFleetDM() error {
	normalized, err := ValidateFleetDMURL(i.APIURL)
	if err != nil {
		return err
	}
	i.APIURL = normalized
	if err := validateSecretField("api_token", i.Credentials.APIToken); err != nil {
		return err
	}
	i.Credentials.APIToken = strings.TrimSpace(i.Credentials.APIToken)
	if i.MatchAttributes != nil && i.MatchAttributes.FleetDM != nil {
		attrs := i.MatchAttributes.FleetDM
		if attrs.FailingPoliciesCountMax != nil && *attrs.FailingPoliciesCountMax < 0 {
			return errors.New("failing_policies_count_max must be non-negative")
		}
		if attrs.VulnerableSoftwareCountMax != nil && *attrs.VulnerableSoftwareCountMax < 0 {
			return errors.New("vulnerable_software_count_max must be non-negative")
		}
		if attrs.RequiredPolicies != nil {
			for _, id := range *attrs.RequiredPolicies {
				if id <= 0 {
					return errors.New("required_policies IDs must be positive integers")
				}
			}
		}
	}
	return nil
}

func validateSecretField(name, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || IsMaskedSecret(trimmed) {
		return fmt.Errorf("%s is required", name)
	}
	if len(trimmed) > MaxSecretLength {
		return fmt.Errorf("%s must be at most %d bytes", name, MaxSecretLength)
	}
	if ContainsControlChars(trimmed) {
		return fmt.Errorf("%s contains invalid control characters", name)
	}
	return nil
}
