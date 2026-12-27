package eventstreaming

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"

	log "github.com/sirupsen/logrus"
)

const (
	// MaskedValue replaces secret config values in API responses.
	MaskedValue = "****"

	// EnvAllowInsecureHTTP allows plain http:// destination URLs when set to a truthy boolean.
	EnvAllowInsecureHTTP = "NB_EVENT_STREAMING_ALLOW_INSECURE_HTTP"

	// EnvAllowPrivateURLs allows private RFC1918/ULA/CGNAT destinations (for example LAN MinIO or SIEMs)
	// when set to a truthy boolean. Loopback, link-local/IMDS, unspecified, and multicast remain denied.
	EnvAllowPrivateURLs = "NB_EVENT_STREAMING_ALLOW_PRIVATE_URLS"

	cfgKeyAPIKey             = "api_key"
	cfgKeyAPIURL             = "api_url"
	cfgKeySite               = "site"
	cfgKeyAccessKey          = "access_key"
	cfgKeyAccessKeyID        = "access_key_id"
	cfgKeySecretKey          = "secret_key"
	cfgKeySecretAccessKey    = "secret_access_key"
	cfgKeySessionToken       = "session_token"
	cfgKeyBucketName         = "bucket_name"
	cfgKeyStreamName         = "stream_name"
	cfgKeyDeliveryStreamName = "delivery_stream_name"
	cfgKeyRegion             = "region"
	cfgKeyEndpoint           = "endpoint"
	cfgKeyPrefix             = "prefix"
	cfgKeyURL                = "url"
	cfgKeyHeaders            = "headers"
	cfgKeyBodyTemplate       = "body_template"

	authSchemeBasic  = "Basic "
	authSchemeBearer = "Bearer "

	maxBodyTemplateBytes = 64 << 10 // 64 KiB
	maxHeadersJSONBytes  = 16 << 10 // 16 KiB
	maxHeaderCount       = 64
	maxHeaderNameBytes   = 256
	maxHeaderValueBytes  = 4096
)

var (
	awsRegionRe = regexp.MustCompile(`^[a-z0-9-]+$`)
	hostnameRe  = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	datadogRegionSites = map[string]string{
		"us":      "datadoghq.com",
		"us1":     "datadoghq.com",
		"eu":      "datadoghq.eu",
		"eu1":     "datadoghq.eu",
		"us3":     "us3.datadoghq.com",
		"us5":     "us5.datadoghq.com",
		"ap1":     "ap1.datadoghq.com",
		"us1-fed": "ddog-gov.com",
		"gov":     "ddog-gov.com",
	}

	secretConfigKeys = map[string]struct{}{
		cfgKeyAPIKey:          {},
		cfgKeySecretKey:       {},
		cfgKeySecretAccessKey: {},
		cfgKeySessionToken:    {},
		"token":               {},
		"auth_token":          {},
		"password":            {},
		"secret":              {},
	}

	sensitiveHeaderKeywords = []string{
		"authorization",
		"token",
		"secret",
		"password",
		"credential",
		"api-key",
		"apikey",
		"x-api_key",
		"x-auth",
		"x-access-key",
		"x-key",
		"cookie",
	}
)

// ValidationOptions controls URL and config validation behavior.
type ValidationOptions struct {
	AllowInsecureHTTP bool
	AllowPrivateURLs  bool
}

// DefaultValidationOptions returns validation options derived from environment variables.
func DefaultValidationOptions() ValidationOptions {
	return ValidationOptions{
		AllowInsecureHTTP: allowInsecureHTTPFromEnv(),
		AllowPrivateURLs:  allowPrivateURLsFromEnv(),
	}
}

func allowInsecureHTTPFromEnv() bool {
	val := os.Getenv(EnvAllowInsecureHTTP)
	if val == "" {
		return false
	}
	allowed, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvAllowInsecureHTTP, err)
		return false
	}
	return allowed
}

func allowPrivateURLsFromEnv() bool {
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

// IsDisallowedIP reports whether ip is blocked by the event streaming outbound SSRF policy.
// Invalid, loopback, unspecified, link-local (including cloud IMDS 169.254.169.254),
// interface-local, and multicast addresses are unconditionally denied. Private RFC1918/ULA
// and CGNAT (100.64.0.0/10) addresses are denied unless allowPrivate is true.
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

// ResolveDatadogSite resolves a Datadog site or region shorthand (e.g. "us", "eu", "us3")
// into its Datadog intake domain.
func ResolveDatadogSite(site, region string) (string, error) {
	if s := strings.TrimSpace(site); s != "" {
		if err := validateHostname(s); err != nil {
			return "", fmt.Errorf("datadog site: %w", err)
		}
		return s, nil
	}
	if r := strings.ToLower(strings.TrimSpace(region)); r != "" {
		if mapped, ok := datadogRegionSites[r]; ok {
			return mapped, nil
		}
		return "", fmt.Errorf("datadog region %q is unsupported (use us, eu, us3, us5, ap1, or us1-fed)", region)
	}
	return "", errors.New("datadog api_url, site, or region is required")
}

// ValidateConfig checks that cfg contains valid, complete settings for platform.
func ValidateConfig(platform Platform, cfg map[string]string, opts ValidationOptions) error {
	if !platform.Valid() {
		return fmt.Errorf("unsupported event streaming platform %q", platform)
	}
	if len(cfg) == 0 {
		return errors.New("integration config is required")
	}

	switch platform {
	case PlatformDatadog:
		return validateDatadogConfig(cfg, opts)
	case PlatformS3:
		return validateS3Config(cfg, opts)
	case PlatformFirehose:
		return validateFirehoseConfig(cfg, opts)
	case PlatformGenericHTTP:
		return validateGenericHTTPConfig(cfg, opts)
	default:
		return fmt.Errorf("unsupported event streaming platform %q", platform)
	}
}

func validateDatadogConfig(cfg map[string]string, opts ValidationOptions) error {
	if strings.TrimSpace(cfg[cfgKeyAPIKey]) == "" {
		return errors.New("datadog api_key is required")
	}
	if cfg[cfgKeyAPIKey] == MaskedValue {
		return errors.New("datadog api_key must not be a masked placeholder")
	}

	apiURL := strings.TrimSpace(cfg[cfgKeyAPIURL])
	site := strings.TrimSpace(cfg[cfgKeySite])
	region := strings.TrimSpace(cfg[cfgKeyRegion])
	if apiURL == "" && site == "" && region == "" {
		return errors.New("datadog api_url, site, or region is required")
	}
	if apiURL != "" {
		if err := validateDestinationURL(apiURL, opts); err != nil {
			return fmt.Errorf("datadog api_url: %w", err)
		}
	}
	if site != "" || region != "" {
		if _, err := ResolveDatadogSite(site, region); err != nil {
			return err
		}
	}
	return nil
}

func validateS3Config(cfg map[string]string, opts ValidationOptions) error {
	bucket := strings.TrimSpace(cfg[cfgKeyBucketName])
	if bucket == "" {
		return errors.New("s3 bucket_name is required")
	}
	if strings.ContainsAny(bucket, " \t\r\n/\\?#@:") || strings.Contains(bucket, "..") {
		return errors.New("s3 bucket_name contains invalid characters")
	}

	if err := validateAWSCommon(cfg, opts); err != nil {
		return fmt.Errorf("s3: %w", err)
	}
	return nil
}

func validateFirehoseConfig(cfg map[string]string, opts ValidationOptions) error {
	stream := firstNonEmpty(cfg[cfgKeyStreamName], cfg[cfgKeyDeliveryStreamName])
	if stream == "" {
		return errors.New("firehose stream_name is required")
	}
	if strings.ContainsAny(stream, " \t\r\n") {
		return errors.New("firehose stream_name contains invalid characters")
	}

	if err := validateAWSCommon(cfg, opts); err != nil {
		return fmt.Errorf("firehose: %w", err)
	}
	return nil
}

func validateAWSCommon(cfg map[string]string, opts ValidationOptions) error {
	region := strings.TrimSpace(cfg[cfgKeyRegion])
	if region == "" {
		return errors.New("region is required")
	}
	if !awsRegionRe.MatchString(region) {
		return errors.New("region contains invalid characters")
	}

	accessKey := firstNonEmpty(cfg[cfgKeyAccessKey], cfg[cfgKeyAccessKeyID])
	if accessKey == "" {
		return errors.New("access_key is required")
	}
	if accessKey == MaskedValue {
		return errors.New("access_key must not be a masked placeholder")
	}

	secretKey := firstNonEmpty(cfg[cfgKeySecretKey], cfg[cfgKeySecretAccessKey])
	if secretKey == "" {
		return errors.New("secret_key is required")
	}
	if secretKey == MaskedValue {
		return errors.New("secret_key must not be a masked placeholder")
	}

	if strings.TrimSpace(cfg[cfgKeySessionToken]) == MaskedValue {
		return errors.New("session_token must not be a masked placeholder")
	}

	if endpoint := strings.TrimSpace(cfg[cfgKeyEndpoint]); endpoint != "" {
		if err := validateDestinationURL(endpoint, opts); err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
	}
	return nil
}

func validateGenericHTTPConfig(cfg map[string]string, opts ValidationOptions) error {
	rawURL := strings.TrimSpace(cfg[cfgKeyURL])
	if rawURL == "" {
		return errors.New("generic_http url is required")
	}
	if err := validateDestinationURL(rawURL, opts); err != nil {
		return fmt.Errorf("generic_http url: %w", err)
	}

	if rawHeaders := strings.TrimSpace(cfg[cfgKeyHeaders]); rawHeaders != "" {
		headers, err := parseAndValidateHeaders(rawHeaders)
		if err != nil {
			return fmt.Errorf("generic_http headers: %w", err)
		}
		for k, v := range headers {
			if isSensitiveHeader(k) && isMaskedHeaderValue(v) {
				return fmt.Errorf("generic_http headers: header %q must not be a masked placeholder", k)
			}
		}
	}

	if bodyTpl := cfg[cfgKeyBodyTemplate]; bodyTpl != "" {
		if _, err := parseBodyTemplate(bodyTpl); err != nil {
			return fmt.Errorf("generic_http body_template: %w", err)
		}
	}
	return nil
}

func validateDestinationURL(raw string, opts ValidationOptions) error {
	if strings.ContainsAny(raw, "\r\n") {
		return errors.New("URL must not contain control characters")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse URL: %w", err)
	}
	if parsed.User != nil {
		return errors.New("URL must not contain embedded user credentials")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !opts.AllowInsecureHTTP {
			return errors.New("URL must use https scheme")
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return errors.New("URL must include a hostname")
	}
	if strings.ContainsAny(host, " \t") {
		return errors.New("URL hostname contains whitespace")
	}
	if !opts.AllowInsecureHTTP && IsLocalhostHost(host) {
		return errors.New("URL cannot target localhost")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		// Allow loopback literals only when AllowInsecureHTTP is explicitly set for local tests;
		// otherwise enforce strict outbound SSRF policy at validation time too.
		if !opts.AllowInsecureHTTP && IsDisallowedIP(addr, opts.AllowPrivateURLs) {
			return errors.New("URL destination IP address is not allowed")
		}
	}
	return nil
}

func validateHostname(host string) error {
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@ \t\r\n") || strings.Contains(host, "..") {
		return errors.New("must be a valid hostname without scheme or path")
	}
	if !hostnameRe.MatchString(host) || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return errors.New("must be a valid hostname")
	}
	return nil
}

func parseAndValidateHeaders(raw string) (map[string]string, error) {
	if len(raw) > maxHeadersJSONBytes {
		return nil, fmt.Errorf("headers JSON exceeds maximum size of %d bytes", maxHeadersJSONBytes)
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(raw), &headers); err != nil {
		return nil, fmt.Errorf("must be a JSON object of string key-value pairs: %w", err)
	}
	if len(headers) > maxHeaderCount {
		return nil, fmt.Errorf("too many headers (max %d)", maxHeaderCount)
	}
	for k, v := range headers {
		if strings.TrimSpace(k) == "" {
			return nil, errors.New("header name must not be empty")
		}
		if len(k) > maxHeaderNameBytes {
			return nil, fmt.Errorf("header name exceeds maximum length of %d bytes", maxHeaderNameBytes)
		}
		if len(v) > maxHeaderValueBytes {
			return nil, fmt.Errorf("header %q value exceeds maximum length of %d bytes", k, maxHeaderValueBytes)
		}
		if strings.ContainsAny(k, "\r\n:") {
			return nil, fmt.Errorf("header name %q contains invalid characters", k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("header %q value contains invalid characters", k)
		}
	}
	return headers, nil
}

func parseBodyTemplate(raw string) (*template.Template, error) {
	if len(raw) > maxBodyTemplateBytes {
		return nil, fmt.Errorf("body template exceeds maximum size of %d bytes", maxBodyTemplateBytes)
	}
	tpl, err := template.New("event_body").Option("missingkey=zero").Parse(raw)
	if err != nil {
		return nil, err
	}
	if len(tpl.Templates()) > 1 {
		return nil, errors.New("sub-template definitions are not allowed")
	}
	if tpl.Tree != nil && tpl.Tree.Root != nil {
		if err := rejectTemplateNodes(tpl.Tree.Root); err != nil {
			return nil, err
		}
	}
	return tpl, nil
}

func rejectTemplateNodes(node parse.Node) error {
	if node == nil {
		return nil
	}
	switch n := node.(type) {
	case *parse.TemplateNode:
		return errors.New("template invocations are not allowed")
	case *parse.ListNode:
		if n == nil {
			return nil
		}
		for _, child := range n.Nodes {
			if err := rejectTemplateNodes(child); err != nil {
				return err
			}
		}
	case *parse.IfNode:
		if err := rejectTemplateNodes(n.List); err != nil {
			return err
		}
		return rejectTemplateNodes(n.ElseList)
	case *parse.RangeNode:
		if err := rejectTemplateNodes(n.List); err != nil {
			return err
		}
		return rejectTemplateNodes(n.ElseList)
	case *parse.WithNode:
		if err := rejectTemplateNodes(n.List); err != nil {
			return err
		}
		return rejectTemplateNodes(n.ElseList)
	}
	return nil
}

// MaskConfig returns a copy of cfg with all secret fields and sensitive HTTP headers masked.
func MaskConfig(platform Platform, cfg map[string]string) map[string]string {
	masked := make(map[string]string, len(cfg))
	for k, v := range cfg {
		if isSecretConfigKey(k) {
			if v != "" {
				masked[k] = MaskedValue
			} else {
				masked[k] = ""
			}
			continue
		}
		if platform == PlatformGenericHTTP && k == cfgKeyHeaders && strings.TrimSpace(v) != "" {
			masked[k] = maskHeadersJSON(v)
			continue
		}
		masked[k] = v
	}
	return masked
}

// MergeConfig merges an incoming update config with existing stored config so omitted
// or masked secret values do not overwrite stored credentials. When the destination
// endpoint changes, stored secrets and headers are never carried over so write-only
// credentials cannot be redirected to a new host.
func MergeConfig(platform Platform, existing, incoming map[string]string) (map[string]string, error) {
	if len(incoming) == 0 {
		return maps.Clone(existing), nil
	}

	merged := make(map[string]string, len(existing)+len(incoming))
	for k, v := range incoming {
		merged[k] = v
	}

	if destinationChanged(platform, existing, incoming) {
		if err := rejectMaskedOnDestinationChange(platform, incoming); err != nil {
			return nil, err
		}
		// Copy only non-secret, non-credential, non-header fields omitted from partial updates.
		for k, oldVal := range existing {
			if isSecretConfigKey(k) || k == cfgKeyAccessKey || k == cfgKeyAccessKeyID || (platform == PlatformGenericHTTP && k == cfgKeyHeaders) {
				continue
			}
			if _, present := merged[k]; !present {
				if hasReplacementAWSAlias(k, merged) {
					continue
				}
				merged[k] = oldVal
			}
		}
		return merged, nil
	}

	// Preserve existing secret keys when omitted or sent back masked.
	// Optional session_token can be explicitly cleared with "".
	for k, oldVal := range existing {
		if oldVal == "" {
			continue
		}
		if k == cfgKeySessionToken {
			newVal, present := merged[k]
			if !present || newVal == MaskedValue {
				merged[k] = oldVal
			}
			continue
		}
		if isSecretConfigKey(k) || k == cfgKeyAccessKey || k == cfgKeyAccessKeyID {
			newVal, present := merged[k]
			if !present || newVal == "" || newVal == MaskedValue {
				// Avoid restoring an alias key if the caller supplied the other AWS alias.
				if hasReplacementAWSAlias(k, merged) {
					continue
				}
				merged[k] = oldVal
			}
		}
	}

	// Preserve non-secret fields omitted from partial updates (explicit empty strings
	// such as clearing body_template are respected).
	for k, oldVal := range existing {
		if _, present := merged[k]; !present {
			if hasReplacementAWSAlias(k, merged) {
				continue
			}
			merged[k] = oldVal
		}
	}

	if platform == PlatformGenericHTTP {
		if err := mergeGenericHTTPHeaders(existing, merged); err != nil {
			return nil, err
		}
	}

	return merged, nil
}

func destinationChanged(platform Platform, existing, incoming map[string]string) bool {
	changed := func(key string) bool {
		newVal, present := incoming[key]
		if !present {
			return false
		}
		return strings.TrimSpace(newVal) != strings.TrimSpace(existing[key])
	}

	switch platform {
	case PlatformGenericHTTP:
		return changed(cfgKeyURL)
	case PlatformDatadog:
		return changed(cfgKeyAPIURL) || changed(cfgKeySite) || changed(cfgKeyRegion)
	case PlatformS3, PlatformFirehose:
		return changed(cfgKeyEndpoint)
	default:
		return false
	}
}

func rejectMaskedOnDestinationChange(platform Platform, incoming map[string]string) error {
	for k, v := range incoming {
		if (isSecretConfigKey(k) || k == cfgKeyAccessKey || k == cfgKeyAccessKeyID) && v == MaskedValue {
			return fmt.Errorf("%s must be provided when changing destination endpoint", k)
		}
	}
	if platform == PlatformGenericHTTP {
		if rawHeaders := strings.TrimSpace(incoming[cfgKeyHeaders]); rawHeaders != "" {
			headers, err := parseAndValidateHeaders(rawHeaders)
			if err != nil {
				return fmt.Errorf("generic_http headers: %w", err)
			}
			for k, v := range headers {
				if isMaskedHeaderValue(v) {
					return fmt.Errorf("header %q must be provided when changing destination endpoint", k)
				}
			}
		}
	}
	return nil
}

func hasReplacementAWSAlias(key string, incoming map[string]string) bool {
	switch key {
	case cfgKeyAccessKey:
		v := incoming[cfgKeyAccessKeyID]
		return v != "" && v != MaskedValue
	case cfgKeyAccessKeyID:
		v := incoming[cfgKeyAccessKey]
		return v != "" && v != MaskedValue
	case cfgKeySecretKey:
		v := incoming[cfgKeySecretAccessKey]
		return v != "" && v != MaskedValue
	case cfgKeySecretAccessKey:
		v := incoming[cfgKeySecretKey]
		return v != "" && v != MaskedValue
	case cfgKeyStreamName:
		return strings.TrimSpace(incoming[cfgKeyDeliveryStreamName]) != ""
	case cfgKeyDeliveryStreamName:
		return strings.TrimSpace(incoming[cfgKeyStreamName]) != ""
	default:
		return false
	}
}

func mergeGenericHTTPHeaders(existing, merged map[string]string) error {
	rawIncoming, hasIncoming := merged[cfgKeyHeaders]
	if !hasIncoming || strings.TrimSpace(rawIncoming) == "" {
		return nil
	}

	inHeaders, err := parseAndValidateHeaders(rawIncoming)
	if err != nil {
		return fmt.Errorf("generic_http headers: %w", err)
	}

	rawExisting := strings.TrimSpace(existing[cfgKeyHeaders])
	if rawExisting == "" {
		return nil
	}
	oldHeaders, err := parseAndValidateHeaders(rawExisting)
	if err != nil {
		return fmt.Errorf("parse existing generic_http headers: %w", err)
	}

	// Build a case-insensitive lookup of existing headers.
	oldByLower := make(map[string]string, len(oldHeaders))
	for k, v := range oldHeaders {
		oldByLower[strings.ToLower(k)] = v
	}

	changed := false
	for k, v := range inHeaders {
		if !isMaskedHeaderValue(v) {
			continue
		}
		if oldVal, ok := oldByLower[strings.ToLower(k)]; ok && oldVal != "" {
			inHeaders[k] = oldVal
			changed = true
		}
	}

	if changed {
		encoded, err := json.Marshal(inHeaders)
		if err != nil {
			return fmt.Errorf("marshal merged headers: %w", err)
		}
		merged[cfgKeyHeaders] = string(encoded)
	}
	return nil
}

func isSecretConfigKey(key string) bool {
	_, ok := secretConfigKeys[strings.ToLower(key)]
	return ok
}

func isSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range sensitiveHeaderKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func maskHeaderValue(value string) string {
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, authSchemeBasic) {
		return authSchemeBasic + MaskedValue
	}
	if strings.HasPrefix(value, authSchemeBearer) {
		return authSchemeBearer + MaskedValue
	}
	return MaskedValue
}

func isMaskedHeaderValue(value string) bool {
	return value == MaskedValue ||
		value == authSchemeBasic+MaskedValue ||
		value == authSchemeBearer+MaskedValue
}

func maskHeadersJSON(raw string) string {
	var headers map[string]string
	if err := json.Unmarshal([]byte(raw), &headers); err != nil {
		return MaskedValue
	}
	for k, v := range headers {
		if isSensitiveHeader(k) {
			headers[k] = maskHeaderValue(v)
		}
	}
	encoded, err := json.Marshal(headers)
	if err != nil {
		return MaskedValue
	}
	return string(encoded)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
