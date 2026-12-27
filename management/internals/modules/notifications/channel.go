package notifications

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	// MaskValue replaces sensitive credential values in API responses.
	MaskValue = "****"

	// MaxNameLength limits the optional channel name length.
	MaxNameLength = 255

	// MaxEmailRecipients bounds the number of recipients per email channel.
	MaxEmailRecipients = 100

	// MaxWebhookHeaders bounds the number of custom headers per webhook channel.
	MaxWebhookHeaders = 50

	// MaxURLLength limits webhook and Slack target URL lengths.
	MaxURLLength = 2048

	// MaxHeaderKeyLength limits custom HTTP header name lengths.
	MaxHeaderKeyLength = 128

	// MaxHeaderValueLength limits custom HTTP header value lengths.
	MaxHeaderValueLength = 4096

	// MaxTokenLength limits Slack API bot token lengths.
	MaxTokenLength = 1024

	slackIncomingHost = "hooks.slack.com"
	slackAPIHost      = "slack.com"
	slackAPIChatPath  = "/api/chat.postMessage"
)

// ChannelID uniquely identifies a notification channel.
type ChannelID string

// AccountID identifies the account that owns a notification channel.
type AccountID string

// ChannelType identifies the delivery transport for a notification channel.
type ChannelType string

const (
	ChannelTypeEmail   ChannelType = "email"
	ChannelTypeWebhook ChannelType = "webhook"
	ChannelTypeSlack   ChannelType = "slack"
)

// Valid reports whether t is a supported notification channel type.
func (t ChannelType) Valid() bool {
	switch t {
	case ChannelTypeEmail, ChannelTypeWebhook, ChannelTypeSlack:
		return true
	default:
		return false
	}
}

// EmailTarget holds target settings for an email notification channel.
type EmailTarget struct {
	Emails []string `json:"emails"`
}

// WebhookTarget holds target settings for a webhook notification channel.
type WebhookTarget struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// SlackTarget holds target settings for a Slack notification channel.
// It supports Incoming Webhooks (URL on hooks.slack.com) as well as Slack Web API
// chat.postMessage (URL on slack.com/api/chat.postMessage with Token and Channel).
type SlackTarget struct {
	URL     string            `json:"url"`
	Token   string            `json:"token,omitempty"`
	Channel string            `json:"channel,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// ChannelTarget stores the transport-specific target configuration for a channel.
type ChannelTarget struct {
	Email   *EmailTarget   `json:"email,omitempty"`
	Webhook *WebhookTarget `json:"webhook,omitempty"`
	Slack   *SlackTarget   `json:"slack,omitempty"`
}

// Channel represents a persisted notification channel belonging to an account.
type Channel struct {
	ID              ChannelID      `gorm:"primaryKey"`
	AccountID       AccountID      `gorm:"index;not null"`
	Name            string         `gorm:"not null;default:''"`
	Type            ChannelType    `gorm:"not null"`
	Enabled         bool           `gorm:"not null"`
	EventTypes      []EventType    `gorm:"serializer:json"`
	ConfigEncrypted string         `gorm:"column:config;type:text"`
	Target          *ChannelTarget `gorm:"-"`
	ConfigCorrupted bool           `gorm:"-"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TableName returns the database table name for notification channels.
func (Channel) TableName() string {
	return "notification_channels"
}

// ChannelRequest is the JSON request payload for creating or updating a channel.
type ChannelRequest struct {
	Name       string          `json:"name,omitempty"`
	Type       ChannelType     `json:"type"`
	Target     json.RawMessage `json:"target,omitempty"`
	EventTypes []EventType     `json:"event_types"`
	Enabled    bool            `json:"enabled"`
}

// ChannelResponse is the JSON response payload returned by the REST API.
type ChannelResponse struct {
	ID         string      `json:"id"`
	Name       string      `json:"name,omitempty"`
	Type       ChannelType `json:"type"`
	Target     any         `json:"target,omitempty"`
	EventTypes []EventType `json:"event_types"`
	Enabled    bool        `json:"enabled"`
}

// ToChannel converts a JSON API request into a Channel domain object.
func (r *ChannelRequest) ToChannel() (*Channel, error) {
	ch := &Channel{
		Name:       strings.TrimSpace(r.Name),
		Type:       r.Type,
		Enabled:    r.Enabled,
		EventTypes: slices.Clone(r.EventTypes),
	}

	raw := strings.TrimSpace(string(r.Target))
	if raw == "" || raw == "null" {
		return ch, nil
	}

	switch r.Type {
	case ChannelTypeEmail:
		var target EmailTarget
		if err := json.Unmarshal(r.Target, &target); err != nil {
			return nil, fmt.Errorf("parse email target: %w", err)
		}
		ch.Target = &ChannelTarget{Email: &target}
	case ChannelTypeWebhook:
		var target WebhookTarget
		if err := json.Unmarshal(r.Target, &target); err != nil {
			return nil, fmt.Errorf("parse webhook target: %w", err)
		}
		ch.Target = &ChannelTarget{Webhook: &target}
	case ChannelTypeSlack:
		var target SlackTarget
		if err := json.Unmarshal(r.Target, &target); err != nil {
			return nil, fmt.Errorf("parse slack target: %w", err)
		}
		ch.Target = &ChannelTarget{Slack: &target}
	default:
		return nil, fmt.Errorf("unsupported channel type %q", r.Type)
	}

	return ch, nil
}

// ToAPIResponse converts a channel into its masked API response shape.
func (c *Channel) ToAPIResponse() *ChannelResponse {
	masked := c.MaskedCopy()
	eventTypes := masked.EventTypes
	if eventTypes == nil {
		eventTypes = []EventType{}
	}

	resp := &ChannelResponse{
		ID:         string(masked.ID),
		Name:       masked.Name,
		Type:       masked.Type,
		EventTypes: eventTypes,
		Enabled:    masked.Enabled,
	}

	if masked.Target != nil {
		switch masked.Type {
		case ChannelTypeEmail:
			if masked.Target.Email != nil && len(masked.Target.Email.Emails) > 0 {
				resp.Target = masked.Target.Email
			}
		case ChannelTypeWebhook:
			if masked.Target.Webhook != nil && masked.Target.Webhook.URL != "" {
				resp.Target = masked.Target.Webhook
			}
		case ChannelTypeSlack:
			if masked.Target.Slack != nil && masked.Target.Slack.URL != "" {
				resp.Target = masked.Target.Slack
			}
		}
	}

	return resp
}

// Copy returns a deep copy of the channel.
func (c *Channel) Copy() *Channel {
	if c == nil {
		return nil
	}
	cp := *c
	cp.EventTypes = slices.Clone(c.EventTypes)
	if c.Target != nil {
		t := &ChannelTarget{}
		if c.Target.Email != nil {
			t.Email = &EmailTarget{
				Emails: slices.Clone(c.Target.Email.Emails),
			}
		}
		if c.Target.Webhook != nil {
			t.Webhook = &WebhookTarget{
				URL:     c.Target.Webhook.URL,
				Headers: maps.Clone(c.Target.Webhook.Headers),
			}
		}
		if c.Target.Slack != nil {
			t.Slack = &SlackTarget{
				URL:     c.Target.Slack.URL,
				Token:   c.Target.Slack.Token,
				Channel: c.Target.Slack.Channel,
				Headers: maps.Clone(c.Target.Slack.Headers),
			}
		}
		cp.Target = t
	}
	return &cp
}

// MaskedCopy returns a deep copy of the channel with secret target values masked.
func (c *Channel) MaskedCopy() *Channel {
	cp := c.Copy()
	if cp == nil || cp.Target == nil {
		return cp
	}

	if cp.Target.Webhook != nil {
		cp.Target.Webhook.URL = MaskURLCredentials(cp.Target.Webhook.URL)
		cp.Target.Webhook.Headers = MaskHeaders(cp.Target.Webhook.Headers)
	}

	if cp.Target.Slack != nil {
		cp.Target.Slack.URL = MaskSlackURL(cp.Target.Slack.URL)
		if cp.Target.Slack.Token != "" {
			cp.Target.Slack.Token = MaskValue
		}
		cp.Target.Slack.Headers = MaskHeaders(cp.Target.Slack.Headers)
	}

	return cp
}

// HasDeliveryTarget reports whether the channel has a configured destination to deliver to.
func (c *Channel) HasDeliveryTarget() bool {
	if c == nil || c.Target == nil {
		return false
	}
	switch c.Type {
	case ChannelTypeEmail:
		return c.Target.Email != nil && len(c.Target.Email.Emails) > 0
	case ChannelTypeWebhook:
		return c.Target.Webhook != nil && strings.TrimSpace(c.Target.Webhook.URL) != ""
	case ChannelTypeSlack:
		return c.Target.Slack != nil && strings.TrimSpace(c.Target.Slack.URL) != ""
	default:
		return false
	}
}

// SubscribesTo reports whether the channel subscribes to any of the given event types.
func (c *Channel) SubscribesTo(eventType EventType) bool {
	return slices.Contains(c.EventTypes, eventType)
}

// HasMaskedPlaceholders reports an error if the channel target contains masked
// credential placeholders that cannot be resolved without a decryptable prior record.
func (c *Channel) HasMaskedPlaceholders() error {
	if c == nil || c.Target == nil {
		return nil
	}
	switch c.Type {
	case ChannelTypeWebhook:
		if c.Target.Webhook == nil {
			return nil
		}
		if urlContainsMask(c.Target.Webhook.URL) || headersContainMaskedSentinel(c.Target.Webhook.Headers, nil) {
			return errors.New("stored webhook credentials cannot be decrypted; provide fresh credentials")
		}
	case ChannelTypeSlack:
		if c.Target.Slack == nil {
			return nil
		}
		if urlContainsMask(c.Target.Slack.URL) ||
			strings.Contains(c.Target.Slack.URL, MaskValue) ||
			strings.TrimSpace(c.Target.Slack.Token) == MaskValue ||
			headersContainMaskedSentinel(c.Target.Slack.Headers, nil) {
			return errors.New("stored slack credentials cannot be decrypted; provide fresh credentials")
		}
	}
	return nil
}

// MergeSecretsFrom preserves stored secret values when an update submits masked
// placeholders or omits unchanged credentials for the same endpoint URL.
// Changing the target URL while retaining masked credential placeholders is
// rejected so secrets cannot be exfiltrated to a different endpoint.
func (c *Channel) MergeSecretsFrom(existing *Channel) error {
	if c == nil || existing == nil || c.Type != existing.Type {
		return nil
	}
	if c.Target == nil || existing.Target == nil {
		return nil
	}

	switch c.Type {
	case ChannelTypeWebhook:
		if c.Target.Webhook != nil && existing.Target.Webhook != nil {
			return mergeWebhookSecrets(c.Target.Webhook, existing.Target.Webhook)
		}
	case ChannelTypeSlack:
		if c.Target.Slack != nil && existing.Target.Slack != nil {
			return mergeSlackSecrets(c.Target.Slack, existing.Target.Slack)
		}
	}
	return nil
}

func mergeWebhookSecrets(incoming, existing *WebhookTarget) error {
	incoming.URL = strings.TrimSpace(incoming.URL)
	if incoming.URL != "" && incoming.URL == MaskURLCredentials(existing.URL) {
		incoming.URL = existing.URL
	}

	if incoming.URL != existing.URL {
		if urlContainsMask(incoming.URL) || headersContainMaskedSentinel(incoming.Headers, existing.Headers) {
			return errors.New("cannot reuse masked credentials when changing webhook URL; provide credentials for the new endpoint")
		}
		return nil
	}

	if incoming.Headers == nil {
		if len(existing.Headers) > 0 {
			incoming.Headers = maps.Clone(existing.Headers)
		}
		return nil
	}
	incoming.Headers = mergeMaskedHeaders(incoming.Headers, existing.Headers)
	return nil
}

func mergeSlackSecrets(incoming, existing *SlackTarget) error {
	incoming.URL = strings.TrimSpace(incoming.URL)
	incoming.Token = strings.TrimSpace(incoming.Token)
	if incoming.URL != "" && incoming.URL == MaskSlackURL(existing.URL) {
		incoming.URL = existing.URL
	}

	if incoming.URL != existing.URL {
		if urlContainsMask(incoming.URL) ||
			strings.Contains(incoming.URL, MaskValue) ||
			incoming.Token == MaskValue ||
			headersContainMaskedSentinel(incoming.Headers, existing.Headers) {
			return errors.New("cannot reuse masked credentials when changing slack URL; provide credentials for the new endpoint")
		}
		return nil
	}

	if existing.Token != "" && (incoming.Token == "" || incoming.Token == MaskValue) {
		incoming.Token = existing.Token
	}
	if incoming.Headers == nil {
		if len(existing.Headers) > 0 {
			incoming.Headers = maps.Clone(existing.Headers)
		}
		return nil
	}
	incoming.Headers = mergeMaskedHeaders(incoming.Headers, existing.Headers)
	return nil
}

func urlContainsMask(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.User == nil {
		return false
	}
	if parsed.User.Username() == MaskValue {
		return true
	}
	if pass, ok := parsed.User.Password(); ok && pass == MaskValue {
		return true
	}
	return false
}

var sensitiveHeaderKeywords = []string{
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
	"signature",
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

func headersContainMaskedSentinel(incoming, existing map[string]string) bool {
	if len(incoming) == 0 {
		return false
	}
	existingByLower := make(map[string]string, len(existing))
	for k, v := range existing {
		existingByLower[strings.ToLower(k)] = v
	}

	for k, v := range incoming {
		trimmed := strings.TrimSpace(v)
		if trimmed == MaskValue || trimmed == "Basic "+MaskValue || trimmed == "Bearer "+MaskValue {
			return true
		}
		if prev, ok := existingByLower[strings.ToLower(k)]; ok && isSensitiveHeader(k) && isMaskedHeaderValue(k, v, prev) {
			return true
		}
	}
	return false
}

func mergeMaskedHeaders(incoming, existing map[string]string) map[string]string {
	if len(incoming) == 0 {
		return incoming
	}
	existingByLower := make(map[string]string, len(existing))
	for k, v := range existing {
		existingByLower[strings.ToLower(k)] = v
	}

	merged := make(map[string]string, len(incoming))
	for k, v := range incoming {
		if prev, ok := existingByLower[strings.ToLower(k)]; ok && isMaskedHeaderValue(k, v, prev) {
			merged[k] = prev
		} else {
			merged[k] = v
		}
	}
	return merged
}

func isMaskedHeaderValue(key, incoming, existing string) bool {
	trimmed := strings.TrimSpace(incoming)
	if trimmed == MaskValue {
		return true
	}
	if isSensitiveHeader(key) && trimmed == MaskHeaderValue(key, existing) {
		return true
	}
	if strings.EqualFold(key, "authorization") {
		if trimmed == "Basic "+MaskValue && strings.HasPrefix(existing, "Basic ") {
			return true
		}
		if trimmed == "Bearer "+MaskValue && strings.HasPrefix(existing, "Bearer ") {
			return true
		}
	}
	return false
}

// MaskHeaders returns a copy of headers with sensitive header values masked
// while leaving non-secret custom headers visible for display and round-trip updates.
func MaskHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	masked := make(map[string]string, len(headers))
	for k, v := range headers {
		if isSensitiveHeader(k) {
			masked[k] = MaskHeaderValue(k, v)
		} else {
			masked[k] = v
		}
	}
	return masked
}

// MaskHeaderValue masks a single header value while preserving standard
// Authorization scheme prefixes expected by the dashboard UI.
func MaskHeaderValue(key, value string) string {
	if strings.EqualFold(key, "authorization") {
		switch {
		case strings.HasPrefix(value, "Basic "):
			return "Basic " + MaskValue
		case strings.HasPrefix(value, "Bearer "):
			return "Bearer " + MaskValue
		}
	}
	return MaskValue
}

// MaskURLCredentials replaces embedded userinfo credentials in a URL, including
// both username:password and username-only token forms.
func MaskURLCredentials(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.User == nil {
		return rawURL
	}
	var maskedUser string
	if _, hasPassword := parsed.User.Password(); hasPassword {
		maskedUser = parsed.User.Username() + ":" + MaskValue
	} else if parsed.User.Username() != "" {
		maskedUser = MaskValue
	} else {
		return rawURL
	}

	copyURL := *parsed
	copyURL.User = nil
	withoutUser := copyURL.String()
	schemeSep := "://"
	if idx := strings.Index(withoutUser, schemeSep); idx >= 0 {
		prefix := withoutUser[:idx+len(schemeSep)]
		rest := withoutUser[idx+len(schemeSep):]
		return prefix + maskedUser + "@" + rest
	}
	return rawURL
}

// MaskSlackURL masks the secret token segment of a Slack incoming webhook URL
// while keeping the URL syntactically valid for UI display and round-trip updates.
func MaskSlackURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return MaskValue
	}
	if strings.EqualFold(parsed.Hostname(), slackAPIHost) {
		return MaskURLCredentials(rawURL)
	}
	trimmedPath := strings.Trim(parsed.Path, "/")
	segments := strings.Split(trimmedPath, "/")
	if len(segments) >= 2 && segments[len(segments)-1] != "" {
		segments[len(segments)-1] = MaskValue
	}
	maskedPath := "/" + strings.Join(segments, "/")
	return fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, maskedPath)
}

// Validate normalizes and validates a notification channel configuration.
func (c *Channel) Validate(opts ValidationOptions) error {
	if !c.Type.Valid() {
		return fmt.Errorf("invalid channel type %q", c.Type)
	}

	c.Name = strings.TrimSpace(c.Name)
	if utf8.RuneCountInString(c.Name) > MaxNameLength {
		return fmt.Errorf("channel name must be at most %d characters", MaxNameLength)
	}
	if ContainsControlChars(c.Name) {
		return errors.New("channel name contains invalid control characters")
	}

	if err := c.validateAndNormalizeEventTypes(); err != nil {
		return err
	}

	if c.Target == nil {
		return nil
	}

	switch c.Type {
	case ChannelTypeEmail:
		return c.validateEmailTarget()
	case ChannelTypeWebhook:
		return c.validateWebhookTarget(opts)
	case ChannelTypeSlack:
		return c.validateSlackTarget(opts)
	default:
		return fmt.Errorf("unsupported channel type %q", c.Type)
	}
}

func (c *Channel) validateAndNormalizeEventTypes() error {
	if len(c.EventTypes) == 0 {
		c.EventTypes = []EventType{}
		return nil
	}

	seen := make(map[EventType]struct{}, len(c.EventTypes))
	normalized := make([]EventType, 0, len(c.EventTypes))
	for _, et := range c.EventTypes {
		trimmed := EventType(strings.TrimSpace(string(et)))
		if !IsValidEventType(trimmed) {
			return fmt.Errorf("unsupported notification event type %q", et)
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		normalized = append(normalized, trimmed)
	}
	c.EventTypes = normalized
	return nil
}

func (c *Channel) validateEmailTarget() error {
	if c.Target.Email == nil {
		return errors.New("email target configuration is required")
	}
	if len(c.Target.Email.Emails) > MaxEmailRecipients {
		return fmt.Errorf("email channel cannot have more than %d recipients", MaxEmailRecipients)
	}

	seen := make(map[string]struct{}, len(c.Target.Email.Emails))
	normalized := make([]string, 0, len(c.Target.Email.Emails))
	for _, raw := range c.Target.Email.Emails {
		addr, err := ValidateEmailAddress(raw)
		if err != nil {
			return err
		}
		lower := strings.ToLower(addr)
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		normalized = append(normalized, addr)
	}
	c.Target.Email.Emails = normalized
	if len(normalized) == 0 {
		c.Target = nil
	}
	return nil
}

func (c *Channel) validateWebhookTarget(opts ValidationOptions) error {
	if c.Target.Webhook == nil {
		return errors.New("webhook target configuration is required")
	}
	c.Target.Webhook.URL = strings.TrimSpace(c.Target.Webhook.URL)
	if c.Target.Webhook.URL == "" {
		c.Target = nil
		return nil
	}
	if err := ValidateWebhookURL(c.Target.Webhook.URL, opts.AllowInsecureHTTP); err != nil {
		return err
	}
	if err := ValidateHeaders(c.Target.Webhook.Headers); err != nil {
		return err
	}
	return nil
}

func (c *Channel) validateSlackTarget(opts ValidationOptions) error {
	if c.Target.Slack == nil {
		return errors.New("slack target configuration is required")
	}
	c.Target.Slack.URL = strings.TrimSpace(c.Target.Slack.URL)
	c.Target.Slack.Token = strings.TrimSpace(c.Target.Slack.Token)
	c.Target.Slack.Channel = strings.TrimSpace(c.Target.Slack.Channel)

	if c.Target.Slack.URL == "" {
		c.Target = nil
		return nil
	}
	if err := ValidateSlackURL(c.Target.Slack.URL, opts); err != nil {
		return err
	}
	if ContainsCRLF(c.Target.Slack.Token) {
		return errors.New("slack token contains invalid line break characters")
	}
	if len(c.Target.Slack.Token) > MaxTokenLength {
		return fmt.Errorf("slack token must be at most %d bytes", MaxTokenLength)
	}
	if ContainsCRLF(c.Target.Slack.Channel) {
		return errors.New("slack channel contains invalid line break characters")
	}
	if utf8.RuneCountInString(c.Target.Slack.Channel) > MaxNameLength {
		return fmt.Errorf("slack channel must be at most %d characters", MaxNameLength)
	}
	if err := ValidateHeaders(c.Target.Slack.Headers); err != nil {
		return err
	}
	if IsSlackAPITarget(c.Target.Slack.URL) {
		hasBearer := hasAuthorizationHeader(c.Target.Slack.Headers)
		if c.Target.Slack.Token == "" && !hasBearer {
			return errors.New("slack API target requires a bot token or Authorization header")
		}
		if c.Target.Slack.Channel == "" {
			return errors.New("slack API target requires a target channel")
		}
	}
	return nil
}

// ValidateEmailAddress checks that raw is a single RFC 5322 email address without CR/LF characters.
func ValidateEmailAddress(raw string) (string, error) {
	if ContainsCRLF(raw) {
		return "", errors.New("email address contains invalid line break characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("email address cannot be empty")
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid email address %q: %w", trimmed, err)
	}
	// Require a bare addr-spec rather than a display name wrapper to avoid header smuggling.
	if parsed.Name != "" || parsed.Address != trimmed {
		return "", fmt.Errorf("email address %q must be a plain address without display name", trimmed)
	}
	parts := strings.Split(parsed.Address, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return "", fmt.Errorf("invalid email address %q", trimmed)
	}
	return parsed.Address, nil
}

// ValidateWebhookURL checks that rawURL is a valid HTTP(S) webhook URL.
// HTTPS is required unless allowInsecureHTTP is true.
func ValidateWebhookURL(rawURL string, allowInsecureHTTP bool) error {
	if len(rawURL) > MaxURLLength {
		return fmt.Errorf("webhook URL must be at most %d bytes", MaxURLLength)
	}
	if ContainsCRLF(rawURL) {
		return errors.New("webhook URL contains invalid line break characters")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse webhook URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return errors.New("webhook URL must use https scheme")
	}
	if parsed.Hostname() == "" {
		return errors.New("webhook URL must include a host")
	}
	return nil
}

// ValidateSlackURL validates a Slack Incoming Webhook or chat.postMessage API URL.
func ValidateSlackURL(rawURL string, opts ValidationOptions) error {
	if len(rawURL) > MaxURLLength {
		return fmt.Errorf("slack URL must be at most %d bytes", MaxURLLength)
	}
	if ContainsCRLF(rawURL) {
		return errors.New("slack URL contains invalid line break characters")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse slack URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(opts.AllowInsecureHTTP && scheme == "http") {
		return errors.New("slack URL must use https scheme")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return errors.New("slack URL must include a host")
	}
	if hasDotPathSegment(parsed.Path) || hasDotPathSegment(parsed.EscapedPath()) {
		return errors.New("slack URL path must not contain dot segments")
	}
	if opts.AllowCustomSlackHost {
		return nil
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return errors.New("slack URL must use default HTTPS port 443")
	}
	switch host {
	case slackIncomingHost:
		trimmed := strings.Trim(parsed.Path, "/")
		segments := strings.Split(trimmed, "/")
		if len(segments) < 2 {
			return errors.New("slack incoming webhook URL must target https://hooks.slack.com/services/")
		}
		for _, seg := range segments {
			if seg == "" {
				return errors.New("slack incoming webhook URL contains empty path segments")
			}
		}
		switch segments[0] {
		case "services":
			if len(segments) < 4 {
				return errors.New("slack incoming webhook URL is missing webhook token path")
			}
		case "workflows", "triggers":
			if len(segments) < 3 {
				return errors.New("slack incoming webhook URL is missing webhook token path")
			}
		default:
			return errors.New("slack incoming webhook URL must target https://hooks.slack.com/services/")
		}
		return nil
	case slackAPIHost:
		if parsed.Path != slackAPIChatPath {
			return fmt.Errorf("slack API URL must target https://%s%s", slackAPIHost, slackAPIChatPath)
		}
		return nil
	default:
		return errors.New("slack URL host must be hooks.slack.com or slack.com")
	}
}

func hasDotPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// IsSlackAPITarget reports whether rawURL targets Slack's chat.postMessage Web API.
func IsSlackAPITarget(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), slackAPIHost) && parsed.Path == slackAPIChatPath ||
		strings.HasSuffix(parsed.Path, slackAPIChatPath)
}

// ValidateHeaders checks custom HTTP header names and values for syntax, length,
// case-insensitive duplicates, and injection safety.
func ValidateHeaders(headers map[string]string) error {
	if len(headers) > MaxWebhookHeaders {
		return fmt.Errorf("webhook cannot define more than %d headers", MaxWebhookHeaders)
	}
	seenLower := make(map[string]struct{}, len(headers))
	for k, v := range headers {
		if k == "" {
			return errors.New("header name cannot be empty")
		}
		if len(k) > MaxHeaderKeyLength {
			return fmt.Errorf("header name %q must be at most %d bytes", k, MaxHeaderKeyLength)
		}
		if len(v) > MaxHeaderValueLength {
			return fmt.Errorf("header %q value must be at most %d bytes", k, MaxHeaderValueLength)
		}
		if !isValidHeaderName(k) {
			return fmt.Errorf("invalid HTTP header name %q", k)
		}
		if ContainsCRLF(v) {
			return fmt.Errorf("header %q contains invalid line break characters", k)
		}
		lower := strings.ToLower(k)
		if _, dup := seenLower[lower]; dup {
			return fmt.Errorf("duplicate HTTP header name %q", k)
		}
		seenLower[lower] = struct{}{}
	}
	return nil
}

func isValidHeaderName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isTokenPunct := strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isAlphaNum && !isTokenPunct {
			return false
		}
	}
	return len(name) > 0
}

func hasAuthorizationHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, "authorization") && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// ContainsCRLF reports whether s contains CR or LF characters.
func ContainsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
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

// EventMeta returns safe audit metadata for channel mutations without leaking credentials.
func (c *Channel) EventMeta() map[string]any {
	meta := map[string]any{
		"channel_id": string(c.ID),
		"type":       string(c.Type),
		"enabled":    c.Enabled,
	}
	if c.Name != "" {
		meta["name"] = c.Name
	}
	return meta
}

// NewNotFoundError returns the standard not-found status error for a channel ID.
func NewNotFoundError(id ChannelID) error {
	return status.Errorf(status.NotFound, "notification channel %s not found", id)
}
