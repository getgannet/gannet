package manager

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

const (
	notificationUserAgent = "Gannet-Notifications/1.0"
	maxResponseReadBytes  = 4096
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	// errDisallowedWebhookIP indicates the resolved destination IP is blocked by SSRF policy.
	errDisallowedWebhookIP = errors.New("webhook destination IP address is not allowed")
)

// WebhookSender delivers audit notifications as HTTP POST JSON requests.
type WebhookSender struct {
	client    *http.Client
	allowHTTP bool
}

// NewWebhookSender creates a WebhookSender with the given timeout, HTTP scheme policy,
// and private network policy. An optional custom client may be supplied for testing.
func NewWebhookSender(timeout time.Duration, allowHTTP, allowPrivate bool, client *http.Client) *WebhookSender {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: safeWebhookDialContext(timeout, allowPrivate),
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
			CheckRedirect: refuseRedirects,
		}
	}
	return &WebhookSender{
		client:    client,
		allowHTTP: allowHTTP,
	}
}

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// safeWebhookDialContext resolves the host once, verifies every resolved IP against
// the SSRF allow/deny policy, and dials the verified IP directly to prevent DNS rebinding.
func safeWebhookDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split webhook host and port: %w", err)
		}

		addrs, err := resolveWebhookIPs(ctx, host)
		if err != nil {
			return nil, err
		}

		for _, ip := range addrs {
			if isDisallowedWebhookIP(ip, allowPrivate) {
				return nil, errDisallowedWebhookIP
			}
		}

		var lastErr error
		for _, ip := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("no resolved IP addresses for webhook host")
	}
}

func resolveWebhookIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal.Unmap()}, nil
	}

	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve webhook host: %w", err)
	}
	if len(resolved) == 0 {
		return nil, errors.New("webhook host resolved to no IP addresses")
	}

	normalized := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		normalized = append(normalized, ip.Unmap())
	}
	return normalized, nil
}

func isDisallowedWebhookIP(ip netip.Addr, allowPrivate bool) bool {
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

// Send delivers payload to the webhook URL configured on channel.
func (s *WebhookSender) Send(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error {
	if channel.Target == nil || channel.Target.Webhook == nil || channel.Target.Webhook.URL == "" {
		return newPermanentError(errors.New("webhook channel target URL is not configured"))
	}

	target := channel.Target.Webhook
	if err := notifications.ValidateWebhookURL(target.URL, s.allowHTTP); err != nil {
		return newPermanentError(err)
	}
	if err := notifications.ValidateHeaders(target.Headers); err != nil {
		return newPermanentError(err)
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return newPermanentError(fmt.Errorf("marshal webhook payload: %w", err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(body))
	if err != nil {
		return newPermanentError(sanitizeTransportError("create webhook request", err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", notificationUserAgent)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		sanitized := sanitizeTransportError("send webhook request", err)
		if errors.Is(err, errDisallowedWebhookIP) {
			return newPermanentError(sanitized)
		}
		return newRetryableError(sanitized)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseReadBytes))
		_ = resp.Body.Close()
	}()

	return classifyHTTPStatus("webhook", resp.StatusCode)
}

func classifyHTTPStatus(transportName string, statusCode int) error {
	if statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices {
		return nil
	}
	err := fmt.Errorf("%s endpoint returned HTTP %d", transportName, statusCode)
	if statusCode == http.StatusRequestTimeout || statusCode == http.StatusTooManyRequests || statusCode >= http.StatusInternalServerError {
		return newRetryableError(err)
	}
	return newPermanentError(err)
}
