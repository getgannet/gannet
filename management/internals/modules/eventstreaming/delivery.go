package eventstreaming

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// errDisallowedDestinationIP indicates the resolved destination IP is blocked by outbound SSRF policy.
var errDisallowedDestinationIP = errors.New("event streaming destination IP address is not allowed")

const (
	defaultHTTPTimeout    = 10 * time.Second
	maxDrainResponseBytes = 4096
	maxRenderedBodyBytes  = 1 << 20 // 1 MiB
)

// Sender delivers a single audit StreamEvent to an external platform.
type Sender interface {
	Send(ctx context.Context, integration *Integration, event StreamEvent) error
}

type deliveryError struct {
	statusCode int
	retryable  bool
	msg        string
	cause      error
}

func (e *deliveryError) Error() string {
	if e.statusCode > 0 {
		return fmt.Sprintf("%s (status %d)", e.msg, e.statusCode)
	}
	if e.cause != nil {
		return fmt.Sprintf("%s: %v", e.msg, e.cause)
	}
	return e.msg
}

func (e *deliveryError) Unwrap() error {
	return e.cause
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, errDisallowedDestinationIP) {
		return false
	}
	var dErr *deliveryError
	if errors.As(err, &dErr) {
		return dErr.retryable
	}
	// Unknown transport errors are treated as transient.
	return true
}

func isRetryableHTTPStatus(statusCode int) bool {
	return statusCode == http.StatusRequestTimeout ||
		statusCode == http.StatusTooManyRequests ||
		statusCode >= http.StatusInternalServerError
}

func classifyHTTPResponse(platform Platform, resp *http.Response) error {
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return nil
	}

	return &deliveryError{
		statusCode: resp.StatusCode,
		retryable:  isRetryableHTTPStatus(resp.StatusCode),
		msg:        fmt.Sprintf("%s endpoint rejected event", platform),
	}
}

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s request failed: %w", urlErr.Op, sanitizeTransportError(urlErr.Err))
	}
	return err
}

func newDefaultHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = safeEventStreamingDialContext(timeout, allowPrivate)
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// safeEventStreamingDialContext resolves host once, verifies every resolved IP against
// the outbound SSRF policy, and dials the verified IP directly to prevent DNS rebinding.
func safeEventStreamingDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split event streaming host and port: %w", err)
		}
		if IsLocalhostHost(host) {
			return nil, errDisallowedDestinationIP
		}

		addrs, err := resolveDestinationIPs(ctx, host)
		if err != nil {
			return nil, err
		}

		for _, ip := range addrs {
			if IsDisallowedIP(ip, allowPrivate) {
				return nil, errDisallowedDestinationIP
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
		return nil, errors.New("no resolved IP addresses for event streaming host")
	}
}

func resolveDestinationIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal.Unmap()}, nil
	}

	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve event streaming host: %w", err)
	}
	if len(resolved) == 0 {
		return nil, errors.New("event streaming host resolved to no IP addresses")
	}

	normalized := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		normalized = append(normalized, ip.Unmap())
	}
	return normalized, nil
}

type routerSender struct {
	generic  Sender
	datadog  Sender
	s3       Sender
	firehose Sender
}

func newRouterSender(httpClient *http.Client, opts ValidationOptions) Sender {
	return &routerSender{
		generic:  newGenericHTTPSender(httpClient, opts),
		datadog:  newDatadogSender(httpClient, opts),
		s3:       newS3Sender(httpClient, opts),
		firehose: newFirehoseSender(httpClient, opts),
	}
}

func (s *routerSender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	switch integration.Platform {
	case PlatformGenericHTTP:
		return s.generic.Send(ctx, integration, event)
	case PlatformDatadog:
		return s.datadog.Send(ctx, integration, event)
	case PlatformS3:
		return s.s3.Send(ctx, integration, event)
	case PlatformFirehose:
		return s.firehose.Send(ctx, integration, event)
	default:
		return &deliveryError{
			retryable: false,
			msg:       fmt.Sprintf("unsupported platform %q", integration.Platform),
		}
	}
}
