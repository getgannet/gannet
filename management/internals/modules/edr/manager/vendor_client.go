package manager

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
)

const (
	defaultVendorHTTPTimeout = 30 * time.Second
	maxVendorResponseBytes   = 16 << 20 // 16 MiB
	maxVendorPaginationPages = 100
)

// errDisallowedVendorIP indicates the resolved destination IP is blocked by outbound SSRF policy.
var errDisallowedVendorIP = errors.New("vendor destination IP address is not allowed")

// VendorClient fetches device compliance records from an external EDR/MDM vendor API.
type VendorClient interface {
	FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error)
}

// VendorRegistry maps each supported EDR vendor to its concrete API client.
type VendorRegistry map[edr.Vendor]VendorClient

// NewDefaultVendorRegistry builds the production registry for all 5 supported EDR/MDM vendors.
func NewDefaultVendorRegistry(httpClient *http.Client) VendorRegistry {
	if httpClient == nil {
		httpClient = newSecureHTTPClient(defaultVendorHTTPTimeout)
	}
	return VendorRegistry{
		edr.VendorFalcon:      NewFalconClient(httpClient),
		edr.VendorIntune:      NewIntuneClient(httpClient),
		edr.VendorSentinelOne: NewSentinelOneClient(httpClient),
		edr.VendorHuntress:    NewHuntressClient(httpClient),
		edr.VendorFleetDM:     NewFleetDMClient(httpClient),
	}
}

func newSecureHTTPClient(timeout time.Duration) *http.Client {
	return newSecureHTTPClientWithPolicy(timeout, edr.AllowPrivateURLsFromEnv())
}

func newSecureHTTPClientWithPolicy(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultVendorHTTPTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = safeVendorDialContext(timeout, allowPrivate)
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// safeVendorDialContext resolves host once, verifies every resolved IP against the SSRF policy,
// and dials the verified IP directly so DNS rebinding cannot redirect to an internal address.
func safeVendorDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split vendor host and port: %w", err)
		}
		if edr.IsLocalhostHost(host) {
			return nil, errDisallowedVendorIP
		}

		addrs, err := resolveVendorIPs(ctx, host)
		if err != nil {
			return nil, err
		}

		for _, ip := range addrs {
			if edr.IsDisallowedIP(ip, allowPrivate) {
				return nil, errDisallowedVendorIP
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
		return nil, errors.New("no resolved IP addresses for vendor host")
	}
}

func resolveVendorIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal.Unmap()}, nil
	}

	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve vendor host: %w", err)
	}
	if len(resolved) == 0 {
		return nil, errors.New("vendor host resolved to no IP addresses")
	}

	normalized := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		normalized = append(normalized, ip.Unmap())
	}
	return normalized, nil
}

// ensureNoRedirectClient wraps or clones client so redirects are always refused
// and Authorization headers can never be forwarded to an unintended host.
func ensureNoRedirectClient(client *http.Client) *http.Client {
	if client == nil {
		return newSecureHTTPClient(defaultVendorHTTPTimeout)
	}
	cp := *client
	cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

// sanitizeHTTPError strips *url.Error wrappers so request URLs, query parameters,
// or credential-bearing endpoints are never leaked into logs or error strings.
func sanitizeHTTPError(op string, err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return fmt.Errorf("%s: %w", op, err)
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	limited := io.LimitReader(r, maxVendorResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if int64(len(data)) > maxVendorResponseBytes {
		return nil, fmt.Errorf("response body exceeded %d bytes limit", maxVendorResponseBytes)
	}
	return data, nil
}

func checkVendorHTTPStatus(vendor edr.Vendor, op string, resp *http.Response) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%s %s: unexpected redirect status %d", vendor, op, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP status %d", vendor, op, resp.StatusCode)
	}
	return nil
}

func parseFlexTime(raw string) *time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}
