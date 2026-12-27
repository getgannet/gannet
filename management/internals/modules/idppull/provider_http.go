package idppull

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultProviderHTTPTimeout    = 30 * time.Second
	defaultMaxResponseBytes       = 10 << 20 // 10 MiB
	defaultMaxPaginationPages     = 500
	defaultGroupMemberConcurrency = 5
	maxSanitizedErrorLen          = 256
)

const (
	googleOAuthHost       = "oauth2.googleapis.com"
	googleOAuthEndpoint   = "https://oauth2.googleapis.com/token"
	googleDirectoryHost   = "admin.googleapis.com"
	googleDirectoryPrefix = "/admin/directory/v1"
	googleDirectoryBase   = "https://admin.googleapis.com/admin/directory/v1"

	azureComTokenHost  = "login.microsoftonline.com"
	azureComGraphHost  = "graph.microsoft.com"
	azureComGraphScope = "https://graph.microsoft.com/.default"

	azureUSTokenHost  = "login.microsoftonline.us"
	azureUSGraphHost  = "graph.microsoft.us"
	azureUSGraphScope = "https://graph.microsoft.us/.default"

	azureGraphPrefix = "/v1.0"
)

// TestEndpoints overrides provider base URLs for local httptest servers in tests.
// Production callers must leave this nil so strict HTTPS and host allowlists apply.
type TestEndpoints struct {
	GoogleTokenURL         string
	GoogleDirectoryBaseURL string
	AzureTokenBaseURL      string
	AzureGraphBaseURL      string
}

// ProviderClientOptions configures the outbound HTTP client for IdP pull providers.
type ProviderClientOptions struct {
	HTTPClient       *http.Client
	Timeout          time.Duration
	MaxResponseBytes int64
	MaxPages         int
	TestEndpoints    *TestEndpoints
	Now              func() time.Time
}

// ProviderClient implements Fetcher for Google Workspace and Microsoft Entra ID.
type ProviderClient struct {
	httpClient       *http.Client
	maxResponseBytes int64
	maxPages         int
	testEndpoints    *TestEndpoints
	now              func() time.Time
}

// NewProviderClient creates a hardened HTTP client for pulling directory snapshots
// from Google Workspace and Microsoft Entra ID.
func NewProviderClient(opts ProviderClientOptions) *ProviderClient {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultProviderHTTPTimeout
	}

	var client *http.Client
	if opts.HTTPClient != nil {
		cp := *opts.HTTPClient
		cp.CheckRedirect = refuseRedirects
		if cp.Timeout <= 0 {
			cp.Timeout = timeout
		}
		client = &cp
	} else {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		client = &http.Client{
			Timeout:       timeout,
			Transport:     transport,
			CheckRedirect: refuseRedirects,
		}
	}

	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}

	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = defaultMaxPaginationPages
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &ProviderClient{
		httpClient:       client,
		maxResponseBytes: maxResp,
		maxPages:         maxPages,
		testEndpoints:    opts.TestEndpoints,
		now:              nowFn,
	}
}

func refuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

type endpointExpectation struct {
	scheme     string
	host       string
	pathPrefix string
}

func validateEndpointURL(rawURL string, expected endpointExpectation) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid provider endpoint URL")
	}
	if parsed.Opaque != "" {
		return nil, errors.New("provider URL must not be opaque")
	}
	if !strings.EqualFold(parsed.Scheme, expected.scheme) {
		return nil, fmt.Errorf("disallowed provider URL scheme %q", parsed.Scheme)
	}
	if parsed.User != nil {
		return nil, errors.New("provider URL must not contain userinfo")
	}
	if !strings.EqualFold(parsed.Host, expected.host) {
		return nil, fmt.Errorf("disallowed provider host %q", parsed.Host)
	}
	if strings.Contains(parsed.Path, "..") {
		return nil, errors.New("provider URL path must not contain traversal segments")
	}
	if expected.pathPrefix != "" && !strings.HasPrefix(parsed.Path, expected.pathPrefix) {
		return nil, errors.New("provider URL path escapes allowed prefix")
	}
	return parsed, nil
}

func (c *ProviderClient) doValidatedRequest(
	ctx context.Context,
	method string,
	rawURL string,
	expected endpointExpectation,
	body io.Reader,
	headers map[string]string,
) ([]byte, error) {
	if _, err := validateEndpointURL(rawURL, expected); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, errors.New("build provider HTTP request")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("provider returned disallowed redirect (status %d)", resp.StatusCode)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("provider request rejected (status %d)", resp.StatusCode)
	}

	data, err := readBoundedBody(resp.Body, c.maxResponseBytes)
	if err != nil {
		return nil, err
	}

	return data, nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("provider response exceeded maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

// SanitizeError removes raw URLs and bounds error strings so credentials, query tokens,
// and sensitive details are never written to logs or sync log entries.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	cleaned := sanitizeTransportError(err).Error()
	cleaned = strings.ReplaceAll(cleaned, "\r", " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	cleaned = strings.TrimSpace(cleaned)
	if utf8.RuneCountInString(cleaned) > maxSanitizedErrorLen {
		runes := []rune(cleaned)
		cleaned = string(runes[:maxSanitizedErrorLen])
	}
	return cleaned
}

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		inner := sanitizeTransportError(urlErr.Err)
		if inner == nil {
			return fmt.Errorf("%s request failed", urlErr.Op)
		}
		return fmt.Errorf("%s request failed: %w", urlErr.Op, inner)
	}
	return err
}

func parseTestBaseURL(raw string, label string) (string, endpointExpectation, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", endpointExpectation{}, fmt.Errorf("invalid test %s URL", label)
	}
	return trimmed, endpointExpectation{
		scheme:     parsed.Scheme,
		host:       parsed.Host,
		pathPrefix: parsed.Path,
	}, nil
}

func shouldFetchGroupMembers(groupName string, groupPrefixes, userGroupPrefixes []string) bool {
	if len(groupPrefixes) == 0 {
		return true
	}
	if matchesAnyPrefix(groupName, groupPrefixes) {
		return true
	}
	if len(userGroupPrefixes) > 0 && matchesAnyPrefix(groupName, userGroupPrefixes) {
		return true
	}
	return false
}

func matchesAnyPrefix(name string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// fetchGroupMembersConcurrent fetches group memberships for matching groups using
// a bounded worker pool, cancelling remaining work on the first error.
func fetchGroupMembersConcurrent(
	ctx context.Context,
	groups []RemoteGroup,
	groupPrefixes []string,
	userGroupPrefixes []string,
	maxWorkers int,
	fetchFn func(ctx context.Context, groupID string) ([]string, error),
) error {
	targets := make([]int, 0, len(groups))
	for idx := range groups {
		if shouldFetchGroupMembers(groups[idx].Name, groupPrefixes, userGroupPrefixes) {
			targets = append(targets, idx)
		}
	}
	if len(targets) == 0 {
		return nil
	}

	if maxWorkers <= 0 {
		maxWorkers = defaultGroupMemberConcurrency
	}
	workers := min(maxWorkers, len(targets))

	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, len(targets))
	for _, idx := range targets {
		jobs <- idx
	}
	close(jobs)

	results := make([][]string, len(groups))
	var (
		errOnce  sync.Once
		firstErr error
		wg       sync.WaitGroup
	)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if fetchCtx.Err() != nil {
					return
				}
				members, err := fetchFn(fetchCtx, groups[idx].ExternalID)
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				results[idx] = members
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		return firstErr
	}

	for _, idx := range targets {
		groups[idx].MemberExternalIDs = results[idx]
	}
	return nil
}
