package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
)

const (
	falconScrollLimit = 500
	falconBatchSize   = 100
)

// FalconClient syncs devices and Zero Trust Assessment scores from CrowdStrike Falcon.
type FalconClient struct {
	httpClient  *http.Client
	baseURLHook func(cloudID string) (string, bool)
	maxPages    int
}

// NewFalconClient creates a CrowdStrike Falcon API client.
func NewFalconClient(httpClient *http.Client) *FalconClient {
	return &FalconClient{
		httpClient: ensureNoRedirectClient(httpClient),
		maxPages:   maxVendorPaginationPages,
	}
}

func (c *FalconClient) resolveBaseURL(cloudID string) (string, error) {
	if c.baseURLHook != nil {
		baseURL, ok := c.baseURLHook(cloudID)
		if !ok {
			return "", fmt.Errorf("unsupported CrowdStrike cloud_id %q", cloudID)
		}
		return strings.TrimRight(baseURL, "/"), nil
	}
	baseURL, ok := edr.FalconBaseURL(cloudID)
	if !ok {
		return "", fmt.Errorf("unsupported CrowdStrike cloud_id %q", cloudID)
	}
	return baseURL, nil
}

// FetchDevices authenticates via OAuth2 client credentials and fetches CrowdStrike Falcon
// device details along with Zero Trust Assessment scores.
func (c *FalconClient) FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error) {
	if integration == nil || integration.Credentials == nil {
		return nil, errors.New("falcon integration credentials are required")
	}
	baseURL, err := c.resolveBaseURL(integration.CloudID)
	if err != nil {
		return nil, err
	}

	token, err := c.fetchAccessToken(ctx, baseURL, integration.Credentials.ClientID, integration.Credentials.Secret)
	if err != nil {
		return nil, err
	}

	deviceIDs, err := c.listDeviceIDs(ctx, baseURL, token)
	if err != nil {
		return nil, err
	}
	if len(deviceIDs) == 0 {
		return []*edr.Device{}, nil
	}

	hosts, err := c.fetchDeviceDetails(ctx, baseURL, token, deviceIDs)
	if err != nil {
		return nil, err
	}

	ztaScores, err := c.fetchZTAScores(ctx, baseURL, token, deviceIDs, integration.ZtaScoreThreshold > 0)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	devices := make([]*edr.Device, 0, len(hosts))
	for _, h := range hosts {
		if h.DeviceID == "" {
			continue
		}
		score, hasScore := ztaScores[h.DeviceID]
		if !hasScore {
			score = -1
		}
		contained := isFalconContained(h.Status)
		dev := &edr.Device{
			AccountID:    integration.AccountID,
			Vendor:       edr.VendorFalcon,
			DeviceID:     edr.DeviceID(h.DeviceID),
			SerialNumber: edr.NormalizeSerial(h.SerialNumber),
			HardwareUUID: edr.NormalizeUUID(h.SystemUUID),
			Hostname:     h.Hostname,
			Compliant:    !contained,
			ZtaScore:     score,
			LastSeen:     parseFlexTime(h.LastSeen),
			RawStatus:    h.Status,
			SyncedAt:     now,
		}
		devices = append(devices, dev)
	}
	return devices, nil
}

func isFalconContained(deviceStatus string) bool {
	s := strings.ToLower(strings.TrimSpace(deviceStatus))
	return s == "contained" || s == "containment_pending"
}

func (c *FalconClient) fetchAccessToken(ctx context.Context, baseURL, clientID, clientSecret string) (string, error) {
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"grant_type":    {"client_credentials"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", sanitizeHTTPError("create falcon token request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", sanitizeHTTPError("falcon oauth token request", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if err := checkVendorHTTPStatus(edr.VendorFalcon, "oauth token", resp); err != nil {
		return "", err
	}
	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("falcon oauth token: %w", err)
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode falcon oauth token: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return "", errors.New("falcon oauth token response missing access_token")
	}
	return tokenResp.AccessToken, nil
}

func (c *FalconClient) listDeviceIDs(ctx context.Context, baseURL, token string) ([]string, error) {
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = maxVendorPaginationPages
	}
	var allIDs []string
	offset := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{"limit": {fmt.Sprintf("%d", falconScrollLimit)}}
		if offset != "" {
			q.Set("offset", offset)
		}
		endpoint := baseURL + "/devices/queries/devices-scroll/v1?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create falcon device query request", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("falcon list devices", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorFalcon, "list devices", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("falcon list devices: %w", readErr)
		}

		var pageResp struct {
			Resources []string `json:"resources"`
			Meta      struct {
				Pagination struct {
					Offset string `json:"offset"`
					Total  int    `json:"total"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode falcon device list: %w", err)
		}
		allIDs = append(allIDs, pageResp.Resources...)
		nextOffset := pageResp.Meta.Pagination.Offset
		if nextOffset == "" || len(pageResp.Resources) == 0 || (pageResp.Meta.Pagination.Total > 0 && len(allIDs) >= pageResp.Meta.Pagination.Total) {
			return allIDs, nil
		}
		offset = nextOffset
	}
	return nil, fmt.Errorf("falcon list devices: pagination exceeded %d pages limit", maxPages)
}

type falconHost struct {
	DeviceID     string `json:"device_id"`
	Hostname     string `json:"hostname"`
	SerialNumber string `json:"serial_number"`
	SystemUUID   string `json:"system_uuid"`
	LastSeen     string `json:"last_seen"`
	Status       string `json:"status"`
}

func (c *FalconClient) fetchDeviceDetails(ctx context.Context, baseURL, token string, deviceIDs []string) ([]falconHost, error) {
	var allHosts []falconHost
	for start := 0; start < len(deviceIDs); start += falconBatchSize {
		end := start + falconBatchSize
		if end > len(deviceIDs) {
			end = len(deviceIDs)
		}
		payload, err := json.Marshal(map[string][]string{"ids": deviceIDs[start:end]})
		if err != nil {
			return nil, fmt.Errorf("marshal falcon device batch: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/devices/entities/devices/v2", bytes.NewReader(payload))
		if err != nil {
			return nil, sanitizeHTTPError("create falcon device details request", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("falcon device details", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorFalcon, "device details", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("falcon device details: %w", readErr)
		}

		var detailsResp struct {
			Resources []falconHost `json:"resources"`
		}
		if err := json.Unmarshal(body, &detailsResp); err != nil {
			return nil, fmt.Errorf("decode falcon device details: %w", err)
		}
		allHosts = append(allHosts, detailsResp.Resources...)
	}
	return allHosts, nil
}

func (c *FalconClient) fetchZTAScores(ctx context.Context, baseURL, token string, deviceIDs []string, required bool) (map[string]int, error) {
	scores := make(map[string]int, len(deviceIDs))
	for start := 0; start < len(deviceIDs); start += falconBatchSize {
		end := start + falconBatchSize
		if end > len(deviceIDs) {
			end = len(deviceIDs)
		}
		q := url.Values{}
		for _, id := range deviceIDs[start:end] {
			q.Add("ids", id)
		}
		endpoint := baseURL + "/zero-trust-assessment/entities/assessments/v1?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create falcon zta request", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if !required {
				return scores, nil
			}
			return nil, sanitizeHTTPError("falcon zta assessments", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
			if !required {
				return scores, nil
			}
			return nil, fmt.Errorf("falcon zta assessments: HTTP status %d", resp.StatusCode)
		}
		if err := checkVendorHTTPStatus(edr.VendorFalcon, "zta assessments", resp); err != nil {
			if !required {
				return scores, nil
			}
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("falcon zta assessments: %w", readErr)
		}

		var ztaResp struct {
			Resources []struct {
				AID        string `json:"aid"`
				Assessment struct {
					Overall int `json:"overall"`
				} `json:"assessment"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(body, &ztaResp); err != nil {
			return nil, fmt.Errorf("decode falcon zta assessments: %w", err)
		}
		for _, r := range ztaResp.Resources {
			if r.AID != "" {
				scores[r.AID] = r.Assessment.Overall
			}
		}
	}
	return scores, nil
}
