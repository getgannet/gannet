package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
)

const (
	defaultHuntressBaseURL = "https://api.huntress.io"
	huntressPageLimit      = 500
)

// HuntressClient syncs agents from the Huntress REST API.
type HuntressClient struct {
	httpClient *http.Client
	baseURL    string
	maxPages   int
}

// NewHuntressClient creates a Huntress API client.
func NewHuntressClient(httpClient *http.Client) *HuntressClient {
	return &HuntressClient{
		httpClient: ensureNoRedirectClient(httpClient),
		baseURL:    defaultHuntressBaseURL,
		maxPages:   maxVendorPaginationPages,
	}
}

// FetchDevices queries /v1/agents using HTTP Basic authentication and page_token pagination.
func (c *HuntressClient) FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error) {
	if integration == nil || integration.Credentials == nil {
		return nil, errors.New("huntress integration credentials are required")
	}

	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = maxVendorPaginationPages
	}
	baseURL := strings.TrimRight(c.baseURL, "/")
	now := time.Now().UTC()
	var devices []*edr.Device
	pageToken := ""

	for page := 0; page < maxPages; page++ {
		q := url.Values{"limit": {strconv.Itoa(huntressPageLimit)}}
		if pageToken != "" {
			q.Set("page_token", pageToken)
		}
		endpoint := baseURL + "/v1/agents?" + q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create huntress agents request", err)
		}
		req.SetBasicAuth(integration.Credentials.APIKey, integration.Credentials.APISecret)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("huntress list agents", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorHuntress, "list agents", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("huntress list agents: %w", readErr)
		}

		var pageResp struct {
			Agents []struct {
				ID                   json.Number `json:"id"`
				Hostname             string      `json:"hostname"`
				SerialNumber         string      `json:"serial_number"`
				LastCallbackAt       string      `json:"last_callback_at"`
				DefenderPolicyStatus string      `json:"defender_policy_status"`
				DefenderStatus       string      `json:"defender_status"`
				DefenderSubstatus    string      `json:"defender_substatus"`
				FirewallStatus       string      `json:"firewall_status"`
			} `json:"agents"`
			Pagination struct {
				NextPageToken string `json:"next_page_token"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode huntress agents: %w", err)
		}

		for _, item := range pageResp.Agents {
			idStr := strings.TrimSpace(item.ID.String())
			if idStr == "" {
				continue
			}
			attrs := edr.DeviceAttributes{
				DefenderPolicyStatus: item.DefenderPolicyStatus,
				DefenderStatus:       item.DefenderStatus,
				DefenderSubstatus:    item.DefenderSubstatus,
				FirewallStatus:       item.FirewallStatus,
			}
			dev := &edr.Device{
				AccountID:    integration.AccountID,
				Vendor:       edr.VendorHuntress,
				DeviceID:     edr.DeviceID(idStr),
				SerialNumber: edr.NormalizeSerial(item.SerialNumber),
				Hostname:     item.Hostname,
				ZtaScore:     -1,
				LastSeen:     parseFlexTime(item.LastCallbackAt),
				SyncedAt:     now,
			}
			if err := dev.SetAttributes(attrs); err != nil {
				return nil, fmt.Errorf("encode huntress device attributes: %w", err)
			}
			compliant, _, _ := edr.EvaluateDeviceCompliance(integration, dev, now)
			dev.Compliant = compliant
			devices = append(devices, dev)
		}

		if pageResp.Pagination.NextPageToken == "" || len(pageResp.Agents) == 0 {
			return devices, nil
		}
		pageToken = pageResp.Pagination.NextPageToken
	}

	return nil, fmt.Errorf("huntress list agents: pagination exceeded %d pages limit", maxPages)
}
