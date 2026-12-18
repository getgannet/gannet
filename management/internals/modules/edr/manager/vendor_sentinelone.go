package manager

import (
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

const sentinelOnePageLimit = 100

// SentinelOneClient syncs agents from a SentinelOne management console.
type SentinelOneClient struct {
	httpClient     *http.Client
	allowCustomURL bool
	maxPages       int
}

// NewSentinelOneClient creates a SentinelOne API client.
func NewSentinelOneClient(httpClient *http.Client) *SentinelOneClient {
	return &SentinelOneClient{
		httpClient: ensureNoRedirectClient(httpClient),
		maxPages:   maxVendorPaginationPages,
	}
}

// FetchDevices queries /web/api/v2.1/agents using ApiToken authentication and cursor pagination.
func (c *SentinelOneClient) FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error) {
	if integration == nil || integration.Credentials == nil {
		return nil, errors.New("sentinelone integration credentials are required")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(integration.APIURL), "/")
	if !c.allowCustomURL {
		validated, err := edr.ValidateSentinelOneURL(integration.APIURL)
		if err != nil {
			return nil, err
		}
		baseURL = validated
	}
	if baseURL == "" {
		return nil, errors.New("sentinelone api_url is required")
	}

	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = maxVendorPaginationPages
	}
	now := time.Now().UTC()
	var devices []*edr.Device
	cursor := ""

	for page := 0; page < maxPages; page++ {
		q := url.Values{"limit": {fmt.Sprintf("%d", sentinelOnePageLimit)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		endpoint := baseURL + "/web/api/v2.1/agents?" + q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create sentinelone agents request", err)
		}
		req.Header.Set("Authorization", "ApiToken "+integration.Credentials.APIToken)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("sentinelone list agents", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorSentinelOne, "list agents", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("sentinelone list agents: %w", readErr)
		}

		var pageResp struct {
			Data []struct {
				ID                    string `json:"id"`
				UUID                  string `json:"uuid"`
				SerialNumber          string `json:"serialNumber"`
				ComputerName          string `json:"computerName"`
				LastActiveDate        string `json:"lastActiveDate"`
				ActiveThreats         int    `json:"activeThreats"`
				EncryptedApplications bool   `json:"encryptedApplications"`
				FirewallEnabled       bool   `json:"firewallEnabled"`
				Infected              bool   `json:"infected"`
				IsActive              bool   `json:"isActive"`
				IsUpToDate            bool   `json:"isUpToDate"`
				NetworkStatus         string `json:"networkStatus"`
				OperationalState      string `json:"operationalState"`
			} `json:"data"`
			Pagination struct {
				NextCursor string `json:"nextCursor"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode sentinelone agents: %w", err)
		}

		for _, item := range pageResp.Data {
			if item.ID == "" {
				continue
			}
			attrs := edr.DeviceAttributes{
				ActiveThreats:         item.ActiveThreats,
				EncryptedApplications: item.EncryptedApplications,
				FirewallEnabled:       item.FirewallEnabled,
				Infected:              item.Infected,
				IsActive:              item.IsActive,
				IsUpToDate:            item.IsUpToDate,
				NetworkStatus:         item.NetworkStatus,
				OperationalState:      item.OperationalState,
			}
			dev := &edr.Device{
				AccountID:    integration.AccountID,
				Vendor:       edr.VendorSentinelOne,
				DeviceID:     edr.DeviceID(item.ID),
				SerialNumber: edr.NormalizeSerial(item.SerialNumber),
				HardwareUUID: edr.NormalizeUUID(item.UUID),
				Hostname:     item.ComputerName,
				ZtaScore:     -1,
				LastSeen:     parseFlexTime(item.LastActiveDate),
				SyncedAt:     now,
			}
			if err := dev.SetAttributes(attrs); err != nil {
				return nil, fmt.Errorf("encode sentinelone device attributes: %w", err)
			}
			compliant, _, _ := edr.EvaluateDeviceCompliance(integration, dev, now)
			dev.Compliant = compliant
			devices = append(devices, dev)
		}

		if pageResp.Pagination.NextCursor == "" || len(pageResp.Data) == 0 {
			return devices, nil
		}
		cursor = pageResp.Pagination.NextCursor
	}

	return nil, fmt.Errorf("sentinelone list agents: pagination exceeded %d pages limit", maxPages)
}
