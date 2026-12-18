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

const fleetDMPerPage = 100

// FleetDMClient syncs hosts and policy states from a FleetDM server.
type FleetDMClient struct {
	httpClient     *http.Client
	allowCustomURL bool
	maxPages       int
	perPage        int
}

// NewFleetDMClient creates a FleetDM API client.
func NewFleetDMClient(httpClient *http.Client) *FleetDMClient {
	return &FleetDMClient{
		httpClient: ensureNoRedirectClient(httpClient),
		maxPages:   maxVendorPaginationPages,
		perPage:    fleetDMPerPage,
	}
}

// FetchDevices queries /api/v1/fleet/hosts using Bearer authentication and page pagination.
func (c *FleetDMClient) FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error) {
	if integration == nil || integration.Credentials == nil {
		return nil, errors.New("fleetdm integration credentials are required")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(integration.APIURL), "/")
	if !c.allowCustomURL {
		validated, err := edr.ValidateFleetDMURL(integration.APIURL)
		if err != nil {
			return nil, err
		}
		baseURL = validated
	}
	if baseURL == "" {
		return nil, errors.New("fleetdm api_url is required")
	}

	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = maxVendorPaginationPages
	}
	perPage := c.perPage
	if perPage <= 0 {
		perPage = fleetDMPerPage
	}
	now := time.Now().UTC()
	var devices []*edr.Device

	for page := 0; page < maxPages; page++ {
		q := url.Values{
			"per_page":          {strconv.Itoa(perPage)},
			"page":              {strconv.Itoa(page)},
			"populate_policies": {"true"},
		}
		endpoint := baseURL + "/api/v1/fleet/hosts?" + q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create fleetdm hosts request", err)
		}
		req.Header.Set("Authorization", "Bearer "+integration.Credentials.APIToken)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("fleetdm list hosts", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorFleetDM, "list hosts", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("fleetdm list hosts: %w", readErr)
		}

		var pageResp struct {
			Hosts []fleetDMHost `json:"hosts"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode fleetdm hosts: %w", err)
		}

		for _, item := range pageResp.Hosts {
			idStr := strings.TrimSpace(item.ID.String())
			if idStr == "" {
				continue
			}
			passing, failing := splitFleetPolicies(item.Policies)
			failingCount := item.Issues.FailingPoliciesCount
			if failingCount == 0 && len(failing) > 0 {
				failingCount = len(failing)
			}
			lastSeen := parseFlexTime(item.SeenTime)
			if lastSeen == nil {
				lastSeen = parseFlexTime(item.DetailUpdatedAt)
			}
			attrs := edr.DeviceAttributes{
				DiskEncryptionEnabled:   item.DiskEncryptionEnabled != nil && *item.DiskEncryptionEnabled,
				Status:                  item.Status,
				FailingPoliciesCount:    failingCount,
				VulnerableSoftwareCount: item.VulnerableSoftwareCount,
				PassingPolicyIDs:        passing,
				FailingPolicyIDs:        failing,
			}
			dev := &edr.Device{
				AccountID:    integration.AccountID,
				Vendor:       edr.VendorFleetDM,
				DeviceID:     edr.DeviceID(idStr),
				SerialNumber: edr.NormalizeSerial(item.HardwareSerial),
				HardwareUUID: edr.NormalizeUUID(item.UUID),
				Hostname:     item.Hostname,
				ZtaScore:     -1,
				LastSeen:     lastSeen,
				SyncedAt:     now,
			}
			if err := dev.SetAttributes(attrs); err != nil {
				return nil, fmt.Errorf("encode fleetdm device attributes: %w", err)
			}
			compliant, _, _ := edr.EvaluateDeviceCompliance(integration, dev, now)
			dev.Compliant = compliant
			devices = append(devices, dev)
		}

		if len(pageResp.Hosts) < perPage {
			return devices, nil
		}
	}

	return nil, fmt.Errorf("fleetdm list hosts: pagination exceeded %d pages limit", maxPages)
}

type fleetDMHost struct {
	ID                      json.Number `json:"id"`
	UUID                    string      `json:"uuid"`
	HardwareSerial          string      `json:"hardware_serial"`
	Hostname                string      `json:"hostname"`
	Status                  string      `json:"status"`
	SeenTime                string      `json:"seen_time"`
	DetailUpdatedAt         string      `json:"detail_updated_at"`
	DiskEncryptionEnabled   *bool       `json:"disk_encryption_enabled"`
	VulnerableSoftwareCount int         `json:"vulnerable_software_count"`
	Issues                  struct {
		FailingPoliciesCount int `json:"failing_policies_count"`
	} `json:"issues"`
	Policies []fleetDMPolicy `json:"policies"`
}

type fleetDMPolicy struct {
	ID       int    `json:"id"`
	Response string `json:"response"`
}

func splitFleetPolicies(policies []fleetDMPolicy) (passing, failing []int) {
	for _, p := range policies {
		switch strings.ToLower(strings.TrimSpace(p.Response)) {
		case "pass":
			passing = append(passing, p.ID)
		case "fail":
			failing = append(failing, p.ID)
		}
	}
	return passing, failing
}
