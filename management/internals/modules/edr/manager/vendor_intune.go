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

const (
	defaultIntuneAuthBaseURL  = "https://login.microsoftonline.com"
	defaultIntuneGraphBaseURL = "https://graph.microsoft.com"
	intuneGraphScope          = "https://graph.microsoft.com/.default"
)

// IntuneClient syncs managed devices and compliance states from Microsoft Intune via Microsoft Graph.
type IntuneClient struct {
	httpClient   *http.Client
	authBaseURL  string
	graphBaseURL string
	maxPages     int
}

// NewIntuneClient creates a Microsoft Intune Graph API client.
func NewIntuneClient(httpClient *http.Client) *IntuneClient {
	return &IntuneClient{
		httpClient:   ensureNoRedirectClient(httpClient),
		authBaseURL:  defaultIntuneAuthBaseURL,
		graphBaseURL: defaultIntuneGraphBaseURL,
		maxPages:     maxVendorPaginationPages,
	}
}

// FetchDevices authenticates via Entra ID OAuth2 client credentials and fetches managed devices from Microsoft Graph.
func (c *IntuneClient) FetchDevices(ctx context.Context, integration *edr.Integration) ([]*edr.Device, error) {
	if integration == nil || integration.Credentials == nil {
		return nil, errors.New("intune integration credentials are required")
	}
	if err := edr.ValidateIntuneTenantID(integration.TenantID); err != nil {
		return nil, err
	}

	token, err := c.fetchAccessToken(ctx, integration.TenantID, integration.ClientID, integration.Credentials.Secret)
	if err != nil {
		return nil, err
	}

	expectedGraphURL, err := url.Parse(c.graphBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse graph base URL: %w", err)
	}

	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = maxVendorPaginationPages
	}
	nextURL := strings.TrimRight(c.graphBaseURL, "/") + "/v1.0/deviceManagement/managedDevices?$select=id,deviceName,serialNumber,complianceState,lastSyncDateTime,azureADDeviceId"
	now := time.Now().UTC()
	var devices []*edr.Device

	for page := 0; page < maxPages && nextURL != ""; page++ {
		if err := validateSameOriginURL(nextURL, expectedGraphURL); err != nil {
			return nil, fmt.Errorf("intune pagination link rejected: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return nil, sanitizeHTTPError("create intune managed devices request", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeHTTPError("intune managed devices", err)
		}
		body, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if err := checkVendorHTTPStatus(edr.VendorIntune, "managed devices", resp); err != nil {
			return nil, err
		}
		if readErr != nil {
			return nil, fmt.Errorf("intune managed devices: %w", readErr)
		}

		var pageResp struct {
			Value []struct {
				ID               string `json:"id"`
				DeviceName       string `json:"deviceName"`
				SerialNumber     string `json:"serialNumber"`
				ComplianceState  string `json:"complianceState"`
				LastSyncDateTime string `json:"lastSyncDateTime"`
				AzureADDeviceID  string `json:"azureADDeviceId"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode intune managed devices: %w", err)
		}

		for _, item := range pageResp.Value {
			if item.ID == "" {
				continue
			}
			dev := &edr.Device{
				AccountID:    integration.AccountID,
				Vendor:       edr.VendorIntune,
				DeviceID:     edr.DeviceID(item.ID),
				SerialNumber: edr.NormalizeSerial(item.SerialNumber),
				HardwareUUID: edr.NormalizeUUID(item.AzureADDeviceID),
				Hostname:     item.DeviceName,
				Compliant:    strings.EqualFold(strings.TrimSpace(item.ComplianceState), "compliant"),
				ZtaScore:     -1,
				LastSeen:     parseFlexTime(item.LastSyncDateTime),
				SyncedAt:     now,
			}
			if err := dev.SetAttributes(edr.DeviceAttributes{
				ComplianceState: strings.TrimSpace(item.ComplianceState),
			}); err != nil {
				return nil, fmt.Errorf("encode intune device attributes: %w", err)
			}
			devices = append(devices, dev)
		}

		nextURL = strings.TrimSpace(pageResp.NextLink)
	}
	if nextURL != "" {
		return nil, fmt.Errorf("intune managed devices: pagination exceeded %d pages limit", maxPages)
	}

	return devices, nil
}

func (c *IntuneClient) fetchAccessToken(ctx context.Context, tenantID, clientID, clientSecret string) (string, error) {
	tokenURL := fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(c.authBaseURL, "/"), url.PathEscape(tenantID))
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {intuneGraphScope},
		"grant_type":    {"client_credentials"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", sanitizeHTTPError("create intune oauth token request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", sanitizeHTTPError("intune oauth token", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if err := checkVendorHTTPStatus(edr.VendorIntune, "oauth token", resp); err != nil {
		return "", err
	}
	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("intune oauth token: %w", err)
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("decode intune oauth token: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return "", errors.New("intune oauth token response missing access_token")
	}
	return tokenResp.AccessToken, nil
}

func validateSameOriginURL(rawURL string, expected *url.URL) error {
	if edr.ContainsControlChars(rawURL) {
		return errors.New("pagination URL contains invalid control characters")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("malformed pagination URL")
	}
	if !strings.EqualFold(parsed.Scheme, expected.Scheme) || !strings.EqualFold(parsed.Host, expected.Host) {
		return errors.New("pagination URL host does not match expected API origin")
	}
	if parsed.User != nil {
		return errors.New("pagination URL must not contain userinfo")
	}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("pagination URL path must not contain dot segments")
		}
	}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "." || seg == ".." {
			return errors.New("pagination URL path must not contain dot segments")
		}
	}
	if !strings.HasPrefix(parsed.Path, "/v1.0/deviceManagement/managedDevices") &&
		!strings.HasPrefix(parsed.Path, "/beta/deviceManagement/managedDevices") {
		return errors.New("pagination URL path does not target managedDevices")
	}
	return nil
}
