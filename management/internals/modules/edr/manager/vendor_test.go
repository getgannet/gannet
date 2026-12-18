package manager

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
)

func TestFalconClient_FetchDevicesPaginationAndZTA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			require.Equal(t, http.MethodPost, r.Method)
			require.NoError(t, r.ParseForm())
			assert.Equal(t, "cid-1", r.Form.Get("client_id"))
			assert.Equal(t, "sec-1", r.Form.Get("client_secret"))
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-falcon"})

		case "/devices/queries/devices-scroll/v1":
			assert.Equal(t, "Bearer tok-falcon", r.Header.Get("Authorization"))
			if r.URL.Query().Get("offset") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"resources": []string{"dev-1"},
					"meta":      map[string]any{"pagination": map[string]any{"offset": "page-2", "total": 2}},
				})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"resources": []string{"dev-2"},
					"meta":      map[string]any{"pagination": map[string]any{"offset": "", "total": 2}},
				})
			}

		case "/devices/entities/devices/v2":
			assert.Equal(t, "Bearer tok-falcon", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{"device_id": "dev-1", "hostname": "laptop-1", "serial_number": "sn-1", "last_seen": "2026-06-01T10:00:00Z", "status": "normal"},
					{"device_id": "dev-2", "hostname": "laptop-2", "serial_number": "sn-2", "last_seen": "2026-06-01T10:00:00Z", "status": "contained"},
				},
			})

		case "/zero-trust-assessment/entities/assessments/v1":
			assert.Equal(t, "Bearer tok-falcon", r.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []map[string]any{
					{"aid": "dev-1", "assessment": map[string]any{"overall": 92}},
					{"aid": "dev-2", "assessment": map[string]any{"overall": 40}},
				},
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewFalconClient(srv.Client())
	client.baseURLHook = func(cloudID string) (string, bool) {
		return srv.URL, cloudID == "us-1"
	}

	devices, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:         "acc-1",
		Vendor:            edr.VendorFalcon,
		CloudID:           "us-1",
		ZtaScoreThreshold: 70,
		Credentials:       &edr.Credentials{ClientID: "cid-1", Secret: "sec-1"},
	})
	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.Equal(t, "SN-1", devices[0].SerialNumber)
	assert.Equal(t, 92, devices[0].ZtaScore)
	assert.True(t, devices[0].Compliant)
	assert.Equal(t, 40, devices[1].ZtaScore)
	assert.False(t, devices[1].Compliant)
}

func TestIntuneClient_FetchDevicesPaginationAndCrossOriginNextLinkRejected(t *testing.T) {
	var serverURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tenant-1/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-intune"})
		case "/v1.0/deviceManagement/managedDevices":
			assert.Equal(t, "Bearer tok-intune", r.Header.Get("Authorization"))
			switch r.URL.Query().Get("page") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"value": []map[string]any{
						{
							"id":               "m-1",
							"deviceName":       "win-1",
							"serialNumber":     "win-sn-1",
							"complianceState":  "compliant",
							"lastSyncDateTime": "2026-06-01T11:00:00Z",
						},
					},
					"@odata.nextLink": serverURL + "/v1.0/deviceManagement/managedDevices?page=2",
				})
			case "2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"value": []map[string]any{
						{
							"id":               "m-2",
							"deviceName":       "win-2",
							"serialNumber":     "win-sn-2",
							"complianceState":  "noncompliant",
							"lastSyncDateTime": "2026-06-01T11:00:00Z",
						},
					},
				})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	serverURL = srv.URL

	client := NewIntuneClient(srv.Client())
	client.authBaseURL = srv.URL
	client.graphBaseURL = srv.URL

	devices, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:   "acc-1",
		Vendor:      edr.VendorIntune,
		TenantID:    "tenant-1",
		ClientID:    "client-1",
		Credentials: &edr.Credentials{Secret: "sec-1"},
	})
	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.True(t, devices[0].Compliant)
	assert.False(t, devices[1].Compliant)

	// Cross-origin @odata.nextLink must be rejected so Bearer token is never sent to another host.
	evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tenant-1/oauth2/v2.0/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-intune"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value":           []map[string]any{},
			"@odata.nextLink": "https://attacker.example.com/steal-token",
		})
	}))
	defer evilSrv.Close()

	evilClient := NewIntuneClient(evilSrv.Client())
	evilClient.authBaseURL = evilSrv.URL
	evilClient.graphBaseURL = evilSrv.URL

	_, err = evilClient.FetchDevices(context.Background(), &edr.Integration{
		AccountID:   "acc-1",
		Vendor:      edr.VendorIntune,
		TenantID:    "tenant-1",
		ClientID:    "client-1",
		Credentials: &edr.Credentials{Secret: "sec-1"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pagination link rejected")
}

func TestSentinelOneClient_FetchDevicesAndCursorPagination(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/web/api/v2.1/agents", r.URL.Path)
		assert.Equal(t, "ApiToken s1-secret", r.Header.Get("Authorization"))
		if r.URL.Query().Get("cursor") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":                    "a-1",
						"uuid":                  "4c4c4544-0042-3510-8051-b4c04f4e3332",
						"serialNumber":          "s1-sn-1",
						"computerName":          "host-1",
						"lastActiveDate":        time.Now().UTC().Format(time.RFC3339),
						"activeThreats":         0,
						"encryptedApplications": true,
						"firewallEnabled":       true,
						"infected":              false,
						"isActive":              true,
						"isUpToDate":            true,
						"networkStatus":         "connected",
						"operationalState":      "na",
					},
				},
				"pagination": map[string]string{"nextCursor": "cur-2"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"id":            "a-2",
					"serialNumber":  "s1-sn-2",
					"activeThreats": 3,
					"infected":      true,
				},
			},
			"pagination": map[string]string{"nextCursor": ""},
		})
	}))
	defer srv.Close()

	client := NewSentinelOneClient(srv.Client())
	client.allowCustomURL = true

	devices, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:          "acc-1",
		Vendor:             edr.VendorSentinelOne,
		APIURL:             srv.URL,
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "s1-secret"},
	})
	require.NoError(t, err)
	require.Len(t, devices, 2)
	attrs, ok := devices[1].ParseAttributes()
	require.True(t, ok)
	assert.Equal(t, 3, attrs.ActiveThreats)
	assert.True(t, attrs.Infected)
}

func TestHuntressClient_FetchDevicesAndBasicAuth(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/agents", r.URL.Path)
		user, pass, ok := r.BasicAuth()
		assert.True(t, ok)
		assert.Equal(t, "hk-key", user)
		assert.Equal(t, "hs-secret", pass)
		if r.URL.Query().Get("page_token") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]any{
					{
						"id":                     101,
						"hostname":               "h-host-1",
						"serial_number":          "h-sn-1",
						"last_callback_at":       time.Now().UTC().Format(time.RFC3339),
						"defender_policy_status": "Compliant",
						"defender_status":        "Protected",
						"defender_substatus":     "Up to date",
						"firewall_status":        "Enabled",
					},
				},
				"pagination": map[string]string{"next_page_token": "tok-2"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"agents": []map[string]any{
				{
					"id":              102,
					"hostname":        "h-host-2",
					"serial_number":   "h-sn-2",
					"firewall_status": "Disabled",
				},
			},
			"pagination": map[string]string{"next_page_token": ""},
		})
	}))
	defer srv.Close()

	client := NewHuntressClient(srv.Client())
	client.baseURL = srv.URL

	devices, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:          "acc-1",
		Vendor:             edr.VendorHuntress,
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIKey: "hk-key", APISecret: "hs-secret"},
	})
	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.Equal(t, edr.DeviceID("101"), devices[0].DeviceID)
	attrs, ok := devices[1].ParseAttributes()
	require.True(t, ok)
	assert.Equal(t, "Disabled", attrs.FirewallStatus)
}

func TestFleetDMClient_FetchDevicesAndPolicies(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/fleet/hosts", r.URL.Path)
		assert.Equal(t, "Bearer fleet-tok", r.Header.Get("Authorization"))
		assert.Equal(t, "true", r.URL.Query().Get("populate_policies"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"hosts": []map[string]any{
				{
					"id":                        42,
					"uuid":                      "4c4c4544-0042-3510-8051-b4c04f4e3332",
					"hardware_serial":           "fl-sn-1",
					"hostname":                  "macbook-1",
					"status":                    "online",
					"seen_time":                 time.Now().UTC().Format(time.RFC3339),
					"disk_encryption_enabled":   true,
					"vulnerable_software_count": 0,
					"issues":                    map[string]int{"failing_policies_count": 1},
					"policies": []map[string]any{
						{"id": 1, "response": "pass"},
						{"id": 5, "response": "fail"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := NewFleetDMClient(srv.Client())
	client.allowCustomURL = true

	devices, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:          "acc-1",
		Vendor:             edr.VendorFleetDM,
		APIURL:             srv.URL,
		LastSyncedInterval: 24,
		Credentials:        &edr.Credentials{APIToken: "fleet-tok"},
	})
	require.NoError(t, err)
	require.Len(t, devices, 1)
	attrs, ok := devices[0].ParseAttributes()
	require.True(t, ok)
	assert.True(t, attrs.DiskEncryptionEnabled)
	assert.Equal(t, "online", attrs.Status)
	assert.Equal(t, 1, attrs.FailingPoliciesCount)
	assert.Equal(t, []int{1}, attrs.PassingPolicyIDs)
	assert.Equal(t, []int{5}, attrs.FailingPolicyIDs)
}

func TestVendorClients_RefuseRedirectsAndSanitizeURLErrors(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
	}))
	defer redirector.Close()

	client := NewFleetDMClient(redirector.Client())
	client.allowCustomURL = true

	_, err := client.FetchDevices(context.Background(), &edr.Integration{
		AccountID:   "acc-1",
		Vendor:      edr.VendorFleetDM,
		APIURL:      redirector.URL,
		Credentials: &edr.Credentials{APIToken: "super-secret-bearer"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected redirect status 302")
	assert.Equal(t, int32(0), targetHits.Load(), "redirect target must never be contacted")

	// Verify sanitizeHTTPError strips *url.Error URLs and tokens.
	rawErr := &url.Error{
		Op:  "Get",
		URL: "https://secret-host.internal/api?api_key=TOP_SECRET_123",
		Err: errors.New("connection refused"),
	}
	sanitized := sanitizeHTTPError("fleetdm list hosts", rawErr)
	assert.Contains(t, sanitized.Error(), "connection refused")
	assert.NotContains(t, sanitized.Error(), "TOP_SECRET_123")
	assert.NotContains(t, sanitized.Error(), "secret-host.internal")
}

func TestSafeVendorDialContext_BlocksLoopbackPrivateAndLinkLocal(t *testing.T) {
	ctx := context.Background()

	strictDial := safeVendorDialContext(time.Second, false)
	for _, addr := range []string{
		"localhost:443",
		"127.0.0.1:443",
		"[::1]:443",
		"169.254.169.254:443",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"[::ffff:127.0.0.1]:443",
		"[::ffff:10.0.0.1]:443",
	} {
		conn, err := strictDial(ctx, "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, errDisallowedVendorIP, "addr=%q must be blocked", addr)
	}

	// With allowPrivate=true, loopback and link-local remain unconditionally blocked.
	privateDial := safeVendorDialContext(time.Second, true)
	for _, addr := range []string{"localhost:443", "127.0.0.1:443", "[::1]:443", "169.254.169.254:443"} {
		conn, err := privateDial(ctx, "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, errDisallowedVendorIP, "addr=%q must remain blocked even with allowPrivate", addr)
	}
}

func TestVendorClients_PaginationLimitErrorsInsteadOfTruncating(t *testing.T) {
	ctx := context.Background()

	t.Run("falcon pagination limit", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/oauth2/token" {
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": []string{"dev-1"},
				"meta":      map[string]any{"pagination": map[string]any{"offset": "still-more", "total": 999}},
			})
		}))
		defer srv.Close()

		c := NewFalconClient(srv.Client())
		c.maxPages = 2
		c.baseURLHook = func(string) (string, bool) { return srv.URL, true }
		_, err := c.FetchDevices(ctx, &edr.Integration{
			AccountID:   "acc-1",
			Vendor:      edr.VendorFalcon,
			CloudID:     "us-1",
			Credentials: &edr.Credentials{ClientID: "cid", Secret: "sec"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination exceeded 2 pages limit")
	})

	t.Run("intune pagination limit and path tightening", func(t *testing.T) {
		var baseURL string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/tenant-1/oauth2/v2.0/token" {
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value":           []map[string]any{},
				"@odata.nextLink": baseURL + "/v1.0/deviceManagement/managedDevices?skiptoken=more",
			})
		}))
		defer srv.Close()
		baseURL = srv.URL

		c := NewIntuneClient(srv.Client())
		c.authBaseURL = srv.URL
		c.graphBaseURL = srv.URL
		c.maxPages = 2
		_, err := c.FetchDevices(ctx, &edr.Integration{
			AccountID:   "acc-1",
			Vendor:      edr.VendorIntune,
			TenantID:    "tenant-1",
			ClientID:    "cid",
			Credentials: &edr.Credentials{Secret: "sec"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination exceeded 2 pages limit")

		expected, err := url.Parse("https://graph.microsoft.com")
		require.NoError(t, err)
		assert.Error(t, validateSameOriginURL("https://graph.microsoft.com/v1.0/users", expected))
		assert.Error(t, validateSameOriginURL("https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/../../users", expected))
		assert.Error(t, validateSameOriginURL("https://graph.microsoft.com/v1.0/deviceManagement/managedDevices\r\nX: 1", expected))
		assert.NoError(t, validateSameOriginURL("https://graph.microsoft.com/beta/deviceManagement/managedDevices?$skiptoken=abc", expected))
	})

	t.Run("sentinelone pagination limit", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data":       []map[string]any{{"id": "a-1", "lastActiveDate": time.Now().UTC().Format(time.RFC3339)}},
				"pagination": map[string]string{"nextCursor": "always-more"},
			})
		}))
		defer srv.Close()

		c := NewSentinelOneClient(srv.Client())
		c.allowCustomURL = true
		c.maxPages = 2
		_, err := c.FetchDevices(ctx, &edr.Integration{
			AccountID:   "acc-1",
			Vendor:      edr.VendorSentinelOne,
			APIURL:      srv.URL,
			Credentials: &edr.Credentials{APIToken: "tok"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination exceeded 2 pages limit")
	})

	t.Run("huntress pagination limit", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents":     []map[string]any{{"id": 1, "last_callback_at": time.Now().UTC().Format(time.RFC3339)}},
				"pagination": map[string]string{"next_page_token": "always-more"},
			})
		}))
		defer srv.Close()

		c := NewHuntressClient(srv.Client())
		c.baseURL = srv.URL
		c.maxPages = 2
		_, err := c.FetchDevices(ctx, &edr.Integration{
			AccountID:   "acc-1",
			Vendor:      edr.VendorHuntress,
			Credentials: &edr.Credentials{APIKey: "hk", APISecret: "hs"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination exceeded 2 pages limit")
	})

	t.Run("fleetdm pagination limit", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"hosts": []map[string]any{
					{"id": 1, "seen_time": time.Now().UTC().Format(time.RFC3339)},
					{"id": 2, "seen_time": time.Now().UTC().Format(time.RFC3339)},
				},
			})
		}))
		defer srv.Close()

		c := NewFleetDMClient(srv.Client())
		c.allowCustomURL = true
		c.maxPages = 2
		c.perPage = 2
		_, err := c.FetchDevices(ctx, &edr.Integration{
			AccountID:   "acc-1",
			Vendor:      edr.VendorFleetDM,
			APIURL:      srv.URL,
			Credentials: &edr.Credentials{APIToken: "tok"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pagination exceeded 2 pages limit")
	})
}
