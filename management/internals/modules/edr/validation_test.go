package edr

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

func TestFalconBaseURL(t *testing.T) {
	tests := []struct {
		cloudID string
		wantURL string
		ok      bool
	}{
		{"us-1", "https://api.crowdstrike.com", true},
		{"US-2", "https://api.us-2.crowdstrike.com", true},
		{"eu-1", "https://api.eu-1.crowdstrike.com", true},
		{"us-gov-1", "https://api.laggar.gcw.crowdstrike.com", true},
		{"us-gov-2", "https://api.us-gov-2.crowdstrike.mil", true},
		{"evil.com", "", false},
		{"", "", false},
	}

	for _, tc := range tests {
		got, ok := FalconBaseURL(tc.cloudID)
		assert.Equal(t, tc.ok, ok, "cloud_id=%q", tc.cloudID)
		assert.Equal(t, tc.wantURL, got, "cloud_id=%q", tc.cloudID)
	}
}

func TestValidateSentinelOneURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://usea1-012.sentinelone.net", "https://usea1-012.sentinelone.net"},
		{"https://MY-TENANT.sentinelone.net/", "https://my-tenant.sentinelone.net"},
		{"https://tenant.euce1.sentinelone.net:443", "https://tenant.euce1.sentinelone.net:443"},
	}
	for _, tc := range valid {
		got, err := ValidateSentinelOneURL(tc.in)
		require.NoError(t, err, "url=%q", tc.in)
		assert.Equal(t, tc.want, got)
	}

	invalid := []string{
		"",
		"http://tenant.sentinelone.net",
		"https://sentinelone.net",
		"https://evil-sentinelone.net",
		"https://tenant.sentinelone.net.evil.com",
		"https://tenant.sentinelone.net:8443",
		"https://user:pass@tenant.sentinelone.net",
		"https://tenant.sentinelone.net?foo=bar",
		"https://tenant.sentinelone.net/../admin",
		"https://tenant.sentinelone.net\r\nX-Injected: 1",
	}
	for _, u := range invalid {
		_, err := ValidateSentinelOneURL(u)
		assert.Error(t, err, "expected error for url=%q", u)
	}
}

func TestValidateFleetDMURL(t *testing.T) {
	t.Setenv(EnvAllowPrivateURLs, "")

	valid := []struct {
		in   string
		want string
	}{
		{"https://fleet.example.com", "https://fleet.example.com"},
		{"https://fleet.internal.corp:8443/", "https://fleet.internal.corp:8443"},
		{"https://1.1.1.1:8443", "https://1.1.1.1:8443"},
	}
	for _, tc := range valid {
		got, err := ValidateFleetDMURL(tc.in)
		require.NoError(t, err, "url=%q", tc.in)
		assert.Equal(t, tc.want, got)
	}

	invalidDefault := []string{
		"",
		"http://fleet.example.com",
		"https://user:pass@fleet.example.com",
		"https://fleet.example.com?token=1",
		"https://fleet.example.com/a/../b",
		"https://localhost",
		"https://sub.localhost.",
		"https://127.0.0.1",
		"https://[::1]:8443",
		"https://10.0.1.50:8080",
		"https://192.168.1.10",
		"https://100.64.0.1",
		"https://[fd00::1]",
		"https://169.254.169.254",
		"https://0.0.0.0",
		"https://[fe80::1]",
	}
	for _, u := range invalidDefault {
		_, err := ValidateFleetDMURL(u)
		assert.Error(t, err, "expected error for url=%q", u)
	}

	// Private RFC1918/ULA/CGNAT literals are allowed when NB_EDR_ALLOW_PRIVATE_URLS=true,
	// while localhost, loopback, unspecified, and link-local remain unconditionally blocked.
	t.Setenv(EnvAllowPrivateURLs, "true")
	for _, u := range []string{"https://10.0.1.50:8080", "https://192.168.1.10", "https://100.64.1.2", "https://[fd00::1]"} {
		_, err := ValidateFleetDMURL(u)
		assert.NoError(t, err, "expected private url=%q allowed when opted in", u)
	}
	for _, u := range []string{"https://localhost", "https://127.0.0.1", "https://[::1]", "https://169.254.169.254", "https://0.0.0.0"} {
		_, err := ValidateFleetDMURL(u)
		assert.Error(t, err, "expected url=%q always blocked even when private URLs opted in", u)
	}
}

func TestMergeSecretsFrom_PreservesSameEndpointAndRejectsChangedEndpoint(t *testing.T) {
	t.Run("sentinelone same url preserves token", func(t *testing.T) {
		existing := &Integration{
			Vendor:      VendorSentinelOne,
			APIURL:      "https://tenant-a.sentinelone.net",
			Credentials: &Credentials{APIToken: "real-s1-token"},
		}
		incoming := &Integration{
			Vendor:      VendorSentinelOne,
			APIURL:      "https://tenant-a.sentinelone.net/",
			Credentials: &Credentials{APIToken: "******************************"},
		}
		require.NoError(t, incoming.MergeSecretsFrom(existing))
		assert.Equal(t, "real-s1-token", incoming.Credentials.APIToken)
	})

	t.Run("sentinelone changed url rejects omitted or masked token", func(t *testing.T) {
		existing := &Integration{
			Vendor:      VendorSentinelOne,
			APIURL:      "https://tenant-a.sentinelone.net",
			Credentials: &Credentials{APIToken: "real-s1-token"},
		}
		for _, tok := range []string{"", MaskValue, "******************************"} {
			incoming := &Integration{
				Vendor:      VendorSentinelOne,
				APIURL:      "https://tenant-b.sentinelone.net",
				Credentials: &Credentials{APIToken: tok},
			}
			err := incoming.MergeSecretsFrom(existing)
			require.Error(t, err, "token=%q", tok)
			assert.NotEqual(t, "real-s1-token", incoming.Credentials.APIToken)
		}
	})

	t.Run("fleetdm changed url rejects masked token and allows explicit new token", func(t *testing.T) {
		existing := &Integration{
			Vendor:      VendorFleetDM,
			APIURL:      "https://fleet-a.example.com",
			Credentials: &Credentials{APIToken: "fleet-secret-a"},
		}
		maskedIncoming := &Integration{
			Vendor:      VendorFleetDM,
			APIURL:      "https://attacker.example.com",
			Credentials: &Credentials{APIToken: ""},
		}
		require.Error(t, maskedIncoming.MergeSecretsFrom(existing))

		explicitIncoming := &Integration{
			Vendor:      VendorFleetDM,
			APIURL:      "https://fleet-b.example.com",
			Credentials: &Credentials{APIToken: "fleet-secret-b"},
		}
		require.NoError(t, explicitIncoming.MergeSecretsFrom(existing))
		assert.Equal(t, "fleet-secret-b", explicitIncoming.Credentials.APIToken)
	})

	t.Run("falcon changed cloud_id rejects masked credentials", func(t *testing.T) {
		existing := &Integration{
			Vendor:      VendorFalcon,
			CloudID:     "us-1",
			Credentials: &Credentials{ClientID: "cid", Secret: "sec"},
		}
		incoming := &Integration{
			Vendor:      VendorFalcon,
			CloudID:     "eu-1",
			Credentials: &Credentials{ClientID: "", Secret: ""},
		}
		require.Error(t, incoming.MergeSecretsFrom(existing))
	})

	t.Run("intune changed tenant_id rejects masked secret", func(t *testing.T) {
		existing := &Integration{
			Vendor:      VendorIntune,
			TenantID:    "tenant-1",
			ClientID:    "client-1",
			Credentials: &Credentials{Secret: "intune-sec"},
		}
		incoming := &Integration{
			Vendor:      VendorIntune,
			TenantID:    "tenant-2",
			ClientID:    "client-1",
			Credentials: &Credentials{Secret: MaskValue},
		}
		require.Error(t, incoming.MergeSecretsFrom(existing))
	})
}

func TestIntegrationValidate(t *testing.T) {
	integ := &Integration{
		Vendor:            VendorFalcon,
		Enabled:           true,
		Groups:            []GroupID{"grp-1", "grp-1", " grp-2 "},
		CloudID:           "US-1",
		ZtaScoreThreshold: 75,
		Credentials: &Credentials{
			ClientID: "client-id",
			Secret:   "client-secret",
		},
	}
	require.NoError(t, integ.Validate())
	assert.Equal(t, "us-1", integ.CloudID)
	assert.Equal(t, []GroupID{"grp-1", "grp-2"}, integ.Groups)
	assert.Equal(t, DefaultSyncIntervalMinutes, integ.SyncInterval)
	assert.Equal(t, DefaultLastSyncedIntervalHours, integ.LastSyncedInterval)

	// Masked secret on create must fail.
	badSecret := integ.Copy()
	badSecret.Credentials.Secret = "****"
	require.Error(t, badSecret.Validate())

	// Out-of-range values must fail.
	badZta := integ.Copy()
	badZta.ZtaScoreThreshold = 101
	require.Error(t, badZta.Validate())

	badSync := integ.Copy()
	badSync.SyncInterval = 2000
	require.Error(t, badSync.Validate())

	badGrace := integ.Copy()
	badGrace.StaleGraceMinutes = 241
	require.Error(t, badGrace.Validate())

	// StaleGraceMinutes == 0 clears StaleGraceNewPeers.
	zeroGrace := integ.Copy()
	zeroGrace.StaleGraceMinutes = 0
	zeroGrace.StaleGraceNewPeers = true
	require.NoError(t, zeroGrace.Validate())
	assert.False(t, zeroGrace.StaleGraceNewPeers)

	// Invalid SentinelOne network_status rejected.
	badNet := api.SentinelOneMatchAttributesNetworkStatus("bogus")
	s1 := &Integration{
		Vendor:      VendorSentinelOne,
		Groups:      []GroupID{"grp-1"},
		APIURL:      "https://corp.sentinelone.net",
		Credentials: &Credentials{APIToken: "tok"},
		MatchAttributes: &MatchAttributes{
			SentinelOne: &api.SentinelOneMatchAttributes{
				NetworkStatus: &badNet,
			},
		},
	}
	require.Error(t, s1.Validate())
}
