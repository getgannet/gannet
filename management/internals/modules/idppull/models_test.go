package idppull

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateTestServiceAccountJSON(t *testing.T, email string, bits int) (string, *rsa.PrivateKey) {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)

	der, err := x509.MarshalPKCS8PrivateKey(privKey)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})

	payload, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "gannet-test",
		"private_key_id": "test-kid-1",
		"private_key":    string(pemBytes),
		"client_email":   email,
	})
	require.NoError(t, err)
	return string(payload), privKey
}

func TestValidateIdentifiers(t *testing.T) {
	t.Run("customer_id", func(t *testing.T) {
		valid, err := ValidateCustomerID("  C01234567  ")
		require.NoError(t, err)
		assert.Equal(t, "C01234567", valid)

		valid, err = ValidateCustomerID("my_customer")
		require.NoError(t, err)
		assert.Equal(t, "my_customer", valid)

		for _, bad := range []string{"", "   ", "../evil", "C01/users", "C01?foo=bar", "C01#frag", "C01@host", "C01..02", ".C01", "C01.", strings.Repeat("a", MaxIdentifierLength+1)} {
			_, err := ValidateCustomerID(bad)
			assert.Error(t, err, "expected error for customer_id %q", bad)
		}
	})

	t.Run("tenant_id", func(t *testing.T) {
		valid, err := ValidateTenantID("87654321-4321-4321-4321-210987654321")
		require.NoError(t, err)
		assert.Equal(t, "87654321-4321-4321-4321-210987654321", valid)

		valid, err = ValidateTenantID("contoso.onmicrosoft.com")
		require.NoError(t, err)
		assert.Equal(t, "contoso.onmicrosoft.com", valid)

		for _, bad := range []string{"", "tenant/../../admin", "tenant?x=1", "tenant@evil.com", "tenant_under", ".tenant", "tenant.", "-tenant", "tenant-", "a..b", strings.Repeat("a", MaxIdentifierLength+1)} {
			_, err := ValidateTenantID(bad)
			assert.Error(t, err, "expected error for tenant_id %q", bad)
		}
	})

	t.Run("client_id", func(t *testing.T) {
		valid, err := ValidateClientID("12345678-1234-1234-1234-123456789012")
		require.NoError(t, err)
		assert.Equal(t, "12345678-1234-1234-1234-123456789012", valid)

		for _, bad := range []string{"", "client/evil", "client with spaces", strings.Repeat("a", MaxIdentifierLength+1)} {
			_, err := ValidateClientID(bad)
			assert.Error(t, err, "expected error for client_id %q", bad)
		}
	})
}

func TestNormalizeAzureHost(t *testing.T) {
	host, err := NormalizeAzureHost("")
	require.NoError(t, err)
	assert.Equal(t, AzureHostMicrosoftCom, host)

	host, err = NormalizeAzureHost("MICROSOFT.COM")
	require.NoError(t, err)
	assert.Equal(t, AzureHostMicrosoftCom, host)

	host, err = NormalizeAzureHost("microsoft.us")
	require.NoError(t, err)
	assert.Equal(t, AzureHostMicrosoftUS, host)

	for _, bad := range []string{"evil.com", "https://graph.microsoft.com", "microsoft.com.evil.com"} {
		_, err := NormalizeAzureHost(bad)
		assert.Error(t, err, "expected error for host %q", bad)
	}
}

func TestValidateSyncInterval(t *testing.T) {
	v, err := ValidateSyncInterval(nil, true)
	require.NoError(t, err)
	assert.Equal(t, DefaultSyncInterval, v)

	tooSmall := 299
	_, err = ValidateSyncInterval(&tooSmall, false)
	assert.Error(t, err)

	okVal := 600
	v, err = ValidateSyncInterval(&okVal, false)
	require.NoError(t, err)
	assert.Equal(t, 600, v)

	tooLarge := MaxSyncInterval + 1
	_, err = ValidateSyncInterval(&tooLarge, false)
	assert.Error(t, err)
}

func TestDecodeGoogleServiceAccountKey(t *testing.T) {
	rawJSON, _ := generateTestServiceAccountJSON(t, "sync@example.iam.gserviceaccount.com", 2048)
	b64 := base64.StdEncoding.EncodeToString([]byte(rawJSON))

	decoded, parsed, err := DecodeGoogleServiceAccountKey(b64)
	require.NoError(t, err)
	assert.Equal(t, rawJSON, decoded)
	assert.Equal(t, "sync@example.iam.gserviceaccount.com", parsed.ClientEmail)
	assert.NotNil(t, parsed.ParsedKey)

	// PKCS#1 RSA key is also accepted.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})
	pkcs1JSON, err := json.Marshal(map[string]string{
		"type":         "service_account",
		"client_email": "pkcs1@example.iam.gserviceaccount.com",
		"private_key":  string(pkcs1PEM),
	})
	require.NoError(t, err)
	_, parsedPKCS1, err := DecodeGoogleServiceAccountKey(base64.StdEncoding.EncodeToString(pkcs1JSON))
	require.NoError(t, err)
	assert.NotNil(t, parsedPKCS1.ParsedKey)

	// Non-RSA (ECDSA) key must be rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	ecJSON, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"client_email": "ec@example.iam.gserviceaccount.com",
		"private_key":  string(ecPEM),
	})
	_, _, err = DecodeGoogleServiceAccountKey(base64.StdEncoding.EncodeToString(ecJSON))
	assert.Error(t, err)

	// Invalid base64, wrong type, and missing email are rejected.
	_, _, err = DecodeGoogleServiceAccountKey("not-valid-base64!!!")
	assert.Error(t, err)

	wrongType := base64.StdEncoding.EncodeToString([]byte(`{"type":"authorized_user","client_email":"a@b.com","private_key":"x"}`))
	_, _, err = DecodeGoogleServiceAccountKey(wrongType)
	assert.Error(t, err)

	weakJSON, _ := generateTestServiceAccountJSON(t, "weak@example.iam.gserviceaccount.com", 1024)
	_, _, err = DecodeGoogleServiceAccountKey(base64.StdEncoding.EncodeToString([]byte(weakJSON)))
	assert.Error(t, err)
}

func TestDecodeAzureClientSecret(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("super-secret-value~123"))
	secret, err := DecodeAzureClientSecret(b64)
	require.NoError(t, err)
	assert.Equal(t, "super-secret-value~123", secret)

	_, err = DecodeAzureClientSecret("")
	assert.Error(t, err)

	_, err = DecodeAzureClientSecret("%%%notbase64%%%")
	assert.Error(t, err)

	newlineB64 := base64.StdEncoding.EncodeToString([]byte("bad\nsecret"))
	_, err = DecodeAzureClientSecret(newlineB64)
	assert.Error(t, err)
}

func TestSanitizePrefixesAndMatching(t *testing.T) {
	prefixes, err := SanitizePrefixes([]string{"  Eng-", "", "Sales-", "Eng-", "  "})
	require.NoError(t, err)
	assert.Equal(t, []string{"Eng-", "Sales-"}, prefixes)

	integration := &Integration{
		GroupPrefixes:     prefixes,
		UserGroupPrefixes: []string{"VPN-"},
	}
	assert.True(t, integration.MatchesGroupPrefix("Eng-Backend"))
	assert.False(t, integration.MatchesGroupPrefix("eng-backend"), "prefix matching must be case-sensitive")
	assert.False(t, integration.MatchesGroupPrefix("Ops-Core"))
	assert.True(t, integration.MatchesUserGroupPrefix("VPN-Users"))
	assert.False(t, integration.MatchesUserGroupPrefix("Eng-Backend"))

	allMatch := &Integration{}
	assert.True(t, allMatch.MatchesGroupPrefix("Anything"))
	assert.True(t, allMatch.MatchesUserGroupPrefix("Anything"))
}

func TestSanitizeErrorStripsURLs(t *testing.T) {
	rawErr := &url.Error{
		Op:  "Get",
		URL: "https://graph.microsoft.com/v1.0/users?secret_token=leaked-value",
		Err: errors.New("connection refused"),
	}
	sanitized := SanitizeError(rawErr)
	assert.NotContains(t, sanitized, "leaked-value")
	assert.NotContains(t, sanitized, "graph.microsoft.com")
	assert.Contains(t, sanitized, "Get request failed: connection refused")

	// Multi-byte UTF-8 truncation must always remain valid UTF-8.
	longUTF8 := strings.Repeat("åäö日", 100)
	truncated := SanitizeError(errors.New(longUTF8))
	assert.True(t, utf8.ValidString(truncated), "truncated error must be valid UTF-8")
	assert.Equal(t, maxSanitizedErrorLen, utf8.RuneCountInString(truncated))
}

func TestValidateEndpointURLSecurity(t *testing.T) {
	expect := endpointExpectation{
		scheme:     "https",
		host:       "graph.microsoft.com",
		pathPrefix: "/v1.0/",
	}

	_, err := validateEndpointURL("https://graph.microsoft.com/v1.0/users?$skiptoken=abc", expect)
	assert.NoError(t, err)

	cases := []struct {
		name string
		raw  string
	}{
		{"http downgrade", "http://graph.microsoft.com/v1.0/users"},
		{"wrong host", "https://evil.example.com/v1.0/users"},
		{"custom port", "https://graph.microsoft.com:8443/v1.0/users"},
		{"userinfo", "https://user:pass@graph.microsoft.com/v1.0/users"},
		{"path traversal", "https://graph.microsoft.com/v1.0/../beta/users"},
		{"outside prefix", "https://graph.microsoft.com/beta/users"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateEndpointURL(tc.raw, expect)
			assert.Error(t, err, "expected URL %q to be rejected", tc.raw)
		})
	}
}
