package scim

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBearerSecretLifecycle(t *testing.T) {
	plain, hash, prefix, err := GenerateBearerSecret()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(plain, "nbs_"))
	assert.Len(t, hash, 64)
	assert.Equal(t, plain[:maskedVisibleLen], prefix)

	assert.True(t, VerifyBearerSecret(hash, plain))
	assert.False(t, VerifyBearerSecret(hash, plain+"x"))
	assert.False(t, VerifyBearerSecret(hash, ""))
	assert.False(t, VerifyBearerSecret("", plain))

	masked := MaskBearerPrefix(prefix)
	assert.True(t, strings.HasPrefix(masked, prefix))
	assert.True(t, strings.Contains(masked, "*"))
	assert.NotEqual(t, plain, masked)

	// Two generated tokens must be distinct.
	plain2, hash2, _, err := GenerateBearerSecret()
	require.NoError(t, err)
	assert.NotEqual(t, plain, plain2)
	assert.NotEqual(t, hash, hash2)
}

func TestNormalizeProvider(t *testing.T) {
	p, err := NormalizeProvider("  Entra ")
	require.NoError(t, err)
	assert.Equal(t, ProviderEntra, p)

	p, err = NormalizeProvider("custom-scim_1")
	require.NoError(t, err)
	assert.Equal(t, Provider("custom-scim_1"), p)

	_, err = NormalizeProvider("   ")
	assert.Error(t, err)

	_, err = NormalizeProvider("bad provider!")
	assert.Error(t, err)

	_, err = NormalizeProvider(strings.Repeat("a", MaxProviderLength+1))
	assert.Error(t, err)
}

func TestPrefixMatchingCaseSensitive(t *testing.T) {
	integration := &Integration{
		GroupPrefixes:     []string{"nb-", "Eng_"},
		UserGroupPrefixes: []string{"vpn-"},
	}

	assert.True(t, integration.MatchesGroupPrefix("nb-admins"))
	assert.True(t, integration.MatchesGroupPrefix("Eng_Core"))
	assert.False(t, integration.MatchesGroupPrefix("NB-admins"))
	assert.False(t, integration.MatchesGroupPrefix("eng_core"))
	assert.False(t, integration.MatchesGroupPrefix("other"))

	assert.True(t, integration.MatchesUserGroupPrefix("vpn-users"))
	assert.False(t, integration.MatchesUserGroupPrefix("VPN-users"))

	unfiltered := &Integration{}
	assert.True(t, unfiltered.MatchesGroupPrefix("anything"))
	assert.True(t, unfiltered.MatchesUserGroupPrefix("anything"))
}

func TestParseFlexibleBool(t *testing.T) {
	b, err := ParseFlexibleBool(json.RawMessage(`true`))
	require.NoError(t, err)
	assert.True(t, b)

	b, err = ParseFlexibleBool(json.RawMessage(`false`))
	require.NoError(t, err)
	assert.False(t, b)

	b, err = ParseFlexibleBool(json.RawMessage(`"False"`))
	require.NoError(t, err)
	assert.False(t, b)

	b, err = ParseFlexibleBool(json.RawMessage(`"True"`))
	require.NoError(t, err)
	assert.True(t, b)

	_, err = ParseFlexibleBool(json.RawMessage(`"maybe"`))
	assert.Error(t, err)
}
