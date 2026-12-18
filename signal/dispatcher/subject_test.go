package dispatcher

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var validSubjectTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func testPeerKey(t *testing.T) string {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return k.PublicKey().String()
}

func TestPeerSubject_EncodesBase64SpecialCharsSafely(t *testing.T) {
	// Construct a 32-byte key whose standard base64 contains '+', '/', and '='.
	var rawKey wgtypes.Key
	for i := range rawKey {
		rawKey[i] = 0xff
	}
	rawKey[0] = 0xfb // produces '+' in standard base64
	rawKey[1] = 0xff // produces '/' in standard base64

	stdKey := rawKey.String()
	require.Contains(t, stdKey, "+", "precondition: key must contain '+' in standard base64")
	require.Contains(t, stdKey, "/", "precondition: key must contain '/' in standard base64")
	require.Contains(t, stdKey, "=", "precondition: key must contain '=' padding in standard base64")

	subj, err := PeerSubject(stdKey)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(subj, SubjectPrefix))

	token := strings.TrimPrefix(subj, SubjectPrefix)
	assert.Regexp(t, validSubjectTokenRe, token, "subject token must contain only RawURLEncoding characters")
	assert.NotContains(t, subj, "+")
	assert.NotContains(t, subj, "/")
	assert.NotContains(t, subj, "=")
	assert.NotContains(t, token, ".")
	assert.NotContains(t, token, "*")
	assert.NotContains(t, token, ">")
	assert.NotContains(t, subj, " ")
}

func TestPeerSubject_DistinctKeysProduceDistinctSubjects(t *testing.T) {
	k1 := testPeerKey(t)
	k2 := testPeerKey(t)
	require.NotEqual(t, k1, k2)

	s1, err := PeerSubject(k1)
	require.NoError(t, err)
	s2, err := PeerSubject(k2)
	require.NoError(t, err)
	assert.NotEqual(t, s1, s2)
}

func TestPeerSubject_RejectsInvalidPeerKeys(t *testing.T) {
	valid := testPeerKey(t)
	body := valid[:43]

	// Build a non-canonical key with a flipped unused trailing bit.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	idx := strings.IndexByte(alphabet, valid[42])
	require.GreaterOrEqual(t, idx, 0)
	nonCanonical := valid[:42] + string(alphabet[idx^1]) + "="

	invalid := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"legacy dummy", "dummy"},
		{"truncated", valid[:43]},
		{"oversized", valid + "A"},
		{"wildcard star", "*" + valid[1:]},
		{"wildcard gt", ">" + valid[1:]},
		{"dot token separator", "." + valid[1:]},
		{"space inside", body[:10] + " " + body[11:] + "="},
		{"trailing newline", valid + "\n"},
		{"embedded crlf", valid[:20] + "\r\n" + valid[20:]},
		{"url-safe alphabet rejected as raw key", strings.Repeat("-", 20) + strings.Repeat("_", 23) + "="},
		{"non-canonical trailing bits", nonCanonical},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			subj, err := PeerSubject(tc.key)
			require.ErrorIs(t, err, ErrInvalidPeerKey)
			assert.Empty(t, subj)
		})
	}
}
