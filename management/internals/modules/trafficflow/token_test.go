package trafficflow

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTokenSigner_FailClosedOnEmptySecret(t *testing.T) {
	signer, err := NewTokenSigner("", time.Hour)
	require.ErrorIs(t, err, ErrSigningKeyMissing)
	assert.Nil(t, signer)

	signer, err = NewTokenSigner("   ", time.Hour)
	require.ErrorIs(t, err, ErrSigningKeyMissing)
	assert.Nil(t, signer)

	var nilSigner *TokenSigner
	_, _, err = nilSigner.Sign("acc-1", "peer-1", time.Now())
	require.ErrorIs(t, err, ErrSigningKeyMissing)
	_, err = nilSigner.VerifyAuthorizationHeader("Bearer a.b", time.Now())
	require.ErrorIs(t, err, ErrSigningKeyMissing)
}

func TestTokenSigner_SignAndVerify(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signer, err := NewTokenSigner("test-datastore-encryption-key-secret", time.Hour)
	require.NoError(t, err)

	payload, sig, err := signer.Sign("acc-123", "peer-456", now)
	require.NoError(t, err)
	require.NotEmpty(t, payload)
	require.NotEmpty(t, sig)
	assert.NotContains(t, payload, ".")
	assert.NotContains(t, sig, ".")

	// Matches flow/client wire format: "Bearer <signature>.<payload>"
	header := fmt.Sprintf("Bearer %s.%s", sig, payload)
	claims, err := signer.VerifyAuthorizationHeader(header, now.Add(30*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, AccountID("acc-123"), claims.AccountID)
	assert.Equal(t, PeerID("peer-456"), claims.PeerID)
	assert.Equal(t, tokenVersion, claims.Version)
	assert.Equal(t, now.Unix(), claims.IssuedAt)
	assert.Equal(t, now.Add(time.Hour).Unix(), claims.ExpiresAt)
}

func TestTokenSigner_RejectsExpiredTamperedAndMalformed(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signer, err := NewTokenSigner("secret-key-a", time.Hour)
	require.NoError(t, err)

	otherSigner, err := NewTokenSigner("secret-key-b", time.Hour)
	require.NoError(t, err)

	payload, sig, err := signer.Sign("acc-1", "peer-1", now)
	require.NoError(t, err)

	t.Run("expired token rejected", func(t *testing.T) {
		_, err := signer.Verify(payload, sig, now.Add(time.Hour))
		require.ErrorIs(t, err, ErrExpiredToken)
	})

	t.Run("wrong signing key rejected", func(t *testing.T) {
		_, err := otherSigner.Verify(payload, sig, now.Add(time.Minute))
		require.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("tampered payload rejected", func(t *testing.T) {
		forgedClaims := TokenClaims{
			Version:   tokenVersion,
			AccountID: "acc-other",
			PeerID:    "peer-1",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(time.Hour).Unix(),
		}
		raw, err := json.Marshal(forgedClaims)
		require.NoError(t, err)
		forgedPayload := base64.RawURLEncoding.EncodeToString(raw)

		_, err = signer.Verify(forgedPayload, sig, now.Add(time.Minute))
		require.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("tampered signature rejected", func(t *testing.T) {
		badSig := "A" + sig[1:]
		if badSig == sig {
			badSig = "B" + sig[1:]
		}
		_, err := signer.Verify(payload, badSig, now.Add(time.Minute))
		require.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("swapped payload and signature rejected", func(t *testing.T) {
		header := fmt.Sprintf("Bearer %s.%s", payload, sig)
		_, err := signer.VerifyAuthorizationHeader(header, now.Add(time.Minute))
		require.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("future-dated token rejected", func(t *testing.T) {
		futurePayload, futureSig, err := signer.Sign("acc-1", "peer-1", now.Add(10*time.Minute))
		require.NoError(t, err)
		_, err = signer.Verify(futurePayload, futureSig, now)
		require.ErrorIs(t, err, ErrInvalidToken)
	})

	t.Run("malformed authorization headers rejected", func(t *testing.T) {
		headers := []string{
			"",
			"Basic abc.def",
			"Bearer ",
			"Bearer no-dot-here",
			"Bearer .payload",
			"Bearer sig.",
			"Bearer a.b.c",
		}
		for _, h := range headers {
			_, err := signer.VerifyAuthorizationHeader(h, now)
			require.ErrorIs(t, err, ErrInvalidToken, "header=%q", h)
		}
	})

	t.Run("empty account or peer ID rejected on sign", func(t *testing.T) {
		_, _, err := signer.Sign("", "peer-1", now)
		require.Error(t, err)
		_, _, err = signer.Sign("acc-1", "", now)
		require.Error(t, err)
	})
}
