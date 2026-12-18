package trafficflow

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	tokenVersion   = 1
	tokenKeyDomain = "gannet:traffic-flow:token-v1"
	maxFutureSkew  = 5 * time.Minute

	// DefaultTokenTTL is the default validity window for signed peer flow tokens.
	DefaultTokenTTL = 24 * time.Hour
)

var (
	// ErrSigningKeyMissing indicates that no key material was configured for flow tokens.
	ErrSigningKeyMissing = errors.New("flow token signing key is not configured")
	// ErrInvalidToken indicates that a flow authorization token is malformed or fails verification.
	ErrInvalidToken = errors.New("invalid flow authorization token")
	// ErrExpiredToken indicates that a flow authorization token has expired.
	ErrExpiredToken = errors.New("flow authorization token expired")
)

// TokenClaims are the signed identity claims embedded in a peer flow token.
type TokenClaims struct {
	Version   int       `json:"v"`
	AccountID AccountID `json:"aid"`
	PeerID    PeerID    `json:"pid"`
	IssuedAt  int64     `json:"iat"`
	ExpiresAt int64     `json:"exp"`
}

// TokenSigner signs and verifies per-peer flow authentication tokens using HMAC-SHA256.
// The signing key is domain-separated from the datastore encryption key.
type TokenSigner struct {
	key []byte
	ttl time.Duration
}

// NewTokenSigner derives a dedicated HMAC-SHA256 signing key from masterSecret.
// It fails closed if masterSecret is empty.
func NewTokenSigner(masterSecret string, ttl time.Duration) (*TokenSigner, error) {
	if strings.TrimSpace(masterSecret) == "" {
		return nil, ErrSigningKeyMissing
	}
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}

	mac := hmac.New(sha256.New, []byte(masterSecret))
	_, _ = mac.Write([]byte(tokenKeyDomain))
	derived := mac.Sum(nil)

	return &TokenSigner{
		key: derived,
		ttl: ttl,
	}, nil
}

// Sign produces a base64url-encoded payload and HMAC-SHA256 signature bound to accountID and peerID.
// The client sends these as "Authorization: Bearer <signature>.<payload>" via flow/client.
func (s *TokenSigner) Sign(accountID AccountID, peerID PeerID, now time.Time) (payload string, signature string, err error) {
	if s == nil || len(s.key) == 0 {
		return "", "", ErrSigningKeyMissing
	}
	if accountID == "" || peerID == "" {
		return "", "", fmt.Errorf("sign flow token: account ID and peer ID are required")
	}

	issuedAt := now.UTC()
	claims := TokenClaims{
		Version:   tokenVersion,
		AccountID: accountID,
		PeerID:    peerID,
		IssuedAt:  issuedAt.Unix(),
		ExpiresAt: issuedAt.Add(s.ttl).Unix(),
	}

	raw, err := json.Marshal(claims)
	if err != nil {
		return "", "", fmt.Errorf("marshal flow token claims: %w", err)
	}

	payload = base64.RawURLEncoding.EncodeToString(raw)
	signature = base64.RawURLEncoding.EncodeToString(s.computeMAC(payload))
	return payload, signature, nil
}

// VerifyAuthorizationHeader validates a gRPC "authorization" metadata header formatted as
// "Bearer <signature>.<payload>" and returns the authenticated claims.
func (s *TokenSigner) VerifyAuthorizationHeader(header string, now time.Time) (*TokenClaims, error) {
	if s == nil || len(s.key) == 0 {
		return nil, ErrSigningKeyMissing
	}

	trimmed := strings.TrimSpace(header)
	const bearerPrefix = "Bearer "
	if len(trimmed) <= len(bearerPrefix) || !strings.EqualFold(trimmed[:len(bearerPrefix)], bearerPrefix) {
		return nil, ErrInvalidToken
	}

	token := strings.TrimSpace(trimmed[len(bearerPrefix):])
	sig, payload, ok := strings.Cut(token, ".")
	if !ok || sig == "" || payload == "" || strings.Contains(payload, ".") {
		return nil, ErrInvalidToken
	}

	return s.Verify(payload, sig, now)
}

// Verify validates a payload and signature pair and checks claim integrity and expiration.
func (s *TokenSigner) Verify(payload, signature string, now time.Time) (*TokenClaims, error) {
	if s == nil || len(s.key) == 0 {
		return nil, ErrSigningKeyMissing
	}
	if payload == "" || signature == "" {
		return nil, ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(sigBytes) != sha256.Size {
		return nil, ErrInvalidToken
	}

	expectedMAC := s.computeMAC(payload)
	if !hmac.Equal(sigBytes, expectedMAC) {
		return nil, ErrInvalidToken
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, ErrInvalidToken
	}

	var claims TokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, ErrInvalidToken
	}

	if claims.Version != tokenVersion || claims.AccountID == "" || claims.PeerID == "" {
		return nil, ErrInvalidToken
	}
	if claims.IssuedAt <= 0 || claims.ExpiresAt <= 0 || claims.ExpiresAt < claims.IssuedAt {
		return nil, ErrInvalidToken
	}

	nowUTC := now.UTC()
	if claims.IssuedAt > nowUTC.Add(maxFutureSkew).Unix() {
		return nil, ErrInvalidToken
	}
	if nowUTC.Unix() >= claims.ExpiresAt {
		return nil, ErrExpiredToken
	}

	return &claims, nil
}

func (s *TokenSigner) computeMAC(payload string) []byte {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}
