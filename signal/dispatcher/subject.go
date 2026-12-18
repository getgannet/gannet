package dispatcher

import (
	"encoding/base64"
	"errors"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// SubjectPrefix is the Gannet-owned NATS Core subject root for Signal peer messages.
	SubjectPrefix = "gannet.signal.peer."

	// peerKeyEncodedLen is the length of a 32-byte key in padded standard base64.
	peerKeyEncodedLen = 44
)

// ErrInvalidPeerKey is returned when a peer key is not a canonical 32-byte base64 key.
var ErrInvalidPeerKey = errors.New("invalid peer key")

// PeerKey is a validated canonical 44-character standard base64 32-byte peer key.
type PeerKey string

// ParsePeerKey validates that raw is the canonical standard base64 encoding of
// a 32-byte key and returns the typed PeerKey along with its decoded 32 bytes.
// Requiring round-trip equality refuses line breaks and non-zero trailing bits
// that the base64 decoder otherwise tolerates, so every key has one spelling.
func ParsePeerKey(raw string) (PeerKey, wgtypes.Key, error) {
	if len(raw) != peerKeyEncodedLen {
		return "", wgtypes.Key{}, ErrInvalidPeerKey
	}
	k, err := wgtypes.ParseKey(raw)
	if err != nil || k.String() != raw {
		return "", wgtypes.Key{}, ErrInvalidPeerKey
	}
	return PeerKey(raw), k, nil
}

// PeerSubject validates peerKey and returns its NATS Core subject under SubjectPrefix.
// The decoded 32-byte key is encoded with base64.RawURLEncoding so the subject token
// contains only [A-Za-z0-9_-] and never includes '+', '/', '=', '.', '*', '>', or whitespace.
func PeerSubject(peerKey string) (string, error) {
	_, decoded, err := ParsePeerKey(peerKey)
	if err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(decoded[:])
	return SubjectPrefix + token, nil
}
