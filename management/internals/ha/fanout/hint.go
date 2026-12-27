package fanout

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
)

const (
	// HintProtocolVersion is the current wire version for Management change hints.
	HintProtocolVersion = 1

	// HintSubjectPrefix is the Gannet-owned NATS Core subject prefix for Management change hints.
	HintSubjectPrefix = "gannet.mgmt.hints.v1."

	// HintWildcardSubject matches all Management change hint subjects.
	HintWildcardSubject = HintSubjectPrefix + "*"

	// MaxPeersPerHint bounds the peer ID slice carried in a single hint.
	// PeersUpdated hints exceeding this limit are automatically promoted to AccountUpdated.
	MaxPeersPerHint = 512
)

// AccountID is a typed Management account identifier.
type AccountID string

// PeerID is a typed Management peer identifier.
type PeerID string

// HintKind identifies the class of state change signaled by a Management hint.
type HintKind string

const (
	HintKindAccountUpdated    HintKind = "account_updated"
	HintKindPeersUpdated      HintKind = "peers_updated"
	HintKindPeersDeleted      HintKind = "peers_deleted"
	HintKindPeersDisconnected HintKind = "peers_disconnected"
	HintKindFlowConfigUpdated HintKind = "flow_config_updated"
	HintKindCacheInvalidated  HintKind = "cache_invalidated"
)

var (
	// ErrInvalidHint is returned when a hint fails schema or field validation.
	ErrInvalidHint = errors.New("invalid management change hint")
	// ErrEmptyAccountID is returned when an account ID is empty.
	ErrEmptyAccountID = errors.New("account ID must not be empty")
)

// Hint is a compact, versioned NATS Core invalidation hint containing only
// identifiers, change kind, and origin instance metadata. It never carries
// rendered network maps, encrypted payloads, secrets, or peer IPs.
type Hint struct {
	Version          int              `json:"v"`
	Kind             HintKind         `json:"k"`
	AccountID        AccountID        `json:"a"`
	PeerIDs          []PeerID         `json:"p,omitempty"`
	OriginInstanceID lease.InstanceID `json:"o"`
	Resource         string           `json:"r,omitempty"`
	Operation        string           `json:"op,omitempty"`
	SentAtUnixMilli  int64            `json:"t"`
}

// AccountSubject returns a NATS-safe subject for accountID by hashing it with SHA-256
// and encoding with base64.RawURLEncoding ([A-Za-z0-9_-] only). Raw account IDs are
// never interpolated into NATS subjects.
func AccountSubject(accountID AccountID) (string, error) {
	if accountID == "" {
		return "", ErrEmptyAccountID
	}
	sum := sha256.Sum256([]byte(accountID))
	token := base64.RawURLEncoding.EncodeToString(sum[:])
	return HintSubjectPrefix + token, nil
}

// Validate checks that h has a supported protocol version, known kind, and required IDs.
func (h Hint) Validate() error {
	if h.Version != HintProtocolVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalidHint, h.Version)
	}
	if h.AccountID == "" {
		return fmt.Errorf("%w: empty account ID", ErrInvalidHint)
	}
	if h.OriginInstanceID == "" {
		return fmt.Errorf("%w: empty origin instance ID", ErrInvalidHint)
	}

	switch h.Kind {
	case HintKindAccountUpdated, HintKindFlowConfigUpdated, HintKindCacheInvalidated:
		return nil
	case HintKindPeersUpdated, HintKindPeersDeleted, HintKindPeersDisconnected:
		if len(h.PeerIDs) == 0 {
			return fmt.Errorf("%w: %s requires at least one peer ID", ErrInvalidHint, h.Kind)
		}
		if len(h.PeerIDs) > MaxPeersPerHint {
			return fmt.Errorf("%w: peer ID count %d exceeds limit %d", ErrInvalidHint, len(h.PeerIDs), MaxPeersPerHint)
		}
		for _, pid := range h.PeerIDs {
			if pid == "" {
				return fmt.Errorf("%w: empty peer ID in list", ErrInvalidHint)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidHint, h.Kind)
	}
}

// Encode validates and marshals h into compact JSON bytes.
func (h Hint) Encode() ([]byte, error) {
	if h.Version == 0 {
		h.Version = HintProtocolVersion
	}
	if h.SentAtUnixMilli == 0 {
		h.SentAtUnixMilli = time.Now().UTC().UnixMilli()
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("marshal change hint: %w", err)
	}
	return data, nil
}

// DecodeHint unmarshals and validates a Management change hint payload.
func DecodeHint(data []byte) (Hint, error) {
	var h Hint
	if err := json.Unmarshal(data, &h); err != nil {
		return Hint{}, fmt.Errorf("%w: %v", ErrInvalidHint, err)
	}
	if err := h.Validate(); err != nil {
		return Hint{}, err
	}
	return h, nil
}
