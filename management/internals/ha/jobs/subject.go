package jobs

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/netbirdio/netbird/management/internals/ha/lease"
)

const (
	// DispatchProtocolVersion is the current wire version for cross-replica job dispatch commands.
	DispatchProtocolVersion = 1

	// JobInstanceSubjectPrefix is the Gannet-owned NATS Core subject prefix for
	// peer-liveness instance job dispatch commands.
	JobInstanceSubjectPrefix = "gannet.mgmt.jobs.v1.instance."
)

// JobID is a typed peer job identifier.
type JobID string

// AccountID is a typed Management account identifier.
type AccountID string

// PeerID is a typed Management peer identifier.
type PeerID string

// LivenessInstanceID is a typed peer-liveness registration epoch identifier.
type LivenessInstanceID string

var (
	// ErrInvalidCommand is returned when a dispatch command fails validation.
	ErrInvalidCommand = errors.New("invalid HA job dispatch command")
	// ErrEmptyInstanceID is returned when a peer-liveness instance ID is empty.
	ErrEmptyInstanceID = errors.New("peer-liveness instance ID must not be empty")
)

// InstanceSubject returns a NATS-safe subject for a peer-liveness instance ID by
// hashing it with SHA-256 and encoding with base64.RawURLEncoding.
func InstanceSubject(instanceID LivenessInstanceID) (string, error) {
	if instanceID == "" {
		return "", ErrEmptyInstanceID
	}
	sum := sha256.Sum256([]byte(instanceID))
	return JobInstanceSubjectPrefix + base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// DispatchCommand is sent over NATS Core from the origin Management replica to the
// owning Management replica's peer-liveness instance subject. It carries only
// identifiers (never secrets, upload URLs, or encrypted peer payloads); the owning
// replica reloads authoritative job parameters from PostgreSQL before delivering
// to the local peer stream.
type DispatchCommand struct {
	Version          int                `json:"v"`
	JobID            JobID              `json:"job_id"`
	AccountID        AccountID          `json:"account_id"`
	PeerID           PeerID             `json:"peer_id"`
	OriginInstanceID lease.InstanceID   `json:"origin_instance_id"`
	TargetInstanceID LivenessInstanceID `json:"target_instance_id"`
}

// Validate checks that all required command fields are present and version matches.
func (c DispatchCommand) Validate() error {
	if c.Version != DispatchProtocolVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalidCommand, c.Version)
	}
	if c.JobID == "" {
		return fmt.Errorf("%w: empty job ID", ErrInvalidCommand)
	}
	if c.AccountID == "" {
		return fmt.Errorf("%w: empty account ID", ErrInvalidCommand)
	}
	if c.PeerID == "" {
		return fmt.Errorf("%w: empty peer ID", ErrInvalidCommand)
	}
	if c.OriginInstanceID == "" {
		return fmt.Errorf("%w: empty origin instance ID", ErrInvalidCommand)
	}
	if c.TargetInstanceID == "" {
		return fmt.Errorf("%w: empty target instance ID", ErrInvalidCommand)
	}
	return nil
}

// Encode validates and marshals the command as compact JSON.
func (c DispatchCommand) Encode() ([]byte, error) {
	if c.Version == 0 {
		c.Version = DispatchProtocolVersion
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("marshal job dispatch command: %w", err)
	}
	return data, nil
}

// DecodeDispatchCommand unmarshals and validates a DispatchCommand payload.
func DecodeDispatchCommand(data []byte) (DispatchCommand, error) {
	var cmd DispatchCommand
	if err := json.Unmarshal(data, &cmd); err != nil {
		return DispatchCommand{}, fmt.Errorf("%w: %v", ErrInvalidCommand, err)
	}
	if err := cmd.Validate(); err != nil {
		return DispatchCommand{}, err
	}
	return cmd, nil
}

const (
	// AckCodePeerNotConnected indicates the owning replica has no open local job stream for the peer.
	AckCodePeerNotConnected = "peer_not_connected"
)

// DispatchAck acknowledges whether the owning Management replica accepted and
// enqueued the job onto its local peer stream.
type DispatchAck struct {
	Accepted bool   `json:"accepted"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Encode marshals a DispatchAck to JSON.
func (a DispatchAck) Encode() ([]byte, error) {
	return json.Marshal(a)
}

// DecodeDispatchAck unmarshals a DispatchAck payload.
func DecodeDispatchAck(data []byte) (DispatchAck, error) {
	var ack DispatchAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return DispatchAck{}, fmt.Errorf("decode job dispatch ack: %w", err)
	}
	return ack, nil
}
