package dispatcher

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"

	hanats "github.com/netbirdio/netbird/shared/ha/nats"
)

const (
	// EnvSingleNodeMode disables Signal HA when unset or true; false enables NATS HA mode.
	EnvSingleNodeMode = "SINGLE_NODE_MODE"
	// EnvNATSEndpoints configures the comma-separated NATS Core endpoints for Signal HA.
	EnvNATSEndpoints = "NATS_ENDPOINTS"
	// EnvNATSTLSCAFile configures the optional CA bundle PEM file for Signal HA NATS TLS.
	EnvNATSTLSCAFile = "NATS_TLS_CA_FILE"
	// EnvNATSTLSCertFile configures the optional client certificate PEM file for Signal HA NATS mTLS.
	EnvNATSTLSCertFile = "NATS_TLS_CERT_FILE"
	// EnvNATSTLSKeyFile configures the optional client private key PEM file for Signal HA NATS mTLS.
	EnvNATSTLSKeyFile = "NATS_TLS_KEY_FILE"
	// EnvPeerQueueSize configures the bounded inbound per-peer queue capacity in Signal HA.
	EnvPeerQueueSize = "NB_SIGNAL_PEER_QUEUE_SIZE"
	// EnvHealthListenAddr configures the optional internal HTTP health listener for Signal.
	EnvHealthListenAddr = "NB_SIGNAL_HEALTH_LISTEN_ADDR"

	// DefaultPeerQueueSize is the default inbound per-peer queue limit.
	DefaultPeerQueueSize = 32
)

// Config holds Signal active-active HA and internal health configuration.
type Config struct {
	SingleNodeMode   bool
	NATSEndpoints    string
	TLSCAFile        string
	TLSCertFile      string
	TLSKeyFile       string
	PeerQueueSize    int
	HealthListenAddr string
}

// HAEnabled reports whether active-active NATS dispatch mode is enabled.
func (c Config) HAEnabled() bool {
	return !c.SingleNodeMode
}

// LoadConfigFromEnv parses and validates Signal HA configuration from environment variables.
func LoadConfigFromEnv() (Config, error) {
	singleNode, err := parseSingleNodeMode(os.Getenv(EnvSingleNodeMode))
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		SingleNodeMode:   singleNode,
		NATSEndpoints:    strings.TrimSpace(os.Getenv(EnvNATSEndpoints)),
		TLSCAFile:        strings.TrimSpace(os.Getenv(EnvNATSTLSCAFile)),
		TLSCertFile:      strings.TrimSpace(os.Getenv(EnvNATSTLSCertFile)),
		TLSKeyFile:       strings.TrimSpace(os.Getenv(EnvNATSTLSKeyFile)),
		PeerQueueSize:    PeerQueueSizeFromEnv(),
		HealthListenAddr: strings.TrimSpace(os.Getenv(EnvHealthListenAddr)),
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that Signal HA settings are internally consistent and valid.
func (c Config) Validate() error {
	if addr := strings.TrimSpace(c.HealthListenAddr); addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid %s %q: %w", EnvHealthListenAddr, addr, err)
		}
	}

	if !c.SingleNodeMode {
		if _, err := hanats.ParseEndpoints(c.NATSEndpoints); err != nil {
			return fmt.Errorf("invalid %s: %w", EnvNATSEndpoints, err)
		}
		if err := hanats.ValidateTLSConfig(c.TLSCAFile, c.TLSCertFile, c.TLSKeyFile); err != nil {
			return fmt.Errorf("invalid NATS TLS configuration: %w", err)
		}
	}

	return nil
}

// PeerQueueSizeFromEnv parses NB_SIGNAL_PEER_QUEUE_SIZE as a positive integer.
// Missing values return DefaultPeerQueueSize; invalid or non-positive values log
// a warning and fall back to DefaultPeerQueueSize.
func PeerQueueSizeFromEnv() int {
	return parsePeerQueueSize(os.Getenv(EnvPeerQueueSize))
}

func parseSingleNodeMode(raw string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true, nil
	}
	val, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("parse %s %q: %w", EnvSingleNodeMode, trimmed, err)
	}
	return val, nil
}

func parsePeerQueueSize(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultPeerQueueSize
	}
	size, err := strconv.Atoi(trimmed)
	if err != nil || size <= 0 {
		log.Warnf("invalid %s value %q, falling back to default %d", EnvPeerQueueSize, trimmed, DefaultPeerQueueSize)
		return DefaultPeerQueueSize
	}
	return size
}
