package manager

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
)

const (
	// EnvFlowReceiverURL overrides the gRPC URL advertised to peers in FlowConfig.
	EnvFlowReceiverURL = "NB_FLOW_RECEIVER_URL"
	// EnvRetentionDays sets how many days of traffic events to retain (default 30; negative disables cleanup).
	EnvRetentionDays = "NB_TRAFFIC_EVENTS_RETENTION_DAYS"
	// EnvCleanupIntervalHours sets how often the retention cleanup worker runs in hours (default 24).
	EnvCleanupIntervalHours = "NB_TRAFFIC_EVENTS_CLEANUP_INTERVAL_HOURS"
	// EnvFlowInterval sets the client flow aggregation and send interval (default 60s).
	EnvFlowInterval = "NB_FLOW_INTERVAL"
	// EnvFlowTokenTTL sets the validity duration for signed peer flow tokens (default 24h).
	EnvFlowTokenTTL = "NB_FLOW_TOKEN_TTL" //nolint:gosec // environment variable name, not a credential
	// EnvQueueSize sets the bounded ingestion buffer capacity (default 4096).
	EnvQueueSize = "NB_TRAFFIC_EVENTS_QUEUE_SIZE"

	defaultRetentionDays   = 30
	defaultCleanupInterval = 24 * time.Hour
	defaultFlowInterval    = 60 * time.Second
	minFlowInterval        = time.Second
	defaultQueueSize       = 4096
	defaultBatchSize       = 100
	defaultFlushInterval   = 500 * time.Millisecond
	defaultEnricherTTL     = 30 * time.Second
	defaultShutdownTimeout = 5 * time.Second
)

// Config controls traffic-flow receiver advertisement, token signing, ingestion buffering,
// and retention cleanup.
type Config struct {
	ReceiverURL          string
	SigningSecret        string
	FlowInterval         time.Duration
	TokenTTL             time.Duration
	RetentionDays        int
	CleanupInterval      time.Duration
	DisableRetentionLoop bool
	QueueSize            int
	BatchSize            int
	FlushInterval        time.Duration
	EnricherTTL          time.Duration
	ShutdownTimeout      time.Duration
}

// ConfigFromEnv builds a Config from the management server config, port, and environment variables.
// Environment variables take precedence over values in serverCfg.
func ConfigFromEnv(serverCfg *nbconfig.Config, mgmtPort int) Config {
	cfg := Config{
		FlowInterval:    defaultFlowInterval,
		TokenTTL:        trafficflow.DefaultTokenTTL,
		RetentionDays:   defaultRetentionDays,
		CleanupInterval: defaultCleanupInterval,
		QueueSize:       defaultQueueSize,
		BatchSize:       defaultBatchSize,
		FlushInterval:   defaultFlushInterval,
		EnricherTTL:     defaultEnricherTTL,
		ShutdownTimeout: defaultShutdownTimeout,
	}

	if serverCfg != nil {
		cfg.SigningSecret = serverCfg.DataStoreEncryptionKey
		if serverCfg.TrafficFlow != nil {
			tf := serverCfg.TrafficFlow
			if tf.ReceiverURL != "" {
				cfg.ReceiverURL = tf.ReceiverURL
			}
			if tf.RetentionDays != 0 {
				cfg.RetentionDays = tf.RetentionDays
			}
			if tf.CleanupIntervalHours > 0 {
				cfg.CleanupInterval = time.Duration(tf.CleanupIntervalHours) * time.Hour
			}
			if tf.Interval.Duration >= minFlowInterval {
				cfg.FlowInterval = tf.Interval.Duration
			}
			if tf.TokenTTL.Duration > 0 {
				cfg.TokenTTL = tf.TokenTTL.Duration
			}
			if tf.QueueSize > 0 {
				cfg.QueueSize = tf.QueueSize
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvFlowReceiverURL)); v != "" {
		cfg.ReceiverURL = v
	}
	if cfg.ReceiverURL == "" {
		cfg.ReceiverURL = deriveReceiverURL(serverCfg, mgmtPort)
	}
	if cfg.ReceiverURL != "" {
		normalized, err := normalizeReceiverURL(cfg.ReceiverURL)
		if err != nil {
			log.Warnf("invalid traffic flow receiver URL %q: %v", cfg.ReceiverURL, err)
			cfg.ReceiverURL = ""
		} else {
			cfg.ReceiverURL = normalized
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvRetentionDays)); v != "" {
		if days, err := strconv.Atoi(v); err != nil {
			log.Warnf("failed to parse %s: %v", EnvRetentionDays, err)
		} else if days != 0 {
			cfg.RetentionDays = days
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvCleanupIntervalHours)); v != "" {
		if hours, err := strconv.Atoi(v); err != nil || hours <= 0 {
			log.Warnf("failed to parse %s: must be a positive integer", EnvCleanupIntervalHours)
		} else {
			cfg.CleanupInterval = time.Duration(hours) * time.Hour
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvFlowInterval)); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d < minFlowInterval {
			log.Warnf("failed to parse %s: must be a duration >= %s", EnvFlowInterval, minFlowInterval)
		} else {
			cfg.FlowInterval = d
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvFlowTokenTTL)); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			log.Warnf("failed to parse %s: must be a positive duration", EnvFlowTokenTTL)
		} else {
			cfg.TokenTTL = d
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvQueueSize)); v != "" {
		if size, err := strconv.Atoi(v); err != nil || size <= 0 {
			log.Warnf("failed to parse %s: must be a positive integer", EnvQueueSize)
		} else {
			cfg.QueueSize = size
		}
	}

	return cfg.withDefaults()
}

func (c Config) withDefaults() Config {
	if c.FlowInterval < minFlowInterval {
		c.FlowInterval = defaultFlowInterval
	}
	if c.TokenTTL <= 0 {
		c.TokenTTL = trafficflow.DefaultTokenTTL
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = defaultRetentionDays
	}
	if c.CleanupInterval <= 0 {
		c.CleanupInterval = defaultCleanupInterval
	}
	if c.QueueSize <= 0 {
		c.QueueSize = defaultQueueSize
	}
	if c.BatchSize <= 0 {
		c.BatchSize = defaultBatchSize
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = defaultFlushInterval
	}
	if c.EnricherTTL <= 0 {
		c.EnricherTTL = defaultEnricherTTL
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = defaultShutdownTimeout
	}
	return c
}

// deriveReceiverURL infers Management's own public gRPC URL when no explicit flow URL is set.
func deriveReceiverURL(serverCfg *nbconfig.Config, mgmtPort int) string {
	if serverCfg == nil {
		return ""
	}
	if serverCfg.HttpConfig != nil && serverCfg.HttpConfig.LetsEncryptDomain != "" {
		port := 443
		if mgmtPort > 0 {
			port = mgmtPort
		}
		return fmt.Sprintf("https://%s", net.JoinHostPort(serverCfg.HttpConfig.LetsEncryptDomain, strconv.Itoa(port)))
	}
	if serverCfg.EmbeddedIdP != nil && serverCfg.EmbeddedIdP.Enabled && serverCfg.EmbeddedIdP.Issuer != "" {
		if base := originFromHTTPURL(serverCfg.EmbeddedIdP.Issuer); base != "" {
			return base
		}
	}
	if serverCfg.HttpConfig != nil && serverCfg.HttpConfig.AuthCallbackURL != "" {
		if base := originFromHTTPURL(serverCfg.HttpConfig.AuthCallbackURL); base != "" {
			return base
		}
	}
	return ""
}

func originFromHTTPURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return ""
	}
	return fmt.Sprintf("%s://%s", scheme, u.Host)
}

// normalizeReceiverURL validates that rawURL uses http or https with a non-empty host and
// ensures an explicit port is present so flow/client's gRPC dial target always resolves cleanly.
func normalizeReceiverURL(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("parse url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q: must be http or https", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("missing host")
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), nil
}
