// Package manager implements audit notification storage, delivery transports,
// async dispatch worker, permission enforcement, and HTTP API handlers.
package manager

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
)

// Environment variable names configuring audit notification delivery.
const (
	EnvSMTPHost               = "NB_SMTP_HOST"
	EnvSMTPPort               = "NB_SMTP_PORT"
	EnvSMTPUsername           = "NB_SMTP_USERNAME"
	EnvSMTPPassword           = "NB_SMTP_PASSWORD" //nolint:gosec // Environment variable name, not a credential.
	EnvSMTPFrom               = "NB_SMTP_FROM"
	EnvSMTPTLS                = "NB_SMTP_TLS"
	EnvSMTPInsecureSkipVerify = "NB_SMTP_INSECURE_SKIP_VERIFY"
	EnvAllowHTTPWebhooks      = "NB_NOTIFICATIONS_ALLOW_HTTP_WEBHOOKS"
	EnvAllowPrivateWebhooks   = "NB_NOTIFICATIONS_ALLOW_PRIVATE_WEBHOOKS"

	defaultSMTPPort        uint16 = 587
	implicitTLSSMTPPort    uint16 = 465
	defaultQueueSize              = 1024
	defaultWorkerCount            = 4
	defaultDedupWindow            = 60 * time.Second
	defaultMaxDedupEntries        = 4096
	defaultMaxRetries             = 3
	defaultBaseRetryDelay         = 500 * time.Millisecond
	defaultHTTPTimeout            = 10 * time.Second
	defaultSMTPTimeout            = 15 * time.Second
	defaultAttemptTimeout         = 30 * time.Second
)

// SMTPConfig holds SMTP server settings for email notifications.
type SMTPConfig struct {
	Host               string
	Port               uint16
	Username           string
	Password           string
	From               string
	TLS                bool
	ImplicitTLS        bool
	InsecureSkipVerify bool
	Timeout            time.Duration
}

// Configured reports whether the minimum SMTP settings are present to send email.
func (c SMTPConfig) Configured() bool {
	return strings.TrimSpace(c.Host) != "" && strings.TrimSpace(c.From) != ""
}

// Config configures the notification manager, transports, and async worker.
type Config struct {
	SMTP                 SMTPConfig
	AllowHTTPWebhooks    bool
	AllowPrivateWebhooks bool
	AllowCustomSlackHost bool
	QueueSize            int
	WorkerCount          int
	DedupWindow          time.Duration
	MaxDedupEntries      int
	MaxRetries           int
	BaseRetryDelay       time.Duration
	HTTPTimeout          time.Duration
	AttemptTimeout       time.Duration
	NowFunc              func() time.Time
	SleepFunc            func(ctx context.Context, d time.Duration) error
}

// DefaultConfig returns sensible defaults for notification processing.
func DefaultConfig() Config {
	return Config{
		SMTP: SMTPConfig{
			Port:    defaultSMTPPort,
			TLS:     true,
			Timeout: defaultSMTPTimeout,
		},
		QueueSize:       defaultQueueSize,
		WorkerCount:     defaultWorkerCount,
		DedupWindow:     defaultDedupWindow,
		MaxDedupEntries: defaultMaxDedupEntries,
		MaxRetries:      defaultMaxRetries,
		BaseRetryDelay:  defaultBaseRetryDelay,
		HTTPTimeout:     defaultHTTPTimeout,
		AttemptTimeout:  defaultAttemptTimeout,
	}
}

// ConfigFromEnv builds a Config from an optional config-file SMTP block and
// environment variables. Environment variables override file values.
func ConfigFromEnv(fileSMTP *nbconfig.SMTPConfig) Config {
	cfg := DefaultConfig()

	if fileSMTP != nil {
		cfg.SMTP.Host = strings.TrimSpace(fileSMTP.Host)
		if fileSMTP.Port > 0 {
			cfg.SMTP.Port = fileSMTP.Port
		}
		cfg.SMTP.Username = fileSMTP.Username
		cfg.SMTP.Password = fileSMTP.Password
		cfg.SMTP.From = strings.TrimSpace(fileSMTP.From)
		if fileSMTP.TLS != nil {
			cfg.SMTP.TLS = *fileSMTP.TLS
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvSMTPHost)); v != "" {
		cfg.SMTP.Host = v
	}
	if v := strings.TrimSpace(os.Getenv(EnvSMTPPort)); v != "" {
		if parsed, err := strconv.ParseUint(v, 10, 16); err != nil || parsed == 0 {
			log.Warnf("failed to parse %s: must be a port between 1 and 65535", EnvSMTPPort)
		} else {
			cfg.SMTP.Port = uint16(parsed)
		}
	}
	if v, ok := os.LookupEnv(EnvSMTPUsername); ok {
		cfg.SMTP.Username = v
	}
	if v, ok := os.LookupEnv(EnvSMTPPassword); ok {
		cfg.SMTP.Password = v
	}
	if v := strings.TrimSpace(os.Getenv(EnvSMTPFrom)); v != "" {
		cfg.SMTP.From = v
	}
	if tlsEnabled, ok := parseBoolEnv(EnvSMTPTLS); ok {
		cfg.SMTP.TLS = tlsEnabled
	}
	if skipVerify, ok := parseBoolEnv(EnvSMTPInsecureSkipVerify); ok {
		cfg.SMTP.InsecureSkipVerify = skipVerify
		if skipVerify {
			log.Warnf("%s is enabled; SMTP TLS certificate verification is disabled", EnvSMTPInsecureSkipVerify)
		}
	}
	cfg.SMTP.ImplicitTLS = cfg.SMTP.TLS && cfg.SMTP.Port == implicitTLSSMTPPort

	if allowHTTP, ok := parseBoolEnv(EnvAllowHTTPWebhooks); ok {
		cfg.AllowHTTPWebhooks = allowHTTP
	}
	if allowPrivate, ok := parseBoolEnv(EnvAllowPrivateWebhooks); ok {
		cfg.AllowPrivateWebhooks = allowPrivate
	}

	return cfg
}

func (c Config) withDefaults() Config {
	def := DefaultConfig()
	if c.SMTP.Port == 0 {
		c.SMTP.Port = def.SMTP.Port
	}
	if c.SMTP.Timeout <= 0 {
		c.SMTP.Timeout = def.SMTP.Timeout
	}
	if c.QueueSize <= 0 {
		c.QueueSize = def.QueueSize
	}
	if c.WorkerCount <= 0 {
		c.WorkerCount = def.WorkerCount
	}
	if c.DedupWindow < 0 {
		c.DedupWindow = def.DedupWindow
	}
	if c.MaxDedupEntries <= 0 {
		c.MaxDedupEntries = def.MaxDedupEntries
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = def.MaxRetries
	}
	if c.BaseRetryDelay <= 0 {
		c.BaseRetryDelay = def.BaseRetryDelay
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = def.HTTPTimeout
	}
	if c.AttemptTimeout <= 0 {
		c.AttemptTimeout = def.AttemptTimeout
	}
	return c
}

func parseBoolEnv(key string) (bool, bool) {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return false, false
	}
	parsed, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", key, err)
		return false, false
	}
	return parsed, true
}
