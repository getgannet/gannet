package manager

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

// EmailSender delivers audit notifications via SMTP using stdlib net/smtp and crypto/tls.
type EmailSender struct {
	cfg       SMTPConfig
	tlsConfig *tls.Config
}

// NewEmailSender creates an EmailSender with the given SMTP settings and optional TLS config override.
func NewEmailSender(cfg SMTPConfig, tlsConfig *tls.Config) *EmailSender {
	if cfg.Port == 0 {
		cfg.Port = defaultSMTPPort
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultSMTPTimeout
	}
	return &EmailSender{
		cfg:       cfg,
		tlsConfig: tlsConfig,
	}
}

// Send delivers payload to every recipient configured on channel.
func (s *EmailSender) Send(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error {
	if !s.cfg.Configured() {
		return newPermanentError(errors.New("SMTP server is not configured"))
	}
	if channel.Target == nil || channel.Target.Email == nil || len(channel.Target.Email.Emails) == 0 {
		return newPermanentError(errors.New("email channel has no recipients"))
	}

	fromAddr, err := notifications.ValidateEmailAddress(s.cfg.From)
	if err != nil {
		return newPermanentError(fmt.Errorf("invalid SMTP sender address: %w", err))
	}

	recipients := make([]string, 0, len(channel.Target.Email.Emails))
	for _, raw := range channel.Target.Email.Emails {
		addr, err := notifications.ValidateEmailAddress(raw)
		if err != nil {
			return newPermanentError(fmt.Errorf("invalid recipient email: %w", err))
		}
		recipients = append(recipients, addr)
	}

	subject := formatEmailSubject(payload)
	if notifications.ContainsCRLF(subject) {
		return newPermanentError(errors.New("email subject contains invalid line break characters"))
	}

	message, err := buildEmailMessage(fromAddr, recipients, subject, payload)
	if err != nil {
		return newPermanentError(err)
	}

	if err := s.sendSMTP(ctx, fromAddr, recipients, message); err != nil {
		return classifySMTPError(err)
	}
	return nil
}

func (s *EmailSender) sendSMTP(ctx context.Context, from string, recipients []string, msg []byte) error {
	addr := net.JoinHostPort(s.cfg.Host, strconv.FormatUint(uint64(s.cfg.Port), 10))
	dialer := &net.Dialer{Timeout: s.cfg.Timeout}

	conn, err := s.dialSMTP(ctx, dialer, addr)
	if err != nil {
		return fmt.Errorf("dial SMTP %s: %w", addr, err)
	}

	deadline := time.Now().Add(s.cfg.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("set SMTP deadline: %w", err)
	}

	// Cancel blocking socket I/O promptly when ctx is canceled (for example during shutdown).
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func(c net.Conn) {
		select {
		case <-ctx.Done():
			_ = c.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}(conn)

	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create SMTP client: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if s.cfg.TLS && !s.cfg.ImplicitTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return newPermanentError(errors.New("SMTP server does not support required STARTTLS"))
		}
		if err := client.StartTLS(s.effectiveTLSConfig()); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}

	if s.cfg.Username != "" {
		var auth smtp.Auth
		if s.cfg.TLS {
			auth = smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		} else {
			auth = newPlainAuthUnencrypted("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}

	if err := client.Mail(from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP RCPT TO: %w", err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("close SMTP data: %w", err)
	}

	// The server has already accepted the message (250 OK); do not fail or retry if QUIT errors.
	if err := client.Quit(); err != nil {
		log.WithContext(ctx).Debugf("SMTP QUIT after accepted message: %v", err)
	}
	return nil
}

func (s *EmailSender) dialSMTP(ctx context.Context, dialer *net.Dialer, addr string) (net.Conn, error) {
	if s.cfg.ImplicitTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    s.effectiveTLSConfig(),
		}
		return tlsDialer.DialContext(ctx, "tcp", addr)
	}
	return dialer.DialContext(ctx, "tcp", addr)
}

func (s *EmailSender) effectiveTLSConfig() *tls.Config {
	if s.tlsConfig != nil {
		cfg := s.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = s.cfg.Host
		}
		if s.cfg.InsecureSkipVerify {
			cfg.InsecureSkipVerify = true
		}
		return cfg
	}
	return &tls.Config{
		ServerName:         s.cfg.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.cfg.InsecureSkipVerify, //nolint:gosec // Explicitly opt-in via NB_SMTP_INSECURE_SKIP_VERIFY for self-signed LAN relays.
	}
}

// plainAuthUnencrypted implements SASL PLAIN (RFC 4616 Section 2) for LAN/Docker
// relays where the operator explicitly set NB_SMTP_TLS=false, since stdlib
// smtp.PlainAuth refuses non-localhost connections without TLS.
type plainAuthUnencrypted struct {
	identity, username, password, host string
}

func newPlainAuthUnencrypted(identity, username, password, host string) smtp.Auth {
	return &plainAuthUnencrypted{
		identity: identity,
		username: username,
		password: password,
		host:     host,
	}
}

func (a *plainAuthUnencrypted) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	resp := []byte(a.identity + "\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *plainAuthUnencrypted) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

func classifySMTPError(err error) error {
	var deliveryErr *DeliveryError
	if errors.As(err, &deliveryErr) {
		return err
	}
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		if tpErr.Code >= 500 && tpErr.Code < 600 {
			return newPermanentError(err)
		}
		return newRetryableError(err)
	}
	return newRetryableError(err)
}

func formatEmailSubject(payload *notifications.NotificationPayload) string {
	msg := sanitizeSingleLine(payload.Message)
	if msg == "" {
		msg = sanitizeSingleLine(string(payload.EventType))
	}
	return fmt.Sprintf("[Gannet Alert] %s", msg)
}

func buildEmailMessage(from string, recipients []string, subject string, payload *notifications.NotificationPayload) ([]byte, error) {
	if notifications.ContainsCRLF(from) || notifications.ContainsCRLF(subject) {
		return nil, errors.New("email headers contain invalid line break characters")
	}
	for _, r := range recipients {
		if notifications.ContainsCRLF(r) {
			return nil, errors.New("email recipient contains invalid line break characters")
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(recipients, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", payload.Timestamp.UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")

	fmt.Fprintf(&b, "Gannet Audit Notification\r\n")
	fmt.Fprintf(&b, "Event: %s (%s)\r\n", sanitizeSingleLine(payload.Message), sanitizeSingleLine(string(payload.EventType)))
	fmt.Fprintf(&b, "Account: %s\r\n", sanitizeSingleLine(string(payload.AccountID)))
	if payload.InitiatorID != "" {
		fmt.Fprintf(&b, "Initiator: %s\r\n", sanitizeSingleLine(payload.InitiatorID))
	}
	if payload.TargetID != "" {
		fmt.Fprintf(&b, "Target: %s\r\n", sanitizeSingleLine(payload.TargetID))
	}
	fmt.Fprintf(&b, "Timestamp: %s\r\n", payload.Timestamp.UTC().Format(time.RFC3339))

	if len(payload.Meta) > 0 {
		keys := make([]string, 0, len(payload.Meta))
		for k := range payload.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("\r\nDetails:\r\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %s\r\n", sanitizeSingleLine(k), sanitizeSingleLine(fmt.Sprintf("%v", payload.Meta[k])))
		}
	}

	return []byte(b.String()), nil
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
