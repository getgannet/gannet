package manager

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

func samplePayload() *notifications.NotificationPayload {
	return &notifications.NotificationPayload{
		ID:          "101",
		EventType:   notifications.EventUserJoin,
		Activity:    "user.join",
		Message:     "User joined",
		AccountID:   "acc-1",
		InitiatorID: "user-1",
		TargetID:    "user-1",
		Timestamp:   time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		Meta:        map[string]any{"email": "alice@example.com"},
	}
}

func TestWebhookSender(t *testing.T) {
	t.Run("delivers JSON payload with Bearer, Basic, and custom headers over HTTPS", func(t *testing.T) {
		var mu sync.Mutex
		var gotHeaders http.Header
		var gotBody notifications.NotificationPayload

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			mu.Lock()
			gotHeaders = r.Header.Clone()
			mu.Unlock()
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		sender := NewWebhookSender(5*time.Second, false, true, srv.Client())
		ch := &notifications.Channel{
			ID:   "wh-1",
			Type: notifications.ChannelTypeWebhook,
			Target: &notifications.ChannelTarget{
				Webhook: &notifications.WebhookTarget{
					URL: srv.URL + "/events",
					Headers: map[string]string{
						"Authorization": "Bearer secret-token",
						"X-Signature":   "sig-123",
					},
				},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))

		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, "application/json", gotHeaders.Get("Content-Type"))
		assert.Equal(t, "Bearer secret-token", gotHeaders.Get("Authorization"))
		assert.Equal(t, "sig-123", gotHeaders.Get("X-Signature"))
		assert.Equal(t, notifications.EventUserJoin, gotBody.EventType)
		assert.Equal(t, notifications.AccountID("acc-1"), gotBody.AccountID)
	})

	t.Run("rejects plain http URL by default", func(t *testing.T) {
		sender := NewWebhookSender(5*time.Second, false, false, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeWebhook,
			Target: &notifications.ChannelTarget{
				Webhook: &notifications.WebhookTarget{URL: "http://example.com/hook"},
			},
		}

		err := sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.False(t, isRetryableError(err), "invalid URL scheme must be non-retryable")
	})

	t.Run("refuses HTTP redirects without forwarding auth headers", func(t *testing.T) {
		redirectHit := false
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectHit = true
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(targetSrv.Close)

		redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/stolen", http.StatusFound)
		}))
		t.Cleanup(redirectSrv.Close)

		client := redirectSrv.Client()
		client.CheckRedirect = refuseRedirects
		sender := NewWebhookSender(5*time.Second, false, true, client)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeWebhook,
			Target: &notifications.ChannelTarget{
				Webhook: &notifications.WebhookTarget{
					URL:     redirectSrv.URL + "/hook",
					Headers: map[string]string{"Authorization": "Bearer top-secret"},
				},
			},
		}

		err := sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.False(t, isRetryableError(err), "3xx redirect must fail as non-retryable")
		assert.False(t, redirectHit, "redirect destination must never be contacted")
	})

	t.Run("blocks SSRF destinations and unwraps URL secrets from transport errors", func(t *testing.T) {
		disallowed := []string{
			"127.0.0.1",
			"::1",
			"::ffff:127.0.0.1",
			"0.0.0.0",
			"::",
			"169.254.169.254",
			"fe80::1",
			"224.0.0.1",
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.1",
			"fc00::1",
			"100.64.0.1",
		}
		for _, ipStr := range disallowed {
			addr := netip.MustParseAddr(ipStr)
			assert.True(t, isDisallowedWebhookIP(addr, false), "IP %s must be blocked by default", ipStr)
		}

		assert.False(t, isDisallowedWebhookIP(netip.MustParseAddr("10.0.0.1"), true))
		assert.False(t, isDisallowedWebhookIP(netip.MustParseAddr("100.64.0.1"), true))
		assert.True(t, isDisallowedWebhookIP(netip.MustParseAddr("127.0.0.1"), true))
		assert.True(t, isDisallowedWebhookIP(netip.MustParseAddr("169.254.169.254"), true))
		assert.False(t, isDisallowedWebhookIP(netip.MustParseAddr("93.184.216.34"), false))

		sender := NewWebhookSender(2*time.Second, false, false, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeWebhook,
			Target: &notifications.ChannelTarget{
				Webhook: &notifications.WebhookTarget{
					URL: "https://127.0.0.1:1/hook?token=SECRET_WEBHOOK_QUERY",
				},
			},
		}
		err := sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.False(t, isRetryableError(err), "SSRF block must not be retried")
		assert.NotContains(t, err.Error(), "SECRET_WEBHOOK_QUERY")
	})

	t.Run("classifies 429 and 500 as retryable and 400 as permanent", func(t *testing.T) {
		for _, tc := range []struct {
			code      int
			retryable bool
		}{
			{http.StatusBadRequest, false},
			{http.StatusUnauthorized, false},
			{http.StatusTooManyRequests, true},
			{http.StatusInternalServerError, true},
			{http.StatusServiceUnavailable, true},
		} {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
			}))
			t.Cleanup(srv.Close)

			sender := NewWebhookSender(5*time.Second, false, true, srv.Client())
			ch := &notifications.Channel{
				Type: notifications.ChannelTypeWebhook,
				Target: &notifications.ChannelTarget{
					Webhook: &notifications.WebhookTarget{URL: srv.URL},
				},
			}
			err := sender.Send(context.Background(), ch, samplePayload())
			require.Error(t, err)
			assert.Equal(t, tc.retryable, isRetryableError(err), "status %d retryability", tc.code)
		}
	})
}

func TestSlackSender(t *testing.T) {
	t.Run("delivers Block Kit payload to Incoming Webhook", func(t *testing.T) {
		var got slackMessage
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(srv.Close)

		opts := notifications.ValidationOptions{AllowCustomSlackHost: true}
		sender := NewSlackSender(5*time.Second, opts, srv.Client())
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeSlack,
			Target: &notifications.ChannelTarget{
				Slack: &notifications.SlackTarget{
					URL: srv.URL + "/services/T000/B000/SECRET",
				},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))
		assert.Contains(t, got.Text, "User joined")
		assert.NotEmpty(t, got.Blocks)
		assert.Equal(t, "header", got.Blocks[0].Type)
		assert.Empty(t, got.Channel)
	})

	t.Run("delivers to Slack Web API chat.postMessage and checks ok flag", func(t *testing.T) {
		var gotAuth string
		var gotMsg slackMessage
		okFlag := true
		errCode := ""

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotMsg))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(slackAPIResponse{OK: okFlag, Error: errCode})
		}))
		t.Cleanup(srv.Close)

		opts := notifications.ValidationOptions{AllowCustomSlackHost: true}
		sender := NewSlackSender(5*time.Second, opts, srv.Client())
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeSlack,
			Target: &notifications.ChannelTarget{
				Slack: &notifications.SlackTarget{
					URL:     srv.URL + "/api/chat.postMessage",
					Token:   "xoxb-bot-secret",
					Channel: "#alerts",
				},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))
		assert.Equal(t, "Bearer xoxb-bot-secret", gotAuth)
		assert.Equal(t, "#alerts", gotMsg.Channel)

		okFlag = false
		errCode = "channel_not_found"
		err := sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.False(t, isRetryableError(err))

		errCode = "ratelimited"
		err = sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.True(t, isRetryableError(err))
	})

	t.Run("strips secret Slack webhook URL from transport errors", func(t *testing.T) {
		// Dial a closed local port to trigger a *url.Error.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		opts := notifications.ValidationOptions{AllowCustomSlackHost: true}
		sender := NewSlackSender(2*time.Second, opts, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeSlack,
			Target: &notifications.ChannelTarget{
				Slack: &notifications.SlackTarget{
					URL: "https://" + closedAddr + "/services/T000/B000/SLACK_SECRET_DO_NOT_LEAK",
				},
			},
		}

		err = sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "SLACK_SECRET_DO_NOT_LEAK")
	})
}

type mockSMTPServer struct {
	addr         string
	tlsConfig    *tls.Config
	supportTLS   bool
	implicitTLS  bool
	failDataCode int
	failQuitCode int
	stallAfterEH bool

	mu           sync.Mutex
	mailFrom     string
	rcptTo       []string
	authPayload  string
	messageData  string
	usedStartTLS bool
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return cert, pool
}

func startMockSMTPServer(t *testing.T, supportStartTLS, implicitTLS bool, failDataCode int) (*mockSMTPServer, *x509.CertPool) {
	t.Helper()
	cert, pool := generateSelfSignedCert(t)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	require.NoError(t, err)

	srv := &mockSMTPServer{
		addr:         ln.Addr().String(),
		tlsConfig:    tlsCfg,
		supportTLS:   supportStartTLS,
		implicitTLS:  implicitTLS,
		failDataCode: failDataCode,
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return srv, pool
}

func (s *mockSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	writeLine := func(line string) {
		_, _ = fmt.Fprintf(conn, "%s\r\n", line)
	}

	writeLine("220 localhost ESMTP mock")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(cmd)

		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			if s.stallAfterEH {
				time.Sleep(5 * time.Second)
				return
			}
			writeLine("250-localhost")
			if s.supportTLS && !s.implicitTLS {
				writeLine("250-STARTTLS")
			}
			writeLine("250 AUTH PLAIN")
		case upper == "STARTTLS":
			if !s.supportTLS {
				writeLine("502 not supported")
				continue
			}
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(conn)
			s.mu.Lock()
			s.usedStartTLS = true
			s.mu.Unlock()
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			parts := strings.SplitN(cmd, " ", 3)
			if len(parts) == 3 {
				decoded, _ := base64.StdEncoding.DecodeString(parts[2])
				s.mu.Lock()
				s.authPayload = string(decoded)
				s.mu.Unlock()
			}
			writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.mu.Lock()
			s.mailFrom = strings.TrimSpace(cmd[len("MAIL FROM:"):])
			s.mu.Unlock()
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			s.mu.Lock()
			s.rcptTo = append(s.rcptTo, strings.TrimSpace(cmd[len("RCPT TO:"):]))
			s.mu.Unlock()
			writeLine("250 OK")
		case upper == "DATA":
			if s.failDataCode != 0 {
				writeLine(fmt.Sprintf("%d simulated failure", s.failDataCode))
				continue
			}
			writeLine("354 Start mail input")
			var msg strings.Builder
			for {
				dataLine, readErr := reader.ReadString('\n')
				if readErr != nil {
					if readErr == io.EOF {
						return
					}
					return
				}
				if dataLine == ".\r\n" || dataLine == ".\n" {
					break
				}
				msg.WriteString(dataLine)
			}
			s.mu.Lock()
			s.messageData = msg.String()
			s.mu.Unlock()
			writeLine("250 OK")
		case upper == "QUIT":
			if s.failQuitCode != 0 {
				writeLine(fmt.Sprintf("%d simulated quit error", s.failQuitCode))
				return
			}
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

func TestEmailSender(t *testing.T) {
	t.Run("sends via STARTTLS with PLAIN auth", func(t *testing.T) {
		srv, pool := startMockSMTPServer(t, true, false, 0)
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:     host,
			Port:     port,
			Username: "mailer",
			Password: "smtp-password",
			From:     "alerts@example.com",
			TLS:      true,
			Timeout:  5 * time.Second,
		}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})

		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{
					Emails: []string{"admin@example.com", "ops@example.com"},
				},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))

		srv.mu.Lock()
		defer srv.mu.Unlock()
		assert.True(t, srv.usedStartTLS, "STARTTLS must be negotiated")
		assert.Equal(t, "<alerts@example.com>", srv.mailFrom)
		assert.Equal(t, []string{"<admin@example.com>", "<ops@example.com>"}, srv.rcptTo)
		assert.Equal(t, "\x00mailer\x00smtp-password", srv.authPayload)
		assert.Contains(t, srv.messageData, "Subject: [Gannet Alert] User joined")
		assert.Contains(t, srv.messageData, "Account: acc-1")
	})

	t.Run("sends via implicit TLS", func(t *testing.T) {
		srv, pool := startMockSMTPServer(t, false, true, 0)
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:        host,
			Port:        port,
			From:        "alerts@example.com",
			TLS:         true,
			ImplicitTLS: true,
			Timeout:     5 * time.Second,
		}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})

		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))

		srv.mu.Lock()
		defer srv.mu.Unlock()
		assert.Contains(t, srv.messageData, "Event: User joined (user.join)")
	})

	t.Run("fails closed when TLS required but STARTTLS unsupported", func(t *testing.T) {
		srv, _ := startMockSMTPServer(t, false, false, 0)
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:    host,
			Port:    port,
			From:    "alerts@example.com",
			TLS:     true,
			Timeout: 5 * time.Second,
		}, nil)

		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		err = sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "STARTTLS")
		assert.False(t, isRetryableError(err))
	})

	t.Run("rejects SMTP header injection in From and To", func(t *testing.T) {
		sender := NewEmailSender(SMTPConfig{
			Host: "127.0.0.1",
			Port: 25,
			From: "alerts@example.com\r\nBcc: attacker@evil.test",
		}, nil)

		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		err := sender.Send(context.Background(), ch, samplePayload())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "line break")
		assert.False(t, isRetryableError(err))

		senderValidFrom := NewEmailSender(SMTPConfig{
			Host: "127.0.0.1",
			Port: 25,
			From: "alerts@example.com",
		}, nil)
		chInjectedRcpt := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com\nCc: attacker@evil.test"}},
			},
		}
		err = senderValidFrom.Send(context.Background(), chInjectedRcpt, samplePayload())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "line break")
		assert.False(t, isRetryableError(err))
	})

	t.Run("classifies SMTP 4xx as retryable and 5xx as permanent", func(t *testing.T) {
		for _, tc := range []struct {
			code      int
			retryable bool
		}{
			{451, true},
			{550, false},
		} {
			srv, _ := startMockSMTPServer(t, false, false, tc.code)
			host, portStr, err := net.SplitHostPort(srv.addr)
			require.NoError(t, err)
			var port uint16
			_, err = fmt.Sscanf(portStr, "%d", &port)
			require.NoError(t, err)

			sender := NewEmailSender(SMTPConfig{
				Host:    host,
				Port:    port,
				From:    "alerts@example.com",
				TLS:     false,
				Timeout: 5 * time.Second,
			}, nil)
			ch := &notifications.Channel{
				Type: notifications.ChannelTypeEmail,
				Target: &notifications.ChannelTarget{
					Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
				},
			}

			err = sender.Send(context.Background(), ch, samplePayload())
			require.Error(t, err)
			assert.Equal(t, tc.retryable, isRetryableError(err), "SMTP code %d retryability", tc.code)
		}
	})

	t.Run("ignores QUIT error after DATA accepted", func(t *testing.T) {
		srv, _ := startMockSMTPServer(t, false, false, 0)
		srv.failQuitCode = 421
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:    host,
			Port:    port,
			From:    "alerts@example.com",
			TLS:     false,
			Timeout: 5 * time.Second,
		}, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))
	})

	t.Run("aborts blocked SMTP I/O promptly when context is canceled", func(t *testing.T) {
		srv, _ := startMockSMTPServer(t, false, false, 0)
		srv.stallAfterEH = true
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:    host,
			Port:    port,
			From:    "alerts@example.com",
			TLS:     false,
			Timeout: 5 * time.Second,
		}, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()

		start := time.Now()
		err = sender.Send(ctx, ch, samplePayload())
		require.Error(t, err)
		assert.Less(t, time.Since(start), time.Second, "SMTP I/O must abort promptly on context cancellation")
	})

	t.Run("allows PLAIN auth on non-localhost relay when TLS is explicitly disabled", func(t *testing.T) {
		// Verify plainAuthUnencrypted accepts non-localhost hostname without TLS,
		// unlike stdlib smtp.PlainAuth, while still rejecting host mismatches.
		auth := newPlainAuthUnencrypted("", "relay-user", "relay-pass", "smtp-relay.lan")
		mech, resp, err := auth.Start(&smtp.ServerInfo{Name: "smtp-relay.lan", TLS: false})
		require.NoError(t, err)
		assert.Equal(t, "PLAIN", mech)
		assert.Equal(t, "\x00relay-user\x00relay-pass", string(resp))

		_, _, err = auth.Start(&smtp.ServerInfo{Name: "evil.other.host", TLS: false})
		require.Error(t, err)

		// Also exercise end-to-end unencrypted PLAIN auth against the mock SMTP server.
		srv, _ := startMockSMTPServer(t, false, false, 0)
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		sender := NewEmailSender(SMTPConfig{
			Host:     host,
			Port:     port,
			Username: "relay-user",
			Password: "relay-pass",
			From:     "alerts@example.com",
			TLS:      false,
			Timeout:  5 * time.Second,
		}, nil)
		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		require.NoError(t, sender.Send(context.Background(), ch, samplePayload()))
		srv.mu.Lock()
		defer srv.mu.Unlock()
		assert.Equal(t, "\x00relay-user\x00relay-pass", srv.authPayload)
	})

	t.Run("InsecureSkipVerify allows self-signed STARTTLS relay only when opted in", func(t *testing.T) {
		srv, _ := startMockSMTPServer(t, true, false, 0)
		host, portStr, err := net.SplitHostPort(srv.addr)
		require.NoError(t, err)
		var port uint16
		_, err = fmt.Sscanf(portStr, "%d", &port)
		require.NoError(t, err)

		ch := &notifications.Channel{
			Type: notifications.ChannelTypeEmail,
			Target: &notifications.ChannelTarget{
				Email: &notifications.EmailTarget{Emails: []string{"admin@example.com"}},
			},
		}

		strictSender := NewEmailSender(SMTPConfig{
			Host:               host,
			Port:               port,
			From:               "alerts@example.com",
			TLS:                true,
			InsecureSkipVerify: false,
			Timeout:            5 * time.Second,
		}, nil)
		require.Error(t, strictSender.Send(context.Background(), ch, samplePayload()), "self-signed cert must be rejected by default")

		optInSender := NewEmailSender(SMTPConfig{
			Host:               host,
			Port:               port,
			From:               "alerts@example.com",
			TLS:                true,
			InsecureSkipVerify: true,
			Timeout:            5 * time.Second,
		}, nil)
		require.NoError(t, optInSender.Send(context.Background(), ch, samplePayload()))
	})
}
