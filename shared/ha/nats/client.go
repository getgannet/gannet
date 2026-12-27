package nats

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	natsgo "github.com/nats-io/nats.go"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/ha/redact"
)

const (
	defaultReconnectWait  = 2 * time.Second
	defaultConnectTimeout = 5 * time.Second
	defaultDrainTimeout   = 3 * time.Second
)

// ConnectionState describes the current lifecycle state of the NATS client.
type ConnectionState string

const (
	StateConnecting   ConnectionState = "connecting"
	StateConnected    ConnectionState = "connected"
	StateReconnecting ConnectionState = "reconnecting"
	StateDisconnected ConnectionState = "disconnected"
	StateClosed       ConnectionState = "closed"
)

// ErrClientClosed is returned when an operation is attempted on a closed NATS client.
var ErrClientClosed = errors.New("nats client is closed")

// Config configures a managed NATS Core client.
type Config struct {
	Endpoints      string
	Name           string
	TLSCAFile      string
	TLSCertFile    string
	TLSKeyFile     string
	ReconnectWait  time.Duration
	ConnectTimeout time.Duration
	DrainTimeout   time.Duration
	OnConnect      func()
	OnReconnect    func()
	OnDisconnect   func(err error)
	OnClosed       func()
}

// ValidateTLSConfig checks that optional NATS TLS/mTLS client file paths are consistent.
// Client certificate and key paths must either both be set or both be empty.
func ValidateTLSConfig(_, certFile, keyFile string) error {
	hasCert := strings.TrimSpace(certFile) != ""
	hasKey := strings.TrimSpace(keyFile) != ""
	if hasCert != hasKey {
		return errors.New("NATS TLS client certificate and key files must both be set or both be empty")
	}
	return nil
}

// Status reports the NATS client connection state with redacted server URLs and errors.
type Status struct {
	State           ConnectionState `json:"state"`
	Connected       bool            `json:"connected"`
	ConnectedServer string          `json:"connected_server,omitempty"`
	LastError       string          `json:"last_error,omitempty"`
	ReconnectCount  uint64          `json:"reconnect_count"`
}

// Client manages a NATS Core connection with background reconnect and redacted health reporting.
type Client struct {
	mu                     sync.RWMutex
	conn                   *natsgo.Conn
	state                  ConnectionState
	connected              bool
	connectedServer        string
	lastErr                string
	reconnectCount         uint64
	closed                 bool
	closedCh               chan struct{}
	closedOnce             sync.Once
	initialConnectDeferred bool
	nextHandlerID          uint64
	reconnectHandlers      []reconnectHandlerEntry

	drainTimeout time.Duration
	onConnect    func()
	onReconnect  func()
	onDisconnect func(err error)
	onClosed     func()
}

type reconnectHandlerEntry struct {
	id uint64
	fn func()
}

// ParseEndpoints parses and validates a comma-separated list of explicit NATS endpoint URLs.
func ParseEndpoints(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("NATS endpoints must not be empty")
	}

	parts := strings.Split(trimmed, ",")
	endpoints := make([]string, 0, len(parts))
	for _, part := range parts {
		ep := strings.TrimSpace(part)
		if ep == "" {
			return nil, errors.New("NATS endpoints contain an empty entry")
		}
		if err := validateEndpointURL(ep); err != nil {
			return nil, err
		}
		endpoints = append(endpoints, ep)
	}
	return endpoints, nil
}

func validateEndpointURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid NATS endpoint %q: %s", redact.URL(raw), redact.ErrorString(err))
	}
	if strings.Contains(parsed.Path, "@") || strings.Contains(parsed.RawPath, "@") ||
		strings.Contains(parsed.RawQuery, "@") || strings.Contains(parsed.Fragment, "@") {
		return fmt.Errorf("invalid NATS endpoint %q: unescaped credentials or '@' in path/query/fragment", redact.URL(raw))
	}
	switch strings.ToLower(parsed.Scheme) {
	case "nats", "tls", "ws", "wss":
	default:
		return fmt.Errorf("unsupported NATS endpoint scheme %q in %q", parsed.Scheme, redact.URL(raw))
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("NATS endpoint %q is missing a host", redact.URL(raw))
	}
	return nil
}

// Connect creates a NATS client that connects and reconnects in the background.
// Initial server unavailability does not fail Connect; readiness stays independent
// and dependency health reports the connection state.
func Connect(cfg Config) (*Client, error) {
	endpoints, err := ParseEndpoints(cfg.Endpoints)
	if err != nil {
		return nil, err
	}
	if err := ValidateTLSConfig(cfg.TLSCAFile, cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
		return nil, err
	}

	reconnectWait := cfg.ReconnectWait
	if reconnectWait <= 0 {
		reconnectWait = defaultReconnectWait
	}
	connectTimeout := cfg.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = defaultConnectTimeout
	}
	drainTimeout := cfg.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = defaultDrainTimeout
	}

	c := &Client{
		state:        StateConnecting,
		closedCh:     make(chan struct{}),
		drainTimeout: drainTimeout,
		onConnect:    cfg.OnConnect,
		onReconnect:  cfg.OnReconnect,
		onDisconnect: cfg.OnDisconnect,
		onClosed:     cfg.OnClosed,
	}

	opts := []natsgo.Option{
		natsgo.RetryOnFailedConnect(true),
		natsgo.MaxReconnects(-1),
		natsgo.ReconnectWait(reconnectWait),
		natsgo.Timeout(connectTimeout),
		natsgo.ConnectHandler(c.handleConnect),
		natsgo.ReconnectHandler(c.handleReconnect),
		natsgo.DisconnectErrHandler(c.handleDisconnect),
		natsgo.ErrorHandler(c.handleAsyncError),
		natsgo.ClosedHandler(c.handleClosed),
	}
	if cfg.Name != "" {
		opts = append(opts, natsgo.Name(cfg.Name))
	}
	if caFile := strings.TrimSpace(cfg.TLSCAFile); caFile != "" {
		opts = append(opts, natsgo.RootCAs(caFile))
	}
	if certFile, keyFile := strings.TrimSpace(cfg.TLSCertFile), strings.TrimSpace(cfg.TLSKeyFile); certFile != "" && keyFile != "" {
		opts = append(opts, natsgo.ClientCert(certFile, keyFile))
	}

	nc, err := natsgo.Connect(strings.Join(endpoints, ","), opts...)
	if err != nil {
		return nil, fmt.Errorf("connect NATS (%s): %w", redact.URLList(cfg.Endpoints), redact.Error(err))
	}

	c.mu.Lock()
	c.conn = nc
	c.syncStateLocked(nc)
	if !c.connected {
		c.initialConnectDeferred = true
	}
	c.mu.Unlock()

	log.Infof("NATS client initialized for endpoints %s (state=%s)", redact.URLList(cfg.Endpoints), c.Status().State)
	return c, nil
}

func (c *Client) syncStateLocked(nc *natsgo.Conn) {
	if c.closed || nc == nil {
		c.state = StateClosed
		c.connected = false
		c.connectedServer = ""
		return
	}

	switch nc.Status() {
	case natsgo.CONNECTED:
		c.state = StateConnected
		c.connected = true
		c.connectedServer = redact.URL(nc.ConnectedUrl())
	case natsgo.RECONNECTING:
		c.state = StateReconnecting
		c.connected = false
		c.connectedServer = ""
	case natsgo.CONNECTING:
		c.state = StateConnecting
		c.connected = false
		c.connectedServer = ""
	case natsgo.DISCONNECTED:
		c.state = StateDisconnected
		c.connected = false
		c.connectedServer = ""
	case natsgo.CLOSED, natsgo.DRAINING_SUBS, natsgo.DRAINING_PUBS:
		c.state = StateClosed
		c.connected = false
		c.connectedServer = ""
	}
}

func (c *Client) snapshotReconnectHandlersLocked() []func() {
	if len(c.reconnectHandlers) == 0 {
		return nil
	}
	handlers := make([]func(), len(c.reconnectHandlers))
	for i, entry := range c.reconnectHandlers {
		handlers[i] = entry.fn
	}
	return handlers
}

func (c *Client) handleConnect(nc *natsgo.Conn) {
	serverURL := redact.URL(nc.ConnectedUrl())

	var cb func()
	var handlers []func()
	c.mu.Lock()
	if !c.closed {
		c.state = StateConnected
		c.connected = true
		c.connectedServer = serverURL
		c.lastErr = ""
		cb = c.onConnect
		if c.initialConnectDeferred {
			c.initialConnectDeferred = false
			handlers = c.snapshotReconnectHandlersLocked()
		}
	}
	c.mu.Unlock()

	log.Infof("NATS client connected to %s", serverURL)
	if cb != nil {
		cb()
	}
	for _, fn := range handlers {
		fn()
	}
}

func (c *Client) handleReconnect(nc *natsgo.Conn) {
	serverURL := redact.URL(nc.ConnectedUrl())

	var cb func()
	var handlers []func()
	c.mu.Lock()
	if !c.closed {
		c.state = StateConnected
		c.connected = true
		c.connectedServer = serverURL
		c.lastErr = ""
		c.initialConnectDeferred = false
		c.reconnectCount++
		cb = c.onReconnect
		handlers = c.snapshotReconnectHandlersLocked()
	}
	c.mu.Unlock()

	log.Infof("NATS client reconnected to %s", serverURL)
	if cb != nil {
		cb()
	}
	for _, fn := range handlers {
		fn()
	}
}

// RegisterReconnectHandler registers a callback invoked after the NATS client
// reconnects. The returned function removes the callback and is safe to call
// multiple times.
func (c *Client) RegisterReconnectHandler(fn func()) func() {
	if fn == nil {
		return func() {}
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return func() {}
	}
	c.nextHandlerID++
	id := c.nextHandlerID
	c.reconnectHandlers = append(c.reconnectHandlers, reconnectHandlerEntry{
		id: id,
		fn: fn,
	})
	c.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			for i, entry := range c.reconnectHandlers {
				if entry.id == id {
					c.reconnectHandlers = append(c.reconnectHandlers[:i], c.reconnectHandlers[i+1:]...)
					return
				}
			}
		})
	}
}

func (c *Client) handleDisconnect(_ *natsgo.Conn, err error) {
	redactedErr := redact.Error(err)

	var cb func(error)
	c.mu.Lock()
	if !c.closed {
		c.state = StateReconnecting
		c.connected = false
		c.connectedServer = ""
		if redactedErr != nil {
			c.lastErr = redactedErr.Error()
		}
		cb = c.onDisconnect
	}
	c.mu.Unlock()

	if redactedErr != nil {
		log.Warnf("NATS client disconnected: %v", redactedErr)
	} else {
		log.Warn("NATS client disconnected")
	}
	if cb != nil {
		cb(redactedErr)
	}
}

func (c *Client) handleAsyncError(_ *natsgo.Conn, _ *natsgo.Subscription, err error) {
	redactedErr := redact.Error(err)
	if redactedErr == nil {
		return
	}

	c.mu.Lock()
	if !c.closed {
		c.lastErr = redactedErr.Error()
	}
	c.mu.Unlock()

	log.Warnf("NATS client async error: %v", redactedErr)
}

func (c *Client) handleClosed(_ *natsgo.Conn) {
	var cb func()
	c.mu.Lock()
	if !c.closed {
		cb = c.onClosed
	}
	c.state = StateClosed
	c.connected = false
	c.connectedServer = ""
	c.mu.Unlock()

	c.closedOnce.Do(func() {
		close(c.closedCh)
	})

	if cb != nil {
		cb()
	}
}

// Status returns a snapshot of the client's connection status.
func (c *Client) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()

	status := Status{
		State:           c.state,
		Connected:       c.connected,
		ConnectedServer: c.connectedServer,
		LastError:       c.lastErr,
		ReconnectCount:  c.reconnectCount,
	}

	if !c.closed && c.conn != nil {
		switch c.conn.Status() {
		case natsgo.CONNECTED:
			status.State = StateConnected
			status.Connected = true
			if status.ConnectedServer == "" {
				status.ConnectedServer = redact.URL(c.conn.ConnectedUrl())
			}
		case natsgo.RECONNECTING:
			status.State = StateReconnecting
			status.Connected = false
			status.ConnectedServer = ""
		case natsgo.DISCONNECTED:
			status.State = StateDisconnected
			status.Connected = false
			status.ConnectedServer = ""
		case natsgo.CLOSED:
			status.State = StateClosed
			status.Connected = false
			status.ConnectedServer = ""
		}
	}

	return status
}

// HealthCheck reports nil when connected to NATS and a redacted error otherwise.
func (c *Client) HealthCheck(_ context.Context) error {
	status := c.Status()
	if status.Connected {
		return nil
	}
	if status.LastError != "" {
		return fmt.Errorf("nats %s: %s", status.State, status.LastError)
	}
	return fmt.Errorf("nats %s", status.State)
}

// Conn returns the underlying nats.go connection, or nil after Close.
func (c *Client) Conn() *natsgo.Conn {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil
	}
	return c.conn
}

// Publish publishes data to subject, redacting any credentials from returned errors.
func (c *Client) Publish(subject string, data []byte) error {
	nc := c.Conn()
	if nc == nil {
		return ErrClientClosed
	}
	if err := nc.Publish(subject, data); err != nil {
		return redact.Error(err)
	}
	return nil
}

// Subscribe creates a NATS Core subscription on subject, redacting any credentials from returned errors.
func (c *Client) Subscribe(subject string, cb natsgo.MsgHandler) (*natsgo.Subscription, error) {
	nc := c.Conn()
	if nc == nil {
		return nil, ErrClientClosed
	}
	sub, err := nc.Subscribe(subject, cb)
	if err != nil {
		return nil, redact.Error(err)
	}
	return sub, nil
}

// RequestWithContext sends a NATS Core request on subject and waits for a reply until
// ctx expires, redacting any credentials from returned errors.
func (c *Client) RequestWithContext(ctx context.Context, subject string, data []byte) (*natsgo.Msg, error) {
	nc := c.Conn()
	if nc == nil {
		return nil, ErrClientClosed
	}
	msg, err := nc.RequestWithContext(ctx, subject, data)
	if err != nil {
		return nil, redact.Error(err)
	}
	return msg, nil
}

// Close drains pending messages when connected and closes the NATS connection.
// Close is safe to call multiple times and from multiple goroutines.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.state = StateClosed
	c.connected = false
	c.connectedServer = ""
	c.reconnectHandlers = nil
	nc := c.conn
	c.conn = nil
	c.mu.Unlock()

	if nc == nil {
		c.closedOnce.Do(func() {
			close(c.closedCh)
		})
		return nil
	}

	if nc.IsConnected() {
		if err := nc.Drain(); err == nil {
			select {
			case <-c.closedCh:
				return nil
			case <-time.After(c.drainTimeout):
			}
		}
	}

	nc.Close()
	c.closedOnce.Do(func() {
		close(c.closedCh)
	})
	return nil
}
