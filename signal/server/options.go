package server

// MessageDispatcher carries messages between peers connected to different
// Signal nodes.
type MessageDispatcher = messageDispatcher

type serverOptions struct {
	peerAuth      PeerAuthConfig
	metricsPrefix string
	dispatcher    MessageDispatcher
}

// Option configures optional Signal server behavior.
type Option func(*serverOptions)

// WithPeerAuth configures Ed25519 peer authentication token verification.
func WithPeerAuth(cfg PeerAuthConfig) Option {
	return func(o *serverOptions) {
		o.peerAuth = cfg
	}
}

// WithMetricsPrefix sets an optional prefix for Signal OpenTelemetry metric names.
func WithMetricsPrefix(prefix string) Option {
	return func(o *serverOptions) {
		o.metricsPrefix = prefix
	}
}

// WithMessageDispatcher injects a custom MessageDispatcher implementation,
// such as the NATS-backed dispatcher used in active-active HA mode.
// When d also implements io.Closer, Server.Stop closes it.
func WithMessageDispatcher(d MessageDispatcher) Option {
	return func(o *serverOptions) {
		o.dispatcher = d
	}
}
