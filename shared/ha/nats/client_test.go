package nats

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// miniNATSServer speaks enough of the NATS Core text protocol for real nats.go
// clients to handshake, ping/pong, publish, disconnect, and reconnect in unit tests.
type miniNATSServer struct {
	addr     string
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	wg       sync.WaitGroup
}

func startMiniNATSServer(t *testing.T, listenAddr string) *miniNATSServer {
	t.Helper()
	ln, err := net.Listen("tcp", listenAddr)
	require.NoError(t, err, "mini NATS server should listen")

	s := &miniNATSServer{
		addr:     ln.Addr().String(),
		listener: ln,
		conns:    make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *miniNATSServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.serveConn(conn)
	}
}

func (s *miniNATSServer) serveConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	info := fmt.Sprintf("INFO {\"server_id\":\"mini-nats\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"headers\":true,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
		s.listener.Addr().(*net.TCPAddr).Port)
	if _, err := conn.Write([]byte(info)); err != nil {
		return
	}

	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "PING"):
			if _, err := conn.Write([]byte("PONG\r\n")); err != nil {
				return
			}
		case strings.HasPrefix(trimmed, "CONNECT"):
			// Handshake accepted.
		case strings.HasPrefix(trimmed, "PUB "):
			// Discard payload line.
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
		}
	}
}

func (s *miniNATSServer) stop() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.listener.Close()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func reserveTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestParseEndpoints(t *testing.T) {
	tests := []struct {
		name          string
		raw           string
		wantCount     int
		wantErr       bool
		forbiddenText string
	}{
		{
			name:      "single endpoint",
			raw:       "nats://nats-1.internal:4222",
			wantCount: 1,
		},
		{
			name:      "multiple endpoints with credentials and spaces",
			raw:       "nats://u:p@nats-1:4222, tls://tok@nats-2:4222 , wss://nats-3:443",
			wantCount: 3,
		},
		{
			name:    "empty string",
			raw:     "   ",
			wantErr: true,
		},
		{
			name:    "trailing comma empty segment",
			raw:     "nats://nats-1:4222,",
			wantErr: true,
		},
		{
			name:          "unsupported scheme redacts password",
			raw:           "http://svc:topsecret@nats-1:4222",
			wantErr:       true,
			forbiddenText: "topsecret",
		},
		{
			name:          "missing host redacts password",
			raw:           "nats://svc:topsecret@:4222",
			wantErr:       true,
			forbiddenText: "topsecret",
		},
		{
			name:          "malformed url redacts password",
			raw:           "nats://svc:bad%zzpass@nats-1:4222",
			wantErr:       true,
			forbiddenText: "bad%zzpass",
		},
		{
			name:          "unescaped slash in password rejected and redacted",
			raw:           "nats://svc:p/ssword@nats-1:4222",
			wantErr:       true,
			forbiddenText: "p/ssword",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eps, err := ParseEndpoints(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				if tt.forbiddenText != "" {
					assert.NotContains(t, err.Error(), tt.forbiddenText, "error must redact credentials")
				}
				return
			}
			require.NoError(t, err)
			assert.Len(t, eps, tt.wantCount)
		})
	}
}

func TestClientConnectAndCredentialRedaction(t *testing.T) {
	srv := startMiniNATSServer(t, "127.0.0.1:0")
	t.Cleanup(srv.stop)

	endpointWithCreds := fmt.Sprintf("nats://mgmtuser:supersecretpass@%s", srv.addr)
	client, err := Connect(Config{
		Endpoints:      endpointWithCreds,
		Name:           "test-connect",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	status := client.Status()
	assert.True(t, status.Connected, "client should be connected to live server")
	assert.Equal(t, StateConnected, status.State)
	assert.Equal(t, "nats://"+srv.addr, status.ConnectedServer, "connected server URL must strip credentials")
	assert.NotContains(t, status.ConnectedServer, "mgmtuser")
	assert.NotContains(t, status.ConnectedServer, "supersecretpass")
	assert.NoError(t, client.HealthCheck(context.Background()))
}

func TestClientBackgroundConnectAndReconnectLifecycle(t *testing.T) {
	addr := reserveTCPAddr(t)

	var connected atomic.Int32
	var disconnected atomic.Int32
	var reconnected atomic.Int32

	client, err := Connect(Config{
		Endpoints:      fmt.Sprintf("nats://svc:mysecret@%s", addr),
		Name:           "test-reconnect",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 200 * time.Millisecond,
		OnConnect: func() {
			connected.Add(1)
		},
		OnDisconnect: func(err error) {
			if err != nil {
				assert.NotContains(t, err.Error(), "mysecret")
			}
			disconnected.Add(1)
		},
		OnReconnect: func() {
			reconnected.Add(1)
		},
	})
	require.NoError(t, err, "initial unreachable NATS must not fail startup")
	t.Cleanup(func() { _ = client.Close() })

	// Before server starts, client reports unhealthy without failing startup.
	assert.False(t, client.Status().Connected)
	healthErr := client.HealthCheck(context.Background())
	require.Error(t, healthErr)
	assert.NotContains(t, healthErr.Error(), "mysecret")

	// Start server and verify background connect succeeds.
	srv1 := startMiniNATSServer(t, addr)
	require.Eventually(t, func() bool {
		return client.Status().Connected
	}, 3*time.Second, 20*time.Millisecond, "client should connect once server comes up")
	assert.NoError(t, client.HealthCheck(context.Background()))

	// Stop server and verify disconnect transition.
	srv1.stop()
	require.Eventually(t, func() bool {
		return !client.Status().Connected && disconnected.Load() >= 1
	}, 3*time.Second, 20*time.Millisecond, "client should observe disconnect")
	assert.Error(t, client.HealthCheck(context.Background()))

	// Restart server on the same address and verify automatic reconnect.
	srv2 := startMiniNATSServer(t, addr)
	t.Cleanup(srv2.stop)
	require.Eventually(t, func() bool {
		return client.Status().Connected && reconnected.Load() >= 1
	}, 3*time.Second, 20*time.Millisecond, "client should reconnect when server returns")

	status := client.Status()
	assert.GreaterOrEqual(t, status.ReconnectCount, uint64(1))
	assert.NotContains(t, status.ConnectedServer, "mysecret")
	assert.NoError(t, client.HealthCheck(context.Background()))
}

func TestClientCloseIsIdempotent(t *testing.T) {
	srv := startMiniNATSServer(t, "127.0.0.1:0")
	t.Cleanup(srv.stop)

	client, err := Connect(Config{
		Endpoints:    "nats://" + srv.addr,
		DrainTimeout: 200 * time.Millisecond,
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, client.Close())
		}()
	}
	wg.Wait()

	assert.Equal(t, StateClosed, client.Status().State)
	assert.False(t, client.Status().Connected)
	assert.Nil(t, client.Conn())
	assert.ErrorIs(t, client.Publish("test.subject", []byte("hi")), ErrClientClosed)
	_, reqErr := client.RequestWithContext(context.Background(), "test.subject", []byte("hi"))
	assert.ErrorIs(t, reqErr, ErrClientClosed)
}

func TestClientRegisterReconnectHandler(t *testing.T) {
	addr := reserveTCPAddr(t)
	srv1 := startMiniNATSServer(t, addr)

	client, err := Connect(Config{
		Endpoints:      "nats://" + addr,
		Name:           "test-register-reconnect",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	require.Eventually(t, func() bool {
		return client.Status().Connected
	}, 2*time.Second, 20*time.Millisecond)

	var keptCalls atomic.Int32
	var removedCalls atomic.Int32

	unregKept := client.RegisterReconnectHandler(func() { keptCalls.Add(1) })
	defer unregKept()
	unregRemoved := client.RegisterReconnectHandler(func() { removedCalls.Add(1) })
	unregRemoved()
	unregRemoved() // idempotent

	srv1.stop()
	require.Eventually(t, func() bool {
		return !client.Status().Connected
	}, 2*time.Second, 20*time.Millisecond)

	srv2 := startMiniNATSServer(t, addr)
	t.Cleanup(srv2.stop)
	require.Eventually(t, func() bool {
		return client.Status().Connected && keptCalls.Load() >= 1
	}, 3*time.Second, 20*time.Millisecond)

	assert.Equal(t, int32(0), removedCalls.Load(), "unregistered reconnect handler must not fire")

	require.NoError(t, client.Close())
	// Registering after Close is a safe no-op.
	unregAfterClose := client.RegisterReconnectHandler(func() { removedCalls.Add(1) })
	unregAfterClose()
}

func TestClientRegisterReconnectHandler_FiresOnDeferredInitialConnect(t *testing.T) {
	addr := reserveTCPAddr(t)

	client, err := Connect(Config{
		Endpoints:      "nats://" + addr,
		Name:           "test-deferred-initial-connect",
		ReconnectWait:  25 * time.Millisecond,
		ConnectTimeout: 100 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	require.False(t, client.Status().Connected, "client must start disconnected when NATS is down")

	var handlerCalls atomic.Int32
	unreg := client.RegisterReconnectHandler(func() { handlerCalls.Add(1) })
	defer unreg()

	// Bring NATS online for the first time and verify reconnect handlers fire.
	srv := startMiniNATSServer(t, addr)
	t.Cleanup(srv.stop)

	require.Eventually(t, func() bool {
		return client.Status().Connected && handlerCalls.Load() == 1
	}, 3*time.Second, 20*time.Millisecond, "deferred initial connect must invoke registered reconnect handlers")
}

func TestValidateTLSConfig(t *testing.T) {
	assert.NoError(t, ValidateTLSConfig("", "", ""))
	assert.NoError(t, ValidateTLSConfig("/etc/ca.pem", "", ""))
	assert.NoError(t, ValidateTLSConfig("", "/etc/client.crt", "/etc/client.key"))
	assert.NoError(t, ValidateTLSConfig("/etc/ca.pem", "/etc/client.crt", "/etc/client.key"))

	require.ErrorContains(t, ValidateTLSConfig("", "/etc/client.crt", ""), "must both be set or both be empty")
	require.ErrorContains(t, ValidateTLSConfig("/etc/ca.pem", "", "/etc/client.key"), "must both be set or both be empty")
}

func TestConnectTLSOptionsAndMTLS(t *testing.T) {
	t.Run("rejects partial client cert/key", func(t *testing.T) {
		_, err := Connect(Config{
			Endpoints:   "tls://127.0.0.1:4222",
			TLSCertFile: "/tmp/only-cert.pem",
		})
		require.ErrorContains(t, err, "must both be set or both be empty")

		_, err = Connect(Config{
			Endpoints:  "tls://127.0.0.1:4222",
			TLSKeyFile: "/tmp/only-key.pem",
		})
		require.ErrorContains(t, err, "must both be set or both be empty")
	})

	t.Run("missing CA file returns error with redacted credentials", func(t *testing.T) {
		_, err := Connect(Config{
			Endpoints: "tls://user:supersecret@127.0.0.1:4222",
			TLSCAFile: filepath.Join(t.TempDir(), "missing-ca.pem"),
		})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "supersecret")
	})

	t.Run("connects over mTLS with CA and client cert/key", func(t *testing.T) {
		dir := t.TempDir()
		caFile, serverCert, clientCertFile, clientKeyFile, caPool := generateTestMTLSFiles(t, dir)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()

		var peerVerified atomic.Bool
		serverTLS := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCert},
			ClientCAs:    caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			rawConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer func() { _ = rawConn.Close() }()

			info := fmt.Sprintf("INFO {\"server_id\":\"mini-tls\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"tls_required\":true,\"tls_verify\":true,\"host\":\"127.0.0.1\",\"port\":%d}\r\n",
				ln.Addr().(*net.TCPAddr).Port)
			if _, wErr := rawConn.Write([]byte(info)); wErr != nil {
				return
			}

			tlsConn := tls.Server(rawConn, serverTLS)
			if hsErr := tlsConn.Handshake(); hsErr != nil {
				return
			}
			if len(tlsConn.ConnectionState().PeerCertificates) > 0 {
				peerVerified.Store(true)
			}

			reader := bufio.NewReader(tlsConn)
			for {
				line, rErr := reader.ReadString('\n')
				if rErr != nil {
					return
				}
				if strings.HasPrefix(strings.TrimSpace(line), "PING") {
					if _, wErr := tlsConn.Write([]byte("PONG\r\n")); wErr != nil {
						return
					}
				}
			}
		}()

		client, err := Connect(Config{
			Endpoints:      "tls://" + ln.Addr().String(),
			Name:           "test-mtls",
			TLSCAFile:      caFile,
			TLSCertFile:    clientCertFile,
			TLSKeyFile:     clientKeyFile,
			ConnectTimeout: 2 * time.Second,
			ReconnectWait:  50 * time.Millisecond,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = client.Close()
			<-done
		})

		assert.True(t, client.Status().Connected, "mTLS NATS client should connect")
		assert.True(t, peerVerified.Load(), "server should verify client certificate")
	})
}

func generateTestMTLSFiles(t *testing.T, dir string) (string, tls.Certificate, string, string, *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-nats-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.crt")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0600))

	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caPEM))

	signLeaf := func(cn string, isServer bool) (certPEM, keyPEM []byte) {
		leafKey, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, genErr)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, createErr := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &leafKey.PublicKey, caKey)
		require.NoError(t, createErr)
		keyDER, marshalErr := x509.MarshalECPrivateKey(leafKey)
		require.NoError(t, marshalErr)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	srvCertPEM, srvKeyPEM := signLeaf("nats-server", true)
	serverCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	require.NoError(t, err)

	cliCertPEM, cliKeyPEM := signLeaf("nats-client", false)
	clientCertFile := filepath.Join(dir, "client.crt")
	clientKeyFile := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(clientCertFile, cliCertPEM, 0600))
	require.NoError(t, os.WriteFile(clientKeyFile, cliKeyPEM, 0600))

	return caFile, serverCert, clientCertFile, clientKeyFile, caPool
}
