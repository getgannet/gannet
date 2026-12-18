//go:build hae2e

package ha

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// faultProxy is a controllable TCP proxy that sits in front of a backend
// service so tests can inject deterministic network outages and recoveries
// without changing the client-visible host:port.
type faultProxy struct {
	target   string
	listener net.Listener

	blocked atomic.Bool
	closed  atomic.Bool

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startFaultProxy(t *testing.T, target string) *faultProxy {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen fault proxy")

	p := &faultProxy{
		target:   target,
		listener: ln,
		conns:    make(map[net.Conn]struct{}),
	}

	p.wg.Add(1)
	go p.acceptLoop()

	t.Cleanup(p.Close)
	return p
}

func (p *faultProxy) Addr() string {
	return p.listener.Addr().String()
}

// Block rejects new connections and forcibly closes all active proxied TCP
// connections to simulate an abrupt outage or network partition.
func (p *faultProxy) Block() {
	p.blocked.Store(true)
	p.closeAllConns()
}

// Unblock allows new TCP connections to reach the upstream target again.
func (p *faultProxy) Unblock() {
	p.blocked.Store(false)
}

// Close shuts down the proxy listener, terminates active connections, and waits
// for all forwarding goroutines to exit. It is idempotent.
func (p *faultProxy) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	_ = p.listener.Close()
	p.closeAllConns()
	p.wg.Wait()
}

func (p *faultProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.listener.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		if p.blocked.Load() {
			_ = clientConn.Close()
			continue
		}

		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(c)
		}(clientConn)
	}
}

func (p *faultProxy) handleConn(clientConn net.Conn) {
	upstreamConn, err := net.DialTimeout("tcp", p.target, 3*time.Second)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	if !p.trackPair(clientConn, upstreamConn) {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	defer func() {
		p.untrackConn(clientConn)
		p.untrackConn(upstreamConn)
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	}()

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		_ = upstreamConn.Close()
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		_ = clientConn.Close()
	}()
	copyWG.Wait()
}

func (p *faultProxy) trackPair(a, b net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() || p.blocked.Load() {
		return false
	}
	p.conns[a] = struct{}{}
	p.conns[b] = struct{}{}
	return true
}

func (p *faultProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *faultProxy) closeAllConns() {
	p.mu.Lock()
	active := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		active = append(active, c)
	}
	p.mu.Unlock()

	for _, c := range active {
		_ = c.Close()
	}
}
