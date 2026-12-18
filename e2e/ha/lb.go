//go:build hae2e

package ha

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck
)

// h2LoadBalancer is a lightweight HTTP/1.1 + HTTP/2 (h2c) + gRPC reverse proxy
// load balancer with round-robin routing and no application sticky sessions.
// It preserves HTTP/2 streaming frames and gRPC trailers.
type h2LoadBalancer struct {
	listener net.Listener
	server   *http.Server
	h1Trans  *http.Transport
	h2Trans  *http.Transport

	mu       sync.RWMutex
	backends []string
	counts   map[string]int64
	rr       atomic.Uint64

	closed atomic.Bool
	done   chan struct{}
}

func startH2LoadBalancer(t *testing.T, backends ...string) *h2LoadBalancer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen h2 load balancer")

	var h2Protocols http.Protocols
	h2Protocols.SetUnencryptedHTTP2(true)

	lb := &h2LoadBalancer{
		listener: ln,
		h1Trans: &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 10 * time.Second,
		},
		h2Trans: &http.Transport{
			Protocols: &h2Protocols,
		},
		counts: make(map[string]int64),
		done:   make(chan struct{}),
	}
	lb.SetBackends(backends...)

	//nolint:staticcheck // h2c handles unencrypted HTTP/2 gRPC and HTTP/1.1 probes on one listener
	h2Handler := h2c.NewHandler(http.HandlerFunc(lb.serveHTTP), &http2.Server{})
	lb.server = &http.Server{
		Handler:           h2Handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func(srv *http.Server, listener net.Listener, finished chan struct{}) {
		defer close(finished)
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			// Ignore expected errors during teardown.
			return
		}
	}(lb.server, ln, lb.done)

	t.Cleanup(lb.Close)
	return lb
}

func (lb *h2LoadBalancer) Addr() string {
	return lb.listener.Addr().String()
}

func (lb *h2LoadBalancer) BaseURL() string {
	return "http://" + lb.Addr()
}

func (lb *h2LoadBalancer) SetBackends(backends ...string) {
	lb.mu.Lock()
	lb.backends = append([]string(nil), backends...)
	lb.mu.Unlock()
}

func (lb *h2LoadBalancer) RemoveBackend(addr string) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	filtered := lb.backends[:0]
	for _, b := range lb.backends {
		if b != addr {
			filtered = append(filtered, b)
		}
	}
	lb.backends = filtered
}

func (lb *h2LoadBalancer) RequestCount(addr string) int64 {
	lb.mu.RLock()
	defer lb.mu.RUnlock()
	return lb.counts[addr]
}

func (lb *h2LoadBalancer) Close() {
	if !lb.closed.CompareAndSwap(false, true) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := lb.server.Shutdown(ctx); err != nil {
		_ = lb.server.Close()
	}
	_ = lb.listener.Close()
	lb.h1Trans.CloseIdleConnections()
	lb.h2Trans.CloseIdleConnections()
	<-lb.done
}

func (lb *h2LoadBalancer) pickBackend() (string, bool) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	if len(lb.backends) == 0 {
		return "", false
	}
	idx := lb.rr.Add(1) - 1
	target := lb.backends[idx%uint64(len(lb.backends))]
	lb.counts[target]++
	return target, true
}

func (lb *h2LoadBalancer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	target, ok := lb.pickBackend()
	if !ok {
		http.Error(w, "no healthy backends", http.StatusServiceUnavailable)
		return
	}

	targetURL := &url.URL{
		Scheme: "http",
		Host:   target,
	}

	var transport http.RoundTripper = lb.h1Trans
	if r.ProtoMajor == 2 {
		transport = lb.h2Trans
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = transport
	proxy.FlushInterval = -1
	proxy.ServeHTTP(w, r)
}
