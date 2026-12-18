package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/ha/redact"
)

const (
	// LivezPath is the internal process liveness endpoint.
	LivezPath = "/livez"
	// ReadyzPath is the internal local serving readiness endpoint.
	ReadyzPath = "/readyz"
	// DependenciesPath is the internal shared-dependency health endpoint.
	DependenciesPath = "/healthz/dependencies"

	defaultDependencyCheckTimeout = 3 * time.Second
	httpReadHeaderTimeout         = 5 * time.Second
	httpReadTimeout               = 5 * time.Second
	httpWriteTimeout              = 10 * time.Second
	httpIdleTimeout               = 30 * time.Second
)

// DependencyName identifies a shared dependency reported by /healthz/dependencies.
type DependencyName string

const (
	DependencyPostgres DependencyName = "postgres"
	DependencyCache    DependencyName = "cache"
	DependencyNATS     DependencyName = "nats"
)

// DependencyCheck probes a shared dependency and returns nil when healthy.
type DependencyCheck func(ctx context.Context) error

// ReadinessState describes the local serving readiness of a replica.
type ReadinessState string

const (
	ReadinessStarting ReadinessState = "starting"
	ReadinessReady    ReadinessState = "ready"
	ReadinessDraining ReadinessState = "draining"
)

// DependencyStatus is the JSON health payload for one shared dependency.
type DependencyStatus struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// DependenciesResponse is the JSON body returned by /healthz/dependencies.
type DependenciesResponse struct {
	Status       string                              `json:"status"`
	Dependencies map[DependencyName]DependencyStatus `json:"dependencies"`
}

// ProbeResponse is the JSON body returned by /livez and /readyz.
type ProbeResponse struct {
	Status string `json:"status"`
}

// Handler serves /livez, /readyz, and /healthz/dependencies for internal
// orchestration and diagnostics, isolated from public load-balancer probes.
type Handler struct {
	mu           sync.RWMutex
	ready        bool
	draining     bool
	dependencies map[DependencyName]DependencyCheck
	checkTimeout time.Duration
	mux          *http.ServeMux
}

// NewHandler creates an internal health handler starting in the unready state.
func NewHandler() *Handler {
	h := &Handler{
		dependencies: make(map[DependencyName]DependencyCheck),
		checkTimeout: defaultDependencyCheckTimeout,
		mux:          http.NewServeMux(),
	}
	h.mux.HandleFunc(LivezPath, h.handleLivez)
	h.mux.HandleFunc(ReadyzPath, h.handleReadyz)
	h.mux.HandleFunc(DependenciesPath, h.handleDependencies)
	return h
}

// ServeHTTP dispatches internal health probe requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

// SetReady marks the replica ready to serve local traffic unless draining has started.
func (h *Handler) SetReady() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.draining {
		return
	}
	h.ready = true
}

// StartDraining marks the replica unready for shutdown draining. Once draining
// starts, subsequent SetReady calls are ignored.
func (h *Handler) StartDraining() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.draining = true
	h.ready = false
}

// State returns the current local readiness state.
func (h *Handler) State() ReadinessState {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.draining {
		return ReadinessDraining
	}
	if h.ready {
		return ReadinessReady
	}
	return ReadinessStarting
}

// RegisterDependency registers or replaces a shared-dependency health probe.
func (h *Handler) RegisterDependency(name DependencyName, check DependencyCheck) {
	if name == "" || check == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dependencies[name] = check
}

func (h *Handler) handleLivez(w http.ResponseWriter, r *http.Request) {
	if !allowProbeMethod(w, r) {
		return
	}
	writeJSON(w, r.Method, http.StatusOK, ProbeResponse{Status: "ok"})
}

func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !allowProbeMethod(w, r) {
		return
	}
	state := h.State()
	statusCode := http.StatusServiceUnavailable
	if state == ReadinessReady {
		statusCode = http.StatusOK
	}
	writeJSON(w, r.Method, statusCode, ProbeResponse{Status: string(state)})
}

func (h *Handler) handleDependencies(w http.ResponseWriter, r *http.Request) {
	if !allowProbeMethod(w, r) {
		return
	}

	checks := h.snapshotDependencies()
	ctx, cancel := context.WithTimeout(r.Context(), h.checkTimeout)
	defer cancel()

	results := make(map[DependencyName]DependencyStatus, len(checks))
	var resMu sync.Mutex
	var wg sync.WaitGroup

	for name, check := range checks {
		wg.Add(1)
		go func(depName DependencyName, fn DependencyCheck) {
			defer wg.Done()
			err := fn(ctx)
			depStatus := DependencyStatus{Status: "ok"}
			if err != nil {
				depStatus.Status = "unhealthy"
				depStatus.Error = redact.String(err.Error())
			}
			resMu.Lock()
			results[depName] = depStatus
			resMu.Unlock()
		}(name, check)
	}
	wg.Wait()

	overall := "ok"
	statusCode := http.StatusOK
	for _, st := range results {
		if st.Status != "ok" {
			overall = "degraded"
			statusCode = http.StatusServiceUnavailable
			break
		}
	}

	writeJSON(w, r.Method, statusCode, DependenciesResponse{
		Status:       overall,
		Dependencies: results,
	})
}

func (h *Handler) snapshotDependencies() map[DependencyName]DependencyCheck {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make(map[DependencyName]DependencyCheck, len(h.dependencies))
	for k, v := range h.dependencies {
		out[k] = v
	}
	return out
}

func allowProbeMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	w.WriteHeader(http.StatusMethodNotAllowed)
	return false
}

func writeJSON(w http.ResponseWriter, method string, statusCode int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if method == http.MethodHead {
		return
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Debugf("encode health probe response: %v", err)
	}
}

// Server hosts an internal Handler on its own HTTP listener.
type Server struct {
	mu       sync.Mutex
	handler  *Handler
	httpSrv  *http.Server
	listener net.Listener
	started  bool
	stopped  bool
	done     chan struct{}
}

// NewServer creates an internal health HTTP server.
func NewServer(handler *Handler) *Server {
	if handler == nil {
		handler = NewHandler()
	}
	return &Server{
		handler: handler,
	}
}

// Handler returns the underlying internal health Handler.
func (s *Server) Handler() *Handler {
	return s.handler
}

// Start binds addr and serves /livez, /readyz, and /healthz/dependencies.
func (s *Server) Start(addr string) (net.Listener, error) {
	s.mu.Lock()
	if s.started {
		ln := s.listener
		s.mu.Unlock()
		return ln, nil
	}
	if s.stopped {
		s.mu.Unlock()
		return nil, errors.New("health server already stopped")
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("listen internal health on %s: %w", addr, err)
	}

	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
	done := make(chan struct{})

	s.listener = ln
	s.httpSrv = httpSrv
	s.done = done
	s.started = true
	s.mu.Unlock()

	go func(srv *http.Server, listener net.Listener, finished chan struct{}) {
		defer close(finished)
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("internal health server stopped unexpectedly: %v", err)
		}
	}(httpSrv, ln, done)

	log.Infof("internal health server listening on %s", ln.Addr().String())
	return ln, nil
}

// Addr returns the bound listen address, or empty if not started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Shutdown gracefully stops the internal health HTTP server. It is idempotent.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	httpSrv := s.httpSrv
	done := s.done
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	if httpSrv == nil {
		return nil
	}

	err := httpSrv.Shutdown(ctx)
	if done != nil {
		<-done
	}
	return err
}
