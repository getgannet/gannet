package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	"github.com/netbirdio/netbird/shared/ha/redact"
	signaldispatcher "github.com/netbirdio/netbird/signal/dispatcher"
	"github.com/netbirdio/netbird/signal/server"
)

const (
	signalDrainTimeout          = 10 * time.Second
	signalHealthShutdownTimeout = 2 * time.Second
)

type haRuntime struct {
	cfg           signaldispatcher.Config
	healthHandler *health.Handler
	healthServer  *health.Server
	natsClient    *hanats.Client
	dispatcher    *signaldispatcher.NATSDispatcher
}

func initSignalHA(ctx context.Context, meter metric.Meter) (*haRuntime, error) {
	cfg, err := signaldispatcher.LoadConfigFromEnv()
	if err != nil {
		return nil, err
	}

	rt := &haRuntime{cfg: cfg}

	if cfg.HAEnabled() || cfg.HealthListenAddr != "" {
		rt.healthHandler = health.NewHandler()
	}

	if cfg.HealthListenAddr != "" {
		rt.healthServer = health.NewServer(rt.healthHandler)
		if _, err := rt.healthServer.Start(cfg.HealthListenAddr); err != nil {
			return nil, fmt.Errorf("start signal internal health server: %w", err)
		}
	}

	if !cfg.HAEnabled() {
		return rt, nil
	}

	natsClient, err := hanats.Connect(hanats.Config{
		Endpoints:   cfg.NATSEndpoints,
		Name:        "gannet-signal",
		TLSCAFile:   cfg.TLSCAFile,
		TLSCertFile: cfg.TLSCertFile,
		TLSKeyFile:  cfg.TLSKeyFile,
	})
	if err != nil {
		rt.closeOnStartupError()
		return nil, fmt.Errorf("initialize signal HA NATS client: %w", err)
	}
	rt.natsClient = natsClient

	rt.healthHandler.RegisterDependency(health.DependencyNATS, natsClient.HealthCheck)

	disp, err := signaldispatcher.NewNATSDispatcher(
		ctx,
		meter,
		signaldispatcher.NewClientBus(natsClient),
		signaldispatcher.WithPeerQueueSize(cfg.PeerQueueSize),
		signaldispatcher.WithOwnedCloser(natsClient),
	)
	if err != nil {
		rt.closeOnStartupError()
		return nil, fmt.Errorf("create signal NATS dispatcher: %w", err)
	}
	rt.dispatcher = disp

	log.Infof("Signal active-active HA mode enabled (nats=%s, peerQueueSize=%d)",
		redact.URLList(cfg.NATSEndpoints), cfg.PeerQueueSize)

	return rt, nil
}

func (r *haRuntime) serverOptions() []server.Option {
	if r == nil || r.dispatcher == nil {
		return nil
	}
	return []server.Option{server.WithMessageDispatcher(r.dispatcher)}
}

func (r *haRuntime) markReady() {
	if r != nil && r.healthHandler != nil {
		r.healthHandler.SetReady()
	}
}

func (r *haRuntime) startDraining() {
	if r != nil && r.healthHandler != nil {
		r.healthHandler.StartDraining()
	}
}

func (r *haRuntime) shutdownHealth(ctx context.Context) {
	if r == nil || r.healthServer == nil {
		return
	}
	sdCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signalHealthShutdownTimeout)
	defer cancel()
	if err := r.healthServer.Shutdown(sdCtx); err != nil {
		log.Debugf("shutdown signal internal health server: %v", err)
	}
}

func (r *haRuntime) closeOnStartupError() {
	if r == nil {
		return
	}
	if r.dispatcher != nil {
		if err := r.dispatcher.Close(); err != nil {
			log.Debugf("close signal NATS dispatcher after startup error: %v", err)
		}
	} else if r.natsClient != nil {
		if err := r.natsClient.Close(); err != nil {
			log.Debugf("close signal NATS client after startup error: %v", err)
		}
	}
	r.shutdownHealth(context.Background())
}

func drainSignalServer(
	ctx context.Context,
	srv *server.Server,
	grpcServer *grpc.Server,
	httpServers []*http.Server,
	listeners []net.Listener,
	ha *haRuntime,
) {
	ha.startDraining()
	if srv != nil {
		srv.StartDraining()
		srv.DisconnectPeers()
	}

	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signalDrainTimeout)
	defer cancel()

	var drainWG sync.WaitGroup
	for _, hs := range httpServers {
		if hs == nil {
			continue
		}
		drainWG.Add(1)
		go func(httpSrv *http.Server) {
			defer drainWG.Done()
			if err := httpSrv.Shutdown(drainCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warnf("shutdown signal HTTP server: %v", err)
			}
		}(hs)
	}

	if grpcServer != nil {
		drainWG.Add(1)
		go func(gs *grpc.Server) {
			defer drainWG.Done()
			stopped := make(chan struct{})
			go func() {
				gs.GracefulStop()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-drainCtx.Done():
				log.Warn("signal gRPC graceful stop timed out, forcing stop")
				gs.Stop()
				<-stopped
			}
		}(grpcServer)
	}

	drainWG.Wait()

	for _, ln := range listeners {
		if ln == nil {
			continue
		}
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("close signal listener: %v", err)
		}
	}

	if srv != nil {
		srv.Stop()
	}

	ha.shutdownHealth(ctx)
}
