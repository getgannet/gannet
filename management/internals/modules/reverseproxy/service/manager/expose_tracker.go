package manager

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/netbirdio/netbird/shared/management/status"
	log "github.com/sirupsen/logrus"
)

const (
	exposeTTL          = 90 * time.Second
	exposeReapInterval = 30 * time.Second
	maxExposesPerPeer  = 10
	exposeReapBatch    = 100
)

type exposeReaper struct {
	manager *Manager
}

// StartExposeReaper starts a background goroutine that reaps expired ephemeral services from the DB.
func (r *exposeReaper) StartExposeReaper(ctx context.Context) {
	go r.RunExposeReaper(ctx)
}

// RunExposeReaper runs the ephemeral-service reap loop synchronously until ctx is cancelled.
func (r *exposeReaper) RunExposeReaper(ctx context.Context) {
	// Start with a bounded random delay so replicas do not synchronize.
	rn := rand.IntN(10)
	if rn > 0 {
		delay := time.NewTimer(time.Duration(rn) * time.Second)
		select {
		case <-ctx.Done():
			delay.Stop()
			return
		case <-delay.C:
		}
	}

	ticker := time.NewTicker(exposeReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.reapExpiredExposes(ctx)
		}
	}
}

func (r *exposeReaper) reapExpiredExposes(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	expired, err := r.manager.store.GetExpiredEphemeralServices(ctx, exposeTTL, exposeReapBatch)
	if err != nil {
		if ctx.Err() == nil {
			log.Errorf("failed to get expired ephemeral services: %v", err)
		}
		return
	}

	for _, svc := range expired {
		if ctx.Err() != nil {
			return
		}
		log.Infof("reaping expired expose session for peer %s, domain %s", svc.SourcePeer, svc.Domain)

		err := r.manager.deleteExpiredPeerService(ctx, svc.AccountID, svc.SourcePeer, svc.ID)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return
		}

		if s, ok := status.FromError(err); ok && s.ErrorType == status.NotFound {
			log.Debugf("service %s was already deleted by another instance", svc.Domain)
		} else {
			log.Errorf("failed to delete expired peer-exposed service for domain %s: %v", svc.Domain, err)
		}
	}
}
