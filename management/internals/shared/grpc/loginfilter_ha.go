package grpc

import (
	"context"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/ha/redact"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

// SetSharedLoginFilter configures the Redis/Valkey-backed login filter used in HA mode.
func (s *Server) SetSharedLoginFilter(filter SharedLoginFilter) {
	s.sharedLoginMu.Lock()
	s.sharedLoginFilter = filter
	s.sharedLoginMu.Unlock()
}

func (s *Server) getSharedLoginFilter() SharedLoginFilter {
	s.sharedLoginMu.RLock()
	defer s.sharedLoginMu.RUnlock()
	return s.sharedLoginFilter
}

func (s *Server) isHAEnabled() bool {
	return s.config != nil && s.config.HA.Enabled
}

func (s *Server) checkSyncLoginFilter(ctx context.Context, peerPubKey string, metaHashed uint64) error {
	if !s.isHAEnabled() {
		if !s.loginFilter.allowLogin(peerPubKey, metaHashed) {
			s.recordSyncBlocked(ctx, peerPubKey, metaHashed)
			if s.blockPeersWithSameConfig {
				return mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
			}
		}
		return nil
	}

	sf := s.getSharedLoginFilter()
	if sf == nil {
		log.WithContext(ctx).Warn("HA shared login filter is not configured")
		if s.blockPeersWithSameConfig {
			return status.Error(codes.Unavailable, "login filter unavailable")
		}
		return nil
	}

	allowed, err := sf.CheckAndRecord(ctx, peerPubKey, metaHashed, s.blockPeersWithSameConfig)
	if err != nil {
		log.WithContext(ctx).Warnf("HA shared login filter sync check failed: %v", redact.Error(err))
		if s.blockPeersWithSameConfig {
			return status.Error(codes.Unavailable, "login filter unavailable")
		}
		return nil
	}

	if !allowed {
		s.recordSyncBlocked(ctx, peerPubKey, metaHashed)
		if s.blockPeersWithSameConfig {
			return mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
		}
	}
	return nil
}

func (s *Server) checkLoginLoginFilter(ctx context.Context, peerPubKey string, metaHashed uint64) error {
	if !s.isHAEnabled() {
		if !s.loginFilter.allowLogin(peerPubKey, metaHashed) {
			s.recordLoginBlocked(ctx, peerPubKey, metaHashed)
			if s.blockPeersWithSameConfig {
				return internalStatus.ErrPeerAlreadyLoggedIn
			}
		}
		return nil
	}

	sf := s.getSharedLoginFilter()
	if sf == nil {
		log.WithContext(ctx).Warn("HA shared login filter is not configured")
		if s.blockPeersWithSameConfig {
			return status.Error(codes.Unavailable, "login filter unavailable")
		}
		return nil
	}

	allowed, err := sf.Check(ctx, peerPubKey, metaHashed)
	if err != nil {
		log.WithContext(ctx).Warnf("HA shared login filter login check failed: %v", redact.Error(err))
		if s.blockPeersWithSameConfig {
			return status.Error(codes.Unavailable, "login filter unavailable")
		}
		return nil
	}

	if !allowed {
		s.recordLoginBlocked(ctx, peerPubKey, metaHashed)
		if s.blockPeersWithSameConfig {
			return internalStatus.ErrPeerAlreadyLoggedIn
		}
	}
	return nil
}

func (s *Server) recordSyncBlocked(ctx context.Context, peerPubKey string, metaHashed uint64) {
	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountSyncRequestBlocked()
	}
	if s.logBlockedPeers {
		log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from syncing", peerPubKey, metaHashed)
	}
}

func (s *Server) recordLoginBlocked(ctx context.Context, peerPubKey string, metaHashed uint64) {
	if s.logBlockedPeers {
		log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from login", peerPubKey, metaHashed)
	}
	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountLoginRequestBlocked()
	}
}
