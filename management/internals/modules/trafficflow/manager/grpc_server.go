package manager

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

const streamAuthRecheckInterval = 30 * time.Second

// GRPCServer implements flow.FlowServiceServer to authenticate peer streams
// and ingest traffic flow events into the bounded worker queue.
type GRPCServer struct {
	flowproto.UnimplementedFlowServiceServer

	signer *trafficflow.TokenSigner
	repo   trafficflow.Repository
	store  store.Store
	worker *Worker
	now    func() time.Time
}

// NewGRPCServer constructs a flow.FlowServiceServer implementation.
func NewGRPCServer(
	signer *trafficflow.TokenSigner,
	repo trafficflow.Repository,
	st store.Store,
	worker *Worker,
) *GRPCServer {
	return &GRPCServer{
		signer: signer,
		repo:   repo,
		store:  st,
		worker: worker,
		now:    time.Now,
	}
}

// Events handles the bidirectional flow event stream from a NetBird peer.
func (s *GRPCServer) Events(stream flowproto.FlowService_EventsServer) error {
	ctx := stream.Context()

	claims, peer, err := s.authenticateStream(ctx)
	if err != nil {
		return err
	}

	if err := stream.SendHeader(metadata.Pairs("x-flow-status", "ok")); err != nil {
		return status.Errorf(codes.Internal, "send flow stream header: %v", err)
	}

	lastAuthCheck := s.now()
	for {
		event, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return status.FromContextError(ctx.Err()).Err()
			}
			return err
		}

		now := s.now().UTC()
		if now.Unix() >= claims.ExpiresAt {
			return status.Error(codes.Unauthenticated, "flow authorization token expired")
		}

		if now.Sub(lastAuthCheck) >= streamAuthRecheckInterval {
			if err := s.verifyPeerAuthorized(ctx, claims.AccountID, claims.PeerID); err != nil {
				return err
			}
			lastAuthCheck = now
		}

		if event.GetIsInitiator() {
			if err := stream.Send(&flowproto.FlowEventAck{IsInitiator: true}); err != nil {
				return err
			}
			continue
		}

		if len(event.GetPublicKey()) > 0 {
			if base64.StdEncoding.EncodeToString(event.GetPublicKey()) != peer.Key {
				return status.Error(codes.PermissionDenied, "flow event public key mismatch")
			}
		}

		if event.GetFlowFields() == nil {
			continue
		}

		accepted := s.worker.Enqueue(RawFlowEvent{
			AccountID:        claims.AccountID,
			ReporterPeerID:   claims.PeerID,
			Event:            event,
			ReceiveTimestamp: now,
		})
		if !accepted {
			// Apply backpressure by withholding the ACK so the peer retries with backoff.
			log.WithContext(ctx).WithFields(log.Fields{
				"account_id": claims.AccountID,
				"peer_id":    claims.PeerID,
			}).Debug("traffic flow ingestion queue full, withholding event ack")
			continue
		}

		if err := stream.Send(&flowproto.FlowEventAck{EventId: event.GetEventId()}); err != nil {
			return err
		}
	}
}

func (s *GRPCServer) authenticateStream(ctx context.Context) (*trafficflow.TokenClaims, *nbpeer.Peer, error) {
	if s.signer == nil || s.repo == nil || s.store == nil || s.worker == nil {
		return nil, nil, status.Error(codes.Unavailable, "traffic flow receiver is not configured")
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, nil, status.Error(codes.Unauthenticated, "missing flow authorization metadata")
	}

	authHeaders := md.Get("authorization")
	if len(authHeaders) == 0 {
		return nil, nil, status.Error(codes.Unauthenticated, "missing flow authorization header")
	}

	claims, err := s.signer.VerifyAuthorizationHeader(authHeaders[0], s.now())
	if err != nil {
		if errors.Is(err, trafficflow.ErrExpiredToken) {
			return nil, nil, status.Error(codes.Unauthenticated, "flow authorization token expired")
		}
		return nil, nil, status.Error(codes.Unauthenticated, "invalid flow authorization token")
	}

	peer, err := s.store.GetPeerByID(ctx, store.LockingStrengthNone, string(claims.AccountID), string(claims.PeerID))
	if err != nil || peer == nil || peer.AccountID != string(claims.AccountID) {
		return nil, nil, status.Error(codes.PermissionDenied, "peer not authorized for flow stream")
	}

	if err := s.verifyPeerAuthorized(ctx, claims.AccountID, claims.PeerID); err != nil {
		return nil, nil, err
	}

	return claims, peer, nil
}

func (s *GRPCServer) verifyPeerAuthorized(ctx context.Context, accountID trafficflow.AccountID, peerID trafficflow.PeerID) error {
	fs, err := s.repo.GetFlowSettings(ctx, accountID)
	if err != nil {
		return status.Error(codes.Internal, "load flow settings")
	}
	if !fs.FlowEnabled {
		return status.Error(codes.PermissionDenied, "traffic flow logging is disabled for account")
	}
	if len(fs.FlowGroups) == 0 {
		return nil
	}

	peerGroups, err := s.store.GetPeerGroupIDs(ctx, store.LockingStrengthNone, string(accountID), string(peerID))
	if err != nil {
		return status.Error(codes.Internal, "load peer groups")
	}
	if !fs.PeerEnabled(peerGroups) {
		return status.Error(codes.PermissionDenied, "peer is not in an enabled traffic flow group")
	}
	return nil
}
