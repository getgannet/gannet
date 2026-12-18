package manager

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"sync"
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

const (
	streamAuthRecheckInterval = 30 * time.Second
	defaultMaxStreamsPerPeer  = 4
)

// GRPCServer implements flow.FlowServiceServer to authenticate peer streams
// and ingest traffic flow events into the bounded worker queue.
type GRPCServer struct {
	flowproto.UnimplementedFlowServiceServer

	signer            *trafficflow.TokenSigner
	repo              trafficflow.Repository
	store             store.Store
	worker            *Worker
	now               func() time.Time
	recheckInterval   time.Duration
	maxStreamsPerPeer int

	streamsMu     sync.Mutex
	activeStreams map[trafficflow.PeerID]int
}

// NewGRPCServer constructs a flow.FlowServiceServer implementation.
func NewGRPCServer(
	signer *trafficflow.TokenSigner,
	repo trafficflow.Repository,
	st store.Store,
	worker *Worker,
) *GRPCServer {
	return &GRPCServer{
		signer:            signer,
		repo:              repo,
		store:             st,
		worker:            worker,
		now:               time.Now,
		recheckInterval:   streamAuthRecheckInterval,
		maxStreamsPerPeer: defaultMaxStreamsPerPeer,
		activeStreams:     make(map[trafficflow.PeerID]int),
	}
}

// Events handles the bidirectional flow event stream from a NetBird peer.
func (s *GRPCServer) Events(stream flowproto.FlowService_EventsServer) error {
	ctx := stream.Context()

	claims, peer, err := s.authenticateStream(ctx)
	if err != nil {
		return err
	}

	if err := s.acquireStreamSlot(claims.PeerID); err != nil {
		return err
	}
	defer s.releaseStreamSlot(claims.PeerID)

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

		if now.Sub(lastAuthCheck) >= s.recheckInterval {
			if err := s.verifyPeerAuthorized(ctx, claims.AccountID, claims.PeerID, peer.Key); err != nil {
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

		if event.GetFlowFields() == nil {
			continue
		}

		if len(event.GetPublicKey()) == 0 || base64.StdEncoding.EncodeToString(event.GetPublicKey()) != peer.Key {
			return status.Error(codes.PermissionDenied, "flow event public key mismatch")
		}

		if err := validateFlowEvent(event); err != nil {
			return err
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

func (s *GRPCServer) acquireStreamSlot(peerID trafficflow.PeerID) error {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()

	limit := s.maxStreamsPerPeer
	if limit <= 0 {
		limit = defaultMaxStreamsPerPeer
	}
	if s.activeStreams[peerID] >= limit {
		return status.Error(codes.ResourceExhausted, "too many concurrent flow streams for peer")
	}
	s.activeStreams[peerID]++
	return nil
}

func (s *GRPCServer) releaseStreamSlot(peerID trafficflow.PeerID) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()

	if count := s.activeStreams[peerID]; count <= 1 {
		delete(s.activeStreams, peerID)
	} else {
		s.activeStreams[peerID] = count - 1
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

	if err := s.verifyPeerAuthorized(ctx, claims.AccountID, claims.PeerID, peer.Key); err != nil {
		return nil, nil, err
	}

	return claims, peer, nil
}

func (s *GRPCServer) verifyPeerAuthorized(ctx context.Context, accountID trafficflow.AccountID, peerID trafficflow.PeerID, expectedKey string) error {
	peer, err := s.store.GetPeerByID(ctx, store.LockingStrengthNone, string(accountID), string(peerID))
	if err != nil || peer == nil || peer.AccountID != string(accountID) || peer.Key != expectedKey {
		return status.Error(codes.PermissionDenied, "peer not authorized for flow stream")
	}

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

// validateFlowEvent checks untrusted peer-supplied byte fields before queuing so malformed
// UTF-8, NUL bytes, or oversized identifiers cannot poison SQL batches or amplify storage.
func validateFlowEvent(event *flowproto.FlowEvent) error {
	if eventID := event.GetEventId(); len(eventID) != 0 && len(eventID) != 16 {
		return status.Error(codes.InvalidArgument, "invalid event_id length")
	}

	ff := event.GetFlowFields()
	if flowID := ff.GetFlowId(); len(flowID) != 0 && len(flowID) != 16 && !isValidUTF8ID(flowID) {
		return status.Error(codes.InvalidArgument, "invalid flow_id")
	}
	if ruleID := ff.GetRuleId(); len(ruleID) > 0 && !isValidUTF8ID(ruleID) {
		return status.Error(codes.InvalidArgument, "invalid rule_id")
	}
	if srcRes := ff.GetSourceResourceId(); len(srcRes) > 0 && !isValidUTF8ID(srcRes) {
		return status.Error(codes.InvalidArgument, "invalid source_resource_id")
	}
	if dstRes := ff.GetDestResourceId(); len(dstRes) > 0 && !isValidUTF8ID(dstRes) {
		return status.Error(codes.InvalidArgument, "invalid dest_resource_id")
	}
	if srcIP := ff.GetSourceIp(); len(srcIP) != 0 && len(srcIP) != 4 && len(srcIP) != 16 {
		return status.Error(codes.InvalidArgument, "invalid source_ip length")
	}
	if dstIP := ff.GetDestIp(); len(dstIP) != 0 && len(dstIP) != 4 && len(dstIP) != 16 {
		return status.Error(codes.InvalidArgument, "invalid dest_ip length")
	}
	return nil
}
