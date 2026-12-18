package manager

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowclient "github.com/netbirdio/netbird/flow/client"
	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

type grpcTestEnv struct {
	addr      string
	accountID string
	peerA     *nbpeer.Peer
	peerB     *nbpeer.Peer
	peerAKey  []byte
	repo      trafficflow.Repository
	store     *store.SqlStore
	signer    *trafficflow.TokenSigner
	worker    *Worker
	grpcSrv   *GRPCServer
}

func startTestFlowGRPCServer(t *testing.T, queueSize int) *grpcTestEnv {
	t.Helper()
	ctx := context.Background()
	repo, sqlStore := newTestSQLiteRepo(t)

	rawKeyA := make([]byte, 32)
	for i := range rawKeyA {
		rawKeyA[i] = byte(i + 1)
	}
	rawKeyB := make([]byte, 32)
	for i := range rawKeyB {
		rawKeyB[i] = byte(i + 50)
	}

	accountID := "acc-grpc"
	require.NoError(t, sqlStore.SaveUser(ctx, &types.User{
		Id:        "user-owner",
		AccountID: accountID,
		Role:      types.UserRoleOwner,
		Email:     "owner@example.com",
		Name:      "Owner User",
	}))
	peerA := &nbpeer.Peer{
		ID:        "peer-a",
		AccountID: accountID,
		Key:       base64.StdEncoding.EncodeToString(rawKeyA),
		IP:        netip.MustParseAddr("100.64.0.10"),
		Name:      "laptop-a",
		DNSLabel:  "laptop-a",
		UserID:    "user-owner",
		Meta:      nbpeer.PeerSystemMeta{OS: "linux"},
		Status:    &nbpeer.PeerStatus{},
	}
	peerB := &nbpeer.Peer{
		ID:        "peer-b",
		AccountID: accountID,
		Key:       base64.StdEncoding.EncodeToString(rawKeyB),
		IP:        netip.MustParseAddr("100.64.0.20"),
		Name:      "server-b",
		DNSLabel:  "server-b",
		Meta:      nbpeer.PeerSystemMeta{OS: "linux"},
		Status:    &nbpeer.PeerStatus{},
	}
	require.NoError(t, sqlStore.AddPeerToAccount(ctx, peerA))
	require.NoError(t, sqlStore.AddPeerToAccount(ctx, peerB))
	require.NoError(t, sqlStore.CreateGroup(ctx, &types.Group{
		ID:        "grp-allowed",
		AccountID: accountID,
		Name:      "Allowed",
	}))
	require.NoError(t, sqlStore.AddPeerToGroup(ctx, accountID, peerA.ID, "grp-allowed"))

	require.NoError(t, repo.SaveFlowSettings(ctx, &trafficflow.FlowSettings{
		AccountID:   trafficflow.AccountID(accountID),
		FlowEnabled: true,
		FlowGroups:  []string{"grp-allowed"},
	}))

	signer, err := trafficflow.NewTokenSigner("grpc-test-encryption-secret", time.Hour)
	require.NoError(t, err)

	enricher := NewEnricher(sqlStore, nil, time.Minute)
	worker := NewWorker(repo, enricher, Config{
		QueueSize:     queueSize,
		BatchSize:     10,
		FlushInterval: 20 * time.Millisecond,
		RetentionDays: -1,
	})
	t.Cleanup(worker.Stop)

	flowSrv := NewGRPCServer(signer, repo, sqlStore, worker)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer()
	flowproto.RegisterFlowServiceServer(srv, flowSrv)
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(srv.Stop)

	return &grpcTestEnv{
		addr:      lis.Addr().String(),
		accountID: accountID,
		peerA:     peerA,
		peerB:     peerB,
		peerAKey:  rawKeyA,
		repo:      repo,
		store:     sqlStore,
		signer:    signer,
		worker:    worker,
		grpcSrv:   flowSrv,
	}
}

func TestGRPCServer_EndToEndWithRealFlowClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	env := startTestFlowGRPCServer(t, 64)

	payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerA.ID), time.Now())
	require.NoError(t, err)

	// Connect using the real flow/client package.
	cl, err := flowclient.NewClient("http://"+env.addr, payload, sig, 5*time.Second)
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, cl.Close())
	}()

	ackCh := make(chan uuid.UUID, 4)
	recvCtx, recvCancel := context.WithCancel(ctx)
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		_ = cl.Receive(recvCtx, 5*time.Second, func(ack *flowproto.FlowEventAck) error {
			id, err := uuid.FromBytes(ack.GetEventId())
			if err == nil {
				ackCh <- id
			}
			return nil
		})
	}()

	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC().Truncate(time.Second)

	// Wait until flowclient finishes its initiator + header handshake and Send succeeds.
	require.Eventually(t, func() bool {
		err := cl.Send(&flowproto.FlowEvent{
			EventId:     eventID[:],
			Timestamp:   timestamppb.New(now),
			PublicKey:   env.peerAKey,
			WindowStart: timestamppb.New(now.Add(-10 * time.Second)),
			WindowEnd:   timestamppb.New(now),
			FlowFields: &flowproto.FlowFields{
				FlowId:    flowID[:],
				Type:      flowproto.Type_TYPE_START,
				Direction: flowproto.Direction_EGRESS,
				Protocol:  6,
				SourceIp:  env.peerA.IP.AsSlice(),
				DestIp:    env.peerB.IP.AsSlice(),
				ConnectionInfo: &flowproto.FlowFields_PortInfo{
					PortInfo: &flowproto.PortInfo{SourcePort: 45000, DestPort: 443},
				},
				RxBytes:     2048,
				TxBytes:     4096,
				RxPackets:   12,
				TxPackets:   18,
				NumOfStarts: 1,
			},
		})
		return err == nil
	}, 5*time.Second, 25*time.Millisecond)

	select {
	case ackedID := <-ackCh:
		assert.Equal(t, eventID, ackedID)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for FlowEventAck")
	}

	recvCancel()
	<-recvDone

	// Verify the event was enriched and persisted in SQLite.
	require.Eventually(t, func() bool {
		events, total, err := env.repo.ListByAccount(ctx, trafficflow.AccountID(env.accountID), trafficflow.TrafficEventFilter{})
		if err != nil || total != 1 || len(events) != 1 {
			return false
		}
		ev := events[0]
		return ev.ID == eventID.String() &&
			ev.FlowID == flowID.String() &&
			ev.SourceID == env.peerA.ID &&
			ev.DestinationID == env.peerB.ID &&
			ev.UserEmail == "owner@example.com" &&
			ev.RxBytes == 2048 &&
			ev.TxBytes == 4096
	}, 5*time.Second, 25*time.Millisecond)
}

func TestGRPCServer_AuthAndAuthorizationFailClosed(t *testing.T) {
	ctx := context.Background()
	env := startTestFlowGRPCServer(t, 64)

	conn, err := grpc.NewClient(env.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	client := flowproto.NewFlowServiceClient(conn)

	expectStreamError := func(t *testing.T, streamCtx context.Context, wantCode codes.Code) {
		t.Helper()
		stream, err := client.Events(streamCtx)
		require.NoError(t, err)
		_, recvErr := stream.Recv()
		require.Error(t, recvErr)
		st, ok := status.FromError(recvErr)
		require.True(t, ok, "expected gRPC status error, got %v", recvErr)
		assert.Equal(t, wantCode, st.Code())
	}

	t.Run("missing auth header", func(t *testing.T) {
		expectStreamError(t, ctx, codes.Unauthenticated)
	})

	t.Run("malformed auth token", func(t *testing.T) {
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer bad-token"))
		expectStreamError(t, mdCtx, codes.Unauthenticated)
	})

	t.Run("expired auth token", func(t *testing.T) {
		payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerA.ID), time.Now().Add(-2*time.Hour))
		require.NoError(t, err)
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
		expectStreamError(t, mdCtx, codes.Unauthenticated)
	})

	t.Run("account mismatch rejected", func(t *testing.T) {
		payload, sig, err := env.signer.Sign("acc-other", trafficflow.PeerID(env.peerA.ID), time.Now())
		require.NoError(t, err)
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
		expectStreamError(t, mdCtx, codes.PermissionDenied)
	})

	t.Run("peer not in allowed FlowGroups rejected", func(t *testing.T) {
		payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerB.ID), time.Now())
		require.NoError(t, err)
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
		expectStreamError(t, mdCtx, codes.PermissionDenied)
	})

	t.Run("spoofed public key on event rejected", func(t *testing.T) {
		payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerA.ID), time.Now())
		require.NoError(t, err)
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
		stream, err := client.Events(mdCtx)
		require.NoError(t, err)

		wrongKey := make([]byte, 32)
		wrongKey[0] = 0xFF
		require.NoError(t, stream.Send(&flowproto.FlowEvent{
			EventId:   uuid.New().NodeID(),
			PublicKey: wrongKey,
			FlowFields: &flowproto.FlowFields{
				Type: flowproto.Type_TYPE_START,
			},
		}))
		_, recvErr := stream.Recv()
		require.Error(t, recvErr)
		st, ok := status.FromError(recvErr)
		require.True(t, ok)
		assert.Equal(t, codes.PermissionDenied, st.Code())
	})

	t.Run("account flow disabled rejected", func(t *testing.T) {
		require.NoError(t, env.repo.SaveFlowSettings(ctx, &trafficflow.FlowSettings{
			AccountID:   trafficflow.AccountID(env.accountID),
			FlowEnabled: false,
		}))
		payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerA.ID), time.Now())
		require.NoError(t, err)
		mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
		expectStreamError(t, mdCtx, codes.PermissionDenied)
	})
}

func TestGRPCServer_BackpressureWithholdsAck(t *testing.T) {
	ctx := context.Background()
	env := startTestFlowGRPCServer(t, 1)

	// Stop the worker so Enqueue returns false (simulating backpressure/unavailable queue).
	env.worker.Stop()

	payload, sig, err := env.signer.Sign(trafficflow.AccountID(env.accountID), trafficflow.PeerID(env.peerA.ID), time.Now())
	require.NoError(t, err)

	conn, err := grpc.NewClient(env.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	client := flowproto.NewFlowServiceClient(conn)

	mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", fmt.Sprintf("Bearer %s.%s", sig, payload)))
	stream, err := client.Events(mdCtx)
	require.NoError(t, err)

	// Initiator still receives initiator ACK.
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	initAck, err := stream.Recv()
	require.NoError(t, err)
	assert.True(t, initAck.GetIsInitiator())

	// Send an event that cannot be enqueued and close send; server should finish cleanly without ACKing the dropped event.
	evID := uuid.New()
	require.NoError(t, stream.Send(&flowproto.FlowEvent{
		EventId:   evID[:],
		PublicKey: env.peerAKey,
		FlowFields: &flowproto.FlowFields{
			Type: flowproto.Type_TYPE_START,
		},
	}))
	require.NoError(t, stream.CloseSend())

	_, err = stream.Recv()
	require.Error(t, err, "unaccepted event must not be acknowledged")
}
