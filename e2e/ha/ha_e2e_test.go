//go:build hae2e

package ha

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/internals/ha/lease"
	haloginfilter "github.com/netbirdio/netbird/management/internals/ha/loginfilter"
	"github.com/netbirdio/netbird/management/internals/ha/migrate"
	haworker "github.com/netbirdio/netbird/management/internals/ha/worker"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/ha/health"
	mgmtproto "github.com/netbirdio/netbird/shared/management/proto"
	signalproto "github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/util/crypt"
)

func TestHA_CoreControlPlaneAndFailureMatrix(t *testing.T) {
	cluster := startHACluster(t, clusterOpts{
		blockSamePeers:    true,
		reconcileInterval: 1 * time.Second,
		signalQueueSize:   16,
	})

	accountID, userID, setupKey := seedAccountAndSetupKey(t, cluster.mgmtA, "ha-matrix.gannet.test")

	t.Run("1_SharedServerKeyAcrossReplicas", func(t *testing.T) {
		clientA := cluster.mgmtA.DialGRPC(t)
		clientB := cluster.mgmtB.DialGRPC(t)
		clientLB := dialMgmtGRPC(t, cluster.mgmtLB.Addr())

		keyFromA := fetchServerKey(t, clientA)
		keyFromB := fetchServerKey(t, clientB)
		assert.Equal(t, keyFromA, keyFromB, "both Management replicas must advertise the same shared server WireGuard public key")

		// Fetch server key from replica A, then execute encrypted Login on replica B
		// on a brand-new connection (no sticky sessions).
		peerKey := newPeerKey(t)
		loginResp, err := loginPeer(t, clientB, keyFromA, peerKey, setupKey, "peer-shared-key-1")
		require.NoError(t, err, "encrypted Login on replica B using server key from replica A must succeed")
		assert.NotEmpty(t, loginResp.GetPeerConfig().GetAddress(), "login response should assign peer overlay address")

		// Reconnect and open an encrypted Sync stream on replica B using the key fetched from A.
		syncStream := openSyncStream(t, clientB, keyFromA, peerKey, "peer-shared-key-1")
		firstUpd := waitSyncUpdate(t, syncStream, 10*time.Second)
		require.NotNil(t, firstUpd.GetPeerConfig(), "initial SyncResponse must include PeerConfig")
		syncStream.Close()

		// Verify round-robin LB distributes GetServerKey and encrypted Login across both replicas
		// without application-level sticky sessions.
		peerKeyLB := newPeerKey(t)
		keyViaLB := fetchServerKey(t, clientLB)
		assert.Equal(t, keyFromA, keyViaLB)
		loginViaLB, err := loginPeer(t, clientLB, keyViaLB, peerKeyLB, setupKey, "peer-shared-key-lb")
		require.NoError(t, err, "encrypted Login via round-robin LB must succeed")
		assert.NotEmpty(t, loginViaLB.GetPeerConfig().GetAddress())

		assert.GreaterOrEqual(t, cluster.mgmtLB.RequestCount(cluster.mgmtA.Addr()), int64(1), "LB should route traffic to replica A")
		assert.GreaterOrEqual(t, cluster.mgmtLB.RequestCount(cluster.mgmtB.Addr()), int64(1), "LB should route traffic to replica B")
	})

	t.Run("2_ManagementFanoutAndMissedHintRecovery", func(t *testing.T) {
		clientA := cluster.mgmtA.DialGRPC(t)
		clientB := cluster.mgmtB.DialGRPC(t)
		serverKey := fetchServerKey(t, clientA)

		// Register Peer 1 and connect its Sync stream to replica A.
		peer1Key := newPeerKey(t)
		_, err := loginPeer(t, clientA, serverKey, peer1Key, setupKey, "fanout-peer-1")
		require.NoError(t, err)

		stream1 := openSyncStream(t, clientA, serverKey, peer1Key, "fanout-peer-1")
		_ = waitSyncUpdate(t, stream1, 10*time.Second)

		// Live cross-replica fanout: register Peer 2 on replica B and verify replica A
		// receives the NATS change hint and pushes Peer 2 into Peer 1's NetworkMap.
		hintsBefore := cluster.mgmtA.srv.HAFanoutCoordinator().Stats().HintsReceived
		peer2Key := newPeerKey(t)
		_, err = loginPeer(t, clientB, serverKey, peer2Key, setupKey, "fanout-peer-2")
		require.NoError(t, err)

		waitForRemotePeerInSync(t, stream1, peer2Key.PublicKey().String(), 5*time.Second)
		assert.Greater(t, cluster.mgmtA.srv.HAFanoutCoordinator().Stats().HintsReceived, hintsBefore,
			"replica A must receive cross-replica NATS change hint from replica B")

		// Missed-hint recovery: block all NATS proxies so hints cannot travel across replicas.
		cluster.infra.blockAllNATS()
		t.Cleanup(cluster.infra.unblockAllNATS)
		waitForCondition(t, 10*time.Second, "replica A NATS disconnected", func() bool {
			return !cluster.mgmtA.srv.HANATSClient().Status().Connected
		})

		// Mutate state on replica B by registering Peer 3 while NATS is completely down.
		peer3Key := newPeerKey(t)
		_, err = loginPeer(t, clientB, serverKey, peer3Key, setupKey, "fanout-peer-3-missed-hint")
		require.NoError(t, err)

		// Replica A must still converge Peer 1 from PostgreSQL within the 1s reconcileInterval.
		waitForRemotePeerInSync(t, stream1, peer3Key.PublicKey().String(), 6*time.Second)

		// Unblock NATS, wait for reconnect, then verify live NATS hints resume immediately.
		cluster.infra.unblockAllNATS()
		waitForNATSConnected(t, cluster.mgmtA.srv.HANATSClient(), 15*time.Second)
		waitForNATSConnected(t, cluster.mgmtB.srv.HANATSClient(), 15*time.Second)

		hintsAfterReconnect := cluster.mgmtA.srv.HAFanoutCoordinator().Stats().HintsReceived
		peer4Key := newPeerKey(t)
		_, err = loginPeer(t, clientB, serverKey, peer4Key, setupKey, "fanout-peer-4-post-reconnect")
		require.NoError(t, err)

		waitForRemotePeerInSync(t, stream1, peer4Key.PublicKey().String(), 5*time.Second)
		assert.Greater(t, cluster.mgmtA.srv.HAFanoutCoordinator().Stats().HintsReceived, hintsAfterReconnect,
			"replica A must receive live NATS hints again after reconnect")
		stream1.Close()
	})

	t.Run("3_CrossReplicaPeerJobsAndReaper", func(t *testing.T) {
		ctx := context.Background()
		clientA := cluster.mgmtA.DialGRPC(t)
		serverKey := fetchServerKey(t, clientA)

		// Register Peer 1 and open both Sync (for peer liveness ownership) and Job streams on replica A.
		peer1Key := newPeerKey(t)
		_, err := loginPeer(t, clientA, serverKey, peer1Key, setupKey, "jobs-peer-1")
		require.NoError(t, err)

		peer1Rec, err := cluster.mgmtA.srv.Store().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peer1Key.PublicKey().String())
		require.NoError(t, err)

		sync1 := openSyncStream(t, clientA, serverKey, peer1Key, "jobs-peer-1")
		_ = waitSyncUpdate(t, sync1, 10*time.Second)

		jobStream1 := openJobStream(t, clientA, serverKey, peer1Key)

		// Wait until peer liveness in PostgreSQL records replica A as owner and job channel is registered.
		waitForCondition(t, 5*time.Second, "peer 1 ownership recorded on replica A", func() bool {
			p, gErr := cluster.mgmtB.srv.Store().GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer1Rec.ID)
			return gErr == nil && p.Status.Connected && cluster.mgmtA.srv.JobManager().IsPeerConnected(peer1Rec.ID)
		})

		// 3a. Create job on replica B (non-owner) -> routes over NATS to replica A -> peer completes it.
		job1 := newTestBundleJob(userID, accountID, peer1Rec.ID)
		require.NoError(t, cluster.mgmtB.srv.JobManager().CreateAndRouteHAJob(ctx, accountID, peer1Rec.ID, job1),
			"job created on replica B must route to peer connected on replica A")

		var receivedReq *mgmtproto.JobRequest
		select {
		case receivedReq = <-jobStream1.requests:
		case err := <-jobStream1.errCh:
			t.Fatalf("job stream closed unexpectedly: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for cross-replica job request on replica A")
		}
		assert.Equal(t, job1.ID, string(receivedReq.GetID()))

		jobStream1.SendResponse(t, &mgmtproto.JobResponse{
			ID:     receivedReq.GetID(),
			Status: mgmtproto.JobStatus_succeeded,
			WorkloadResults: &mgmtproto.JobResponse_Bundle{
				Bundle: &mgmtproto.BundleResult{UploadKey: "ha-e2e-upload-key"},
			},
		})

		waitForCondition(t, 5*time.Second, "job 1 marked succeeded in PostgreSQL", func() bool {
			j, gErr := cluster.mgmtB.srv.Store().GetPeerJobByID(ctx, accountID, job1.ID)
			return gErr == nil && j.Status == types.JobStatusSucceeded
		})

		// 3b. Concurrent job creation across replica A and replica B -> exactly one wins.
		jobConcA := newTestBundleJob(userID, accountID, peer1Rec.ID)
		jobConcB := newTestBundleJob(userID, accountID, peer1Rec.ID)

		startCh := make(chan struct{})
		errA := make(chan error, 1)
		errB := make(chan error, 1)
		go func() {
			<-startCh
			errA <- cluster.mgmtA.srv.JobManager().CreateAndRouteHAJob(ctx, accountID, peer1Rec.ID, jobConcA)
		}()
		go func() {
			<-startCh
			errB <- cluster.mgmtB.srv.JobManager().CreateAndRouteHAJob(ctx, accountID, peer1Rec.ID, jobConcB)
		}()
		close(startCh)

		resA := <-errA
		resB := <-errB
		successCount := 0
		var winningID string
		if resA == nil {
			successCount++
			winningID = jobConcA.ID
		}
		if resB == nil {
			successCount++
			winningID = jobConcB.ID
		}
		assert.Equal(t, 1, successCount, "exactly one concurrent job creation must win (errA=%v, errB=%v)", resA, resB)

		// Drain and complete the winning concurrent job.
		select {
		case req := <-jobStream1.requests:
			assert.Equal(t, winningID, string(req.GetID()))
			jobStream1.SendResponse(t, &mgmtproto.JobResponse{
				ID:     req.GetID(),
				Status: mgmtproto.JobStatus_succeeded,
				WorkloadResults: &mgmtproto.JobResponse_Bundle{
					Bundle: &mgmtproto.BundleResult{UploadKey: "ha-e2e-concurrent-winner"},
				},
			})
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for winning concurrent job request")
		}
		waitForCondition(t, 5*time.Second, "winning concurrent job completed", func() bool {
			j, gErr := cluster.mgmtA.srv.Store().GetPeerJobByID(ctx, accountID, winningID)
			return gErr == nil && j.Status == types.JobStatusSucceeded
		})

		// 3c. Peer with no owner is rejected before routing.
		offlinePeerKey := newPeerKey(t)
		_, err = loginPeer(t, clientA, serverKey, offlinePeerKey, setupKey, "jobs-offline-peer")
		require.NoError(t, err)
		offlinePeer, err := cluster.mgmtA.srv.Store().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, offlinePeerKey.PublicKey().String())
		require.NoError(t, err)

		offlineJob := newTestBundleJob(userID, accountID, offlinePeer.ID)
		offlineErr := cluster.mgmtB.srv.JobManager().CreateAndRouteHAJob(ctx, accountID, offlinePeer.ID, offlineJob)
		require.Error(t, offlineErr, "job for peer with no active owner must be rejected")

		// 3d. Unresponsive peer -> expired-job reaper marks job failed past response_deadline
		// and releases the one-active-pending-job constraint.
		shortJob := newTestBundleJob(userID, accountID, peer1Rec.ID)
		require.NoError(t, cluster.mgmtB.srv.HAJobRouter().CreateAndRouteJob(ctx, accountID, peer1Rec.ID, shortJob, 250*time.Millisecond),
			"create job with short response deadline")

		// Receive the request on Peer 1 but intentionally do NOT reply.
		select {
		case req := <-jobStream1.requests:
			assert.Equal(t, shortJob.ID, string(req.GetID()))
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for short-deadline job request")
		}

		// Poll past response_deadline while triggering reaper passes so either our
		// manual pass or the background ha_peer_job_reaper singleton marks the job failed.
		waitForCondition(t, 5*time.Second, "expired pending job marked failed by reaper", func() bool {
			_ = cluster.mgmtA.srv.HAJobReaper().ReapOnce(ctx)
			row, gErr := cluster.mgmtB.srv.Store().GetPeerJobByID(ctx, accountID, shortJob.ID)
			return gErr == nil && row.Status == types.JobStatusFailed
		})

		expiredRow, err := cluster.mgmtB.srv.Store().GetPeerJobByID(ctx, accountID, shortJob.ID)
		require.NoError(t, err)
		assert.Equal(t, types.JobStatusFailed, expiredRow.Status, "expired job must be marked failed")

		// One-pending-job constraint is released: a new job for Peer 1 succeeds immediately.
		afterReapJob := newTestBundleJob(userID, accountID, peer1Rec.ID)
		require.NoError(t, cluster.mgmtB.srv.JobManager().CreateAndRouteHAJob(ctx, accountID, peer1Rec.ID, afterReapJob),
			"new job after expired-job reap must succeed")
		select {
		case req := <-jobStream1.requests:
			jobStream1.SendResponse(t, &mgmtproto.JobResponse{
				ID:     req.GetID(),
				Status: mgmtproto.JobStatus_succeeded,
				WorkloadResults: &mgmtproto.JobResponse_Bundle{
					Bundle: &mgmtproto.BundleResult{UploadKey: "ha-e2e-post-reap"},
				},
			})
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for post-reap job request")
		}
		waitForCondition(t, 5*time.Second, "post-reap job completed", func() bool {
			j, gErr := cluster.mgmtA.srv.Store().GetPeerJobByID(ctx, accountID, afterReapJob.ID)
			return gErr == nil && j.Status == types.JobStatusSucceeded
		})

		jobStream1.Close()
		sync1.Close()
	})

	t.Run("4_SharedLoginFilterAcrossReplicasAndValkeyOutage", func(t *testing.T) {
		clientA := cluster.mgmtA.DialGRPC(t)
		clientB := cluster.mgmtB.DialGRPC(t)
		serverKey := fetchServerKey(t, clientA)

		// Register a peer to exercise the shared atomic login filter across both replicas.
		peerKey := newPeerKey(t)
		_, err := loginPeer(t, clientA, serverKey, peerKey, setupKey, "lf-peer-init")
		require.NoError(t, err)

		// Alternate Sync attempts with distinct hostnames (distinct metadata hashes)
		// across replica A and replica B. DefaultMetaChangeLimit is 5, so attempts 1..5
		// succeed across replicas and attempt 6 is rejected consistently by both replicas.
		for i := 1; i <= haloginfilter.DefaultMetaChangeLimit; i++ {
			target := clientA
			if i%2 == 0 {
				target = clientB
			}
			s := openSyncStream(t, target, serverKey, peerKey, fmt.Sprintf("lf-host-%d", i))
			_ = waitSyncUpdate(t, s, 5*time.Second)
			s.Close()
		}

		// Attempt 6 on replica B must be denied by shared Valkey state.
		deniedErrB := syncExpectError(t, clientB, serverKey, peerKey, "lf-host-6-denied-b")
		require.Error(t, deniedErrB, "replica B must reject attempt exceeding shared meta change limit")
		assert.Equal(t, codes.PermissionDenied, status.Code(deniedErrB), "expected PermissionDenied on blocked sync, got %v", deniedErrB)

		// Attempt 7 on replica A must also be denied consistently.
		deniedErrA := syncExpectError(t, clientA, serverKey, peerKey, "lf-host-7-denied-a")
		require.Error(t, deniedErrA, "replica A must reject attempt exceeding shared meta change limit")
		assert.Equal(t, codes.PermissionDenied, status.Code(deniedErrA), "expected PermissionDenied on blocked sync, got %v", deniedErrA)

		// Valkey outage: hard-blocking mode (NB_BLOCK_SAME_PEERS=true) must fail closed
		// with codes.Unavailable, while Management's LB probe stays HTTP 200 and
		// /healthz/dependencies reports cache unhealthy without leaking credentials.
		freshPeerKey := newPeerKey(t)
		_, err = loginPeer(t, clientA, serverKey, freshPeerKey, setupKey, "lf-valkey-outage-peer")
		require.NoError(t, err)

		cluster.infra.valkeyProxy.Block()
		t.Cleanup(cluster.infra.valkeyProxy.Unblock)

		outageErr := syncExpectError(t, clientB, serverKey, freshPeerKey, "lf-valkey-outage-peer")
		require.Error(t, outageErr, "hard-blocking login filter must fail closed during Valkey outage")
		assert.Equal(t, codes.Unavailable, status.Code(outageErr), "expected codes.Unavailable on cache outage, got %v", outageErr)

		// Management public LB probe stays HTTP 200 and /readyz stays HTTP 200.
		lbCode, _ := httpProbe(t, cluster.mgmtLB.BaseURL()+"/oauth2/.well-known/openid-configuration")
		assert.Equal(t, http.StatusOK, lbCode, "Management LB probe must remain HTTP 200 during Valkey outage")

		readyCode, _ := httpProbe(t, cluster.mgmtA.HealthBaseURL()+health.ReadyzPath)
		assert.Equal(t, http.StatusOK, readyCode, "Management /readyz must remain HTTP 200 during Valkey outage")

		depCode, deps, rawBody := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
		assert.Equal(t, http.StatusServiceUnavailable, depCode)
		assert.Equal(t, "unhealthy", deps.Dependencies[health.DependencyCache].Status)
		assert.NotContains(t, rawBody, testCachePass, "cache password must never leak in dependency health")

		// Restore Valkey and verify recovery.
		cluster.infra.valkeyProxy.Unblock()
		waitForCondition(t, 10*time.Second, "Valkey dependency healthy again", func() bool {
			c, d, _ := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
			return c == http.StatusOK && d.Dependencies[health.DependencyCache].Status == "ok"
		})
	})

	t.Run("5_ProbesVsDependencyHealthDuringOutages", func(t *testing.T) {
		assertHealthyProbes := func(label string) {
			t.Helper()
			mgmtCode, mgmtBody := httpProbe(t, cluster.mgmtLB.BaseURL()+"/oauth2/.well-known/openid-configuration")
			assert.Equal(t, http.StatusOK, mgmtCode, "%s: Management LB probe must be 200", label)
			assert.Contains(t, mgmtBody, "\"issuer\"", "%s: Management OIDC discovery must return JSON", label)

			sigCode, _ := httpProbe(t, cluster.signalLB.BaseURL()+"/")
			assert.Equal(t, http.StatusMethodNotAllowed, sigCode, "%s: Signal LB probe GET / must be 405", label)

			mReady, _ := httpProbe(t, cluster.mgmtA.HealthBaseURL()+health.ReadyzPath)
			assert.Equal(t, http.StatusOK, mReady, "%s: Management /readyz must stay 200", label)

			sReady, _ := httpProbe(t, cluster.sigA.HealthBaseURL()+health.ReadyzPath)
			assert.Equal(t, http.StatusOK, sReady, "%s: Signal /readyz must stay 200", label)
		}

		// Baseline healthy.
		assertHealthyProbes("baseline")
		depCode, deps, _ := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
		assert.Equal(t, http.StatusOK, depCode)
		assert.Equal(t, "ok", deps.Dependencies[health.DependencyPostgres].Status)
		assert.Equal(t, "ok", deps.Dependencies[health.DependencyCache].Status)
		assert.Equal(t, "ok", deps.Dependencies[health.DependencyNATS].Status)

		sigDepCode, sigDeps, _ := probeDependencies(t, cluster.sigA.HealthBaseURL())
		assert.Equal(t, http.StatusOK, sigDepCode)
		assert.Equal(t, "ok", sigDeps.Dependencies[health.DependencyNATS].Status)

		// 5a. Kill 1 of 3 real NATS containers -> surviving 2-node cluster continues routing!
		cluster.infra.terminateNATSNode(t, 2)
		waitForNATSConnected(t, cluster.mgmtA.srv.HANATSClient(), 15*time.Second)
		waitForNATSConnected(t, cluster.mgmtB.srv.HANATSClient(), 15*time.Second)
		waitForNATSConnected(t, cluster.sigA.natsClient, 15*time.Second)
		waitForNATSConnected(t, cluster.sigB.natsClient, 15*time.Second)

		// Verify cross-replica Signal routing still works on the surviving 2 NATS nodes.
		p1 := newPeerKey(t).PublicKey().String()
		p2 := newPeerKey(t).PublicKey().String()
		sigClientA := cluster.sigA.DialGRPC(t)
		sigClientB := cluster.sigB.DialGRPC(t)
		h1 := connectSignalPeer(t, sigClientA, p1)
		h2 := connectSignalPeer(t, sigClientB, p2)
		_, err := sigClientA.Send(context.Background(), &signalproto.EncryptedMessage{
			Key:       p1,
			RemoteKey: p2,
			Body:      []byte("after-one-nats-node-loss"),
		})
		require.NoError(t, err)
		select {
		case got := <-h2.messages:
			assert.Equal(t, []byte("after-one-nats-node-loss"), got.GetBody())
		case <-time.After(5 * time.Second):
			t.Fatal("cross-replica Signal routing failed after losing 1 of 3 NATS nodes")
		}
		h1.Close()
		h2.Close()
		assertHealthyProbes("one-nats-node-lost")

		// 5b. Full NATS outage -> probes stay 200/405, /readyz stays 200, dependency health reports NATS unhealthy without credentials.
		cluster.infra.blockAllNATS()
		t.Cleanup(cluster.infra.unblockAllNATS)
		waitForCondition(t, 10*time.Second, "Management and Signal report NATS unhealthy", func() bool {
			mc, md, _ := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
			sc, sd, _ := probeDependencies(t, cluster.sigA.HealthBaseURL())
			return mc == http.StatusServiceUnavailable && md.Dependencies[health.DependencyNATS].Status == "unhealthy" &&
				sc == http.StatusServiceUnavailable && sd.Dependencies[health.DependencyNATS].Status == "unhealthy"
		})
		assertHealthyProbes("full-nats-outage")
		_, _, mgmtRaw := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
		_, _, sigRaw := probeDependencies(t, cluster.sigA.HealthBaseURL())
		assert.NotContains(t, mgmtRaw, testNATSPass, "NATS password must not leak in Management dependency health")
		assert.NotContains(t, sigRaw, testNATSPass, "NATS password must not leak in Signal dependency health")

		cluster.infra.unblockAllNATS()
		waitForNATSConnected(t, cluster.mgmtA.srv.HANATSClient(), 15*time.Second)
		waitForNATSConnected(t, cluster.mgmtB.srv.HANATSClient(), 15*time.Second)
		waitForNATSConnected(t, cluster.sigA.natsClient, 15*time.Second)
		waitForNATSConnected(t, cluster.sigB.natsClient, 15*time.Second)

		// 5c. PostgreSQL disruption -> Management LB probe STILL returns HTTP 200,
		// Signal LB probe stays 405, /readyz stays 200, dependency health reports postgres unhealthy with credentials redacted.
		cluster.infra.pgProxy.Block()
		t.Cleanup(cluster.infra.pgProxy.Unblock)

		pgDepCode, pgDeps, pgRaw := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
		assert.Equal(t, http.StatusServiceUnavailable, pgDepCode)
		assert.Equal(t, "unhealthy", pgDeps.Dependencies[health.DependencyPostgres].Status)
		assert.NotContains(t, pgRaw, testPGPass, "PostgreSQL password must not leak in dependency health")
		assertHealthyProbes("postgres-outage")

		cluster.infra.pgProxy.Unblock()
		waitForCondition(t, 10*time.Second, "PostgreSQL dependency recovers", func() bool {
			c, d, _ := probeDependencies(t, cluster.mgmtA.HealthBaseURL())
			return c == http.StatusOK && d.Dependencies[health.DependencyPostgres].Status == "ok"
		})
	})

	t.Run("6_SignalCrossReplicaFailoverAndQueueSaturation", func(t *testing.T) {
		sigClientA := cluster.sigA.DialGRPC(t)
		sigClientB := cluster.sigB.DialGRPC(t)

		peer1 := newPeerKey(t).PublicKey().String()
		peer2 := newPeerKey(t).PublicKey().String()

		// Connect Peer 1 to Signal replica A and Peer 2 to Signal replica B.
		h1 := connectSignalPeer(t, sigClientA, peer1)
		h2 := connectSignalPeer(t, sigClientB, peer2)

		// Bidirectional signaling across replicas via NATS.
		_, err := sigClientA.Send(context.Background(), &signalproto.EncryptedMessage{
			Key:       peer1,
			RemoteKey: peer2,
			Body:      []byte("sig-a-to-b"),
		})
		require.NoError(t, err)
		select {
		case got := <-h2.messages:
			assert.Equal(t, []byte("sig-a-to-b"), got.GetBody())
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for cross-replica Signal message A -> B")
		}

		_, err = sigClientB.Send(context.Background(), &signalproto.EncryptedMessage{
			Key:       peer2,
			RemoteKey: peer1,
			Body:      []byte("sig-b-to-a"),
		})
		require.NoError(t, err)
		select {
		case got := <-h1.messages:
			assert.Equal(t, []byte("sig-b-to-a"), got.GetBody())
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for cross-replica Signal message B -> A")
		}

		// Kill Signal replica A and remove it from the Signal LB pool.
		cluster.signalLB.RemoveBackend(cluster.sigA.Addr())
		cluster.sigA.Stop()
		h1.Close()

		// Peer 1 reconnects through Signal LB (landing on Signal replica B) and signaling continues.
		sigLBClient := dialSignalGRPC(t, cluster.signalLB.Addr())
		h1Reconn := connectSignalPeer(t, sigLBClient, peer1)
		_, err = sigLBClient.Send(context.Background(), &signalproto.EncryptedMessage{
			Key:       peer1,
			RemoteKey: peer2,
			Body:      []byte("after-sig-a-kill"),
		})
		require.NoError(t, err)
		select {
		case got := <-h2.messages:
			assert.Equal(t, []byte("after-sig-a-kill"), got.GetBody())
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Signal message after replica A failover")
		}
		h1Reconn.Close()
		h2.Close()

		// Queue saturation: spin up a Signal replica with tiny per-peer queue (size 2),
		// attach a stalled peer stream, burst 40 messages from Signal replica B over NATS,
		// and verify drops are recorded via dispatcher_messages_dropped_total without blocking sender.
		sigSmallQ := startSignalReplica(t, "sig-smallq", cluster.infra.natsURLs, 2)
		slowPeer := newPeerKey(t).PublicKey().String()
		senderPeer := newPeerKey(t).PublicKey().String()

		slowCtx, slowCancel := context.WithCancel(
			context.Background(),
		)
		defer slowCancel()
		stalled := newBlockedSignalStream(slowCtx, slowPeer)
		streamDone := make(chan error, 1)
		go func() {
			streamDone <- sigSmallQ.srv.ConnectStream(stalled)
		}()
		select {
		case <-stalled.registered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for slow peer registration")
		}

		const burst = 40
		for i := range burst {
			_, sendErr := sigClientB.Send(context.Background(), &signalproto.EncryptedMessage{
				Key:       senderPeer,
				RemoteKey: slowPeer,
				Body:      []byte(fmt.Sprintf("burst-%d", i)),
			})
			require.NoError(t, sendErr, "sender gRPC Send must succeed under at-most-once delivery")
		}

		waitForCondition(t, 5*time.Second, "dispatcher_messages_dropped_total rises under queue saturation", func() bool {
			return sigSmallQ.MetricSum(t, "dispatcher_messages_dropped_total") > 0
		})
		dropped := sigSmallQ.MetricSum(t, "dispatcher_messages_dropped_total")
		assert.Greater(t, dropped, int64(0), "saturated peer queue must record dropped messages")

		// Release the stalled stream cleanly.
		slowCancel()
		close(stalled.unblock)
		select {
		case <-streamDone:
		case <-time.After(5 * time.Second):
			t.Fatal("stalled signal stream did not exit after cancel")
		}
	})

	t.Run("7_GracefulDrain", func(t *testing.T) {
		ctx := context.Background()
		clientA := cluster.mgmtA.DialGRPC(t)
		clientB := cluster.mgmtB.DialGRPC(t)
		serverKey := fetchServerKey(t, clientA)

		// Connect Peer 1 to Management replica A and Peer 2 to Management replica B.
		peer1Key := newPeerKey(t)
		peer2Key := newPeerKey(t)
		_, err := loginPeer(t, clientA, serverKey, peer1Key, setupKey, "drain-peer-1")
		require.NoError(t, err)
		_, err = loginPeer(t, clientB, serverKey, peer2Key, setupKey, "drain-peer-2")
		require.NoError(t, err)

		streamA := openSyncStream(t, clientA, serverKey, peer1Key, "drain-peer-1")
		_ = waitSyncUpdate(t, streamA, 10*time.Second)

		streamB := openSyncStream(t, clientB, serverKey, peer2Key, "drain-peer-2")
		_ = waitSyncUpdate(t, streamB, 10*time.Second)

		// Locate a real registered singleton worker led by replica A so we verify
		// BaseServer.Stop() releases its PostgreSQL lease immediately without manual stop.
		workersA := cluster.mgmtA.srv.HAWorkerRegistry().Workers()
		workersB := cluster.mgmtB.srv.HAWorkerRegistry().Workers()
		require.NotEmpty(t, workersA, "replica A must have registered HA singleton workers")

		var ledTask lease.TaskName
		waitForCondition(t, 5*time.Second, "replica A leads at least one registered singleton worker", func() bool {
			for taskName, w := range workersA {
				if w.IsLeader() {
					ledTask = taskName
					return true
				}
			}
			return false
		})
		require.NotEmpty(t, ledTask)
		if wB := workersB[ledTask]; wB != nil {
			assert.False(t, wB.IsLeader(), "replica B must not lead %s while replica A holds the lease", ledTask)
		}

		// Flip replica A into draining state: /readyz -> 503 while /livez stays 200.
		readyBefore, _ := httpProbe(t, cluster.mgmtA.HealthBaseURL()+health.ReadyzPath)
		assert.Equal(t, http.StatusOK, readyBefore)

		cluster.mgmtA.srv.HAHealthHandler().StartDraining()

		readyDraining, _ := httpProbe(t, cluster.mgmtA.HealthBaseURL()+health.ReadyzPath)
		assert.Equal(t, http.StatusServiceUnavailable, readyDraining, "/readyz must return 503 once draining starts")
		liveDraining, _ := httpProbe(t, cluster.mgmtA.HealthBaseURL()+health.LivezPath)
		assert.Equal(t, http.StatusOK, liveDraining, "/livez must remain 200 while draining")

		// Remove replica A from LB and call BaseServer.Stop() directly (which stops
		// registered HA workers and releases their PostgreSQL leases cleanly).
		cluster.mgmtLB.RemoveBackend(cluster.mgmtA.Addr())
		cluster.mgmtA.Stop()

		// Stream on replica A closes cleanly.
		select {
		case <-streamA.errCh:
		case <-time.After(5 * time.Second):
			t.Fatal("stream on drained replica A did not close")
		}

		// Verify replica A's registered worker lease was released immediately by
		// BaseServer.Stop() (well before the 30s default TTL): either replica B's
		// registered worker already took over, or replica B can acquire the lease now.
		wB := workersB[ledTask]
		if wB == nil || !wB.IsLeader() {
			lB, acquired, acqErr := cluster.mgmtB.srv.HALeaseManager().Acquire(ctx, ledTask, 5*time.Second)
			require.NoError(t, acqErr)
			if acquired {
				require.NoError(t, cluster.mgmtB.srv.HALeaseManager().Release(ctx, lB))
			} else {
				require.NotNil(t, wB)
				assert.True(t, wB.IsLeader(), "replica B must own or immediately acquire released lease %s", ledTask)
			}
		}

		// Replica B continues serving through LB: Peer 1 reconnects via LB and Peer 2 receives updates.
		lbClient := dialMgmtGRPC(t, cluster.mgmtLB.Addr())
		stream1Reconn := openSyncStream(t, lbClient, serverKey, peer1Key, "drain-peer-1")
		upd1 := waitSyncUpdate(t, stream1Reconn, 10*time.Second)
		assert.NotNil(t, upd1.GetPeerConfig(), "Peer 1 must receive fresh map from replica B after replica A drains")

		// Trigger an update on replica B and verify Peer 2 on replica B stays uninterrupted.
		peer3Key := newPeerKey(t)
		_, err = loginPeer(t, lbClient, serverKey, peer3Key, setupKey, "drain-peer-3")
		require.NoError(t, err)
		waitForRemotePeerInSync(t, streamB, peer3Key.PublicKey().String(), 5*time.Second)

		stream1Reconn.Close()
		streamB.Close()
	})
}

func TestHA_RedisCompatibilitySmoke(t *testing.T) {
	ctx := context.Background()
	redisURL := startStandaloneRedis(t)

	storeA, err := nbcache.NewRequiredRedisStore(ctx, redisURL, nbcache.DefaultStoreMaxConn)
	require.NoError(t, err, "connect replica A cache store to redis:7-alpine")
	if closer, ok := storeA.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}

	storeB, err := nbcache.NewRequiredRedisStore(ctx, redisURL, nbcache.DefaultStoreMaxConn)
	require.NoError(t, err, "connect replica B cache store to redis:7-alpine")
	if closer, ok := storeB.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}

	hcA, ok := storeA.(nbcache.HealthChecker)
	require.True(t, ok, "redis store must implement HealthChecker")
	require.NoError(t, hcA.Ping(ctx), "redis health ping must succeed")

	spA, ok := storeA.(nbcache.ScripterProvider)
	require.True(t, ok, "redis store must implement ScripterProvider")
	spB, ok := storeB.(nbcache.ScripterProvider)
	require.True(t, ok, "redis store must implement ScripterProvider")

	cfg := haloginfilter.Config{
		ReconnThreshold:   1 * time.Minute,
		BaseBlockDuration: 30 * time.Second,
		ReconnLimitForBan: 6,
		MetaChangeLimit:   3,
		MaxBanLevel:       4,
	}
	filterA, err := haloginfilter.NewSharedFilter(spA.RedisScripter(), cfg)
	require.NoError(t, err)
	filterB, err := haloginfilter.NewSharedFilter(spB.RedisScripter(), cfg)
	require.NoError(t, err)

	peerKey := newPeerKey(t).PublicKey().String()

	// Concurrent reconnect attempts split across both replicas share atomic Lua state on Redis 7.
	const totalAttempts = 12
	var allowedCount atomic.Int32
	var deniedCount atomic.Int32
	var wg sync.WaitGroup
	for i := range totalAttempts {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			f := filterA
			if idx%2 == 1 {
				f = filterB
			}
			allowed, cErr := f.CheckAndRecord(ctx, peerKey, 4242, true)
			assert.NoError(t, cErr)
			if allowed {
				allowedCount.Add(1)
			} else {
				deniedCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	assert.Equal(t, int32(cfg.ReconnLimitForBan+1), allowedCount.Load(), "exactly ReconnLimitForBan+1 attempts trigger ban atomically on Redis 7")
	assert.Equal(t, int32(totalAttempts-(cfg.ReconnLimitForBan+1)), deniedCount.Load(), "remaining attempts must be denied atomically")

	// Subsequent check on both replicas reports banned.
	okA, err := filterA.Check(ctx, peerKey, 4242)
	require.NoError(t, err)
	assert.False(t, okA, "replica A must observe ban on Redis 7")

	okB, err := filterB.Check(ctx, peerKey, 4242)
	require.NoError(t, err)
	assert.False(t, okB, "replica B must observe ban on Redis 7")
}

func TestHA_ConcurrentMigrationAndWorkerLeaseFailover(t *testing.T) {
	ctx := context.Background()
	infra := startHAInfra(t)

	configureHAEnv(t, infra.pgDSN, false)

	encKey, err := crypt.GenerateKey()
	require.NoError(t, err)

	lb := startH2LoadBalancer(t)

	// Start two full HA Management BaseServer replicas concurrently against a brand-new empty PostgreSQL DB.
	// Child goroutines use startMgmtReplicaE (no testing.T assertions) and return errors to the main goroutine.
	dirA := t.TempDir()
	dirB := t.TempDir()
	var (
		repA *mgmtReplica
		repB *mgmtReplica
		errA error
		errB error
		wg   sync.WaitGroup
	)
	startOne := func(name, dataDir string, dst **mgmtReplica, dstErr *error) {
		defer wg.Done()
		*dst, *dstErr = startMgmtReplicaE(mgmtReplicaOpts{
			name:              name,
			dataDir:           dataDir,
			pgDSN:             infra.pgDSN,
			valkeyURL:         infra.valkeyURL,
			natsURLs:          infra.natsURLs,
			encKey:            encKey,
			lbBaseURL:         lb.BaseURL(),
			lbAddr:            lb.Addr(),
			reconcileInterval: 2 * time.Second,
			signalURI:         "127.0.0.1:10000",
		})
	}
	wg.Add(2)
	go startOne("concurrent-a", dirA, &repA, &errA)
	go startOne("concurrent-b", dirB, &repB, &errB)
	wg.Wait()

	if repA != nil {
		t.Cleanup(repA.Stop)
	}
	if repB != nil {
		t.Cleanup(repB.Stop)
	}
	require.NoError(t, errA, "concurrent startup of replica A")
	require.NoError(t, errB, "concurrent startup of replica B")
	require.NotNil(t, repA)
	require.NotNil(t, repB)

	// Verify both replicas serialized migrations cleanly and loaded the same bootstrapped shared server key.
	keyA := fetchServerKey(t, repA.DialGRPC(t))
	keyB := fetchServerKey(t, repB.DialGRPC(t))
	assert.Equal(t, keyA, keyB, "concurrently started replicas must share the bootstrapped server WireGuard key")
	assert.NotEqual(t, repA.srv.HAInstanceID(), repB.srv.HAInstanceID(), "each replica must have a unique stable haInstanceID")

	// Verify migration ledger recorded all four PostgreSQL stores.
	checkConn, err := db.OpenPostgresWithoutPool(ctx, infra.pgDSN, db.WithMaxOpenConns(2))
	require.NoError(t, err)
	t.Cleanup(func() { _ = checkConn.Close() })

	for _, storeName := range []migrate.StoreName{
		migrate.StoreManagement,
		migrate.StoreActivity,
		migrate.StoreAccessLogs,
		migrate.StoreAuth,
	} {
		runner, rErr := migrate.NewRunner(checkConn, storeName)
		require.NoError(t, rErr)
		versions, vErr := runner.AppliedVersions(ctx)
		require.NoError(t, vErr)
		assert.NotEmpty(t, versions, "migration ledger must record applied steps for store %s", storeName)
	}

	// Singleton worker leadership failover and fencing token increment.
	taskName := lease.TaskName("ha_e2e_failover_fenced_worker")
	var (
		mu             sync.Mutex
		activeCount    int
		maxConcurrent  int
		leaderCh       = make(chan lease.Lease, 4)
		replicaALeader atomic.Bool
		replicaBLeader atomic.Bool
	)

	makeWorker := func(mgr *lease.Manager, flag *atomic.Bool) *haworker.SingletonWorker {
		w, wErr := haworker.NewSingletonWorker(
			mgr,
			haworker.SingletonConfig{
				TaskName:      taskName,
				TTL:           900 * time.Millisecond,
				RenewInterval: 200 * time.Millisecond,
				RetryInterval: 100 * time.Millisecond,
				SafetyMargin:  200 * time.Millisecond,
			},
			func(workCtx context.Context, held lease.Lease) error {
				flag.Store(true)
				mu.Lock()
				activeCount++
				if activeCount > maxConcurrent {
					maxConcurrent = activeCount
				}
				mu.Unlock()
				defer func() {
					flag.Store(false)
					mu.Lock()
					activeCount--
					mu.Unlock()
				}()

				select {
				case leaderCh <- held:
				default:
				}
				<-workCtx.Done()
				return workCtx.Err()
			},
		)
		require.NoError(t, wErr)
		return w
	}

	workerA := makeWorker(repA.srv.HALeaseManager(), &replicaALeader)
	workerB := makeWorker(repB.srv.HALeaseManager(), &replicaBLeader)
	t.Cleanup(workerA.Stop)
	t.Cleanup(workerB.Stop)

	require.NoError(t, workerA.Start(ctx))
	require.NoError(t, workerB.Start(ctx))

	var firstLease lease.Lease
	select {
	case firstLease = <-leaderCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial singleton worker leader")
	}
	assert.GreaterOrEqual(t, firstLease.FencingToken, int64(1))

	// Execute a fenced PostgreSQL transaction with the active leader's token -> succeeds.
	activeMgr := repA.srv.HALeaseManager()
	if firstLease.OwnerID == repB.srv.HAInstanceID() {
		activeMgr = repB.srv.HALeaseManager()
	}
	require.NoError(t, haworker.RunFencedTx(ctx, checkConn, activeMgr, firstLease, func(_ *db.Tx) error {
		return nil
	}), "fenced write with current active lease must succeed")

	// Stop the current leader worker (and replica) to force failover to the standby.
	if firstLease.OwnerID == repA.srv.HAInstanceID() {
		workerA.Stop()
	} else {
		workerB.Stop()
	}

	var secondLease lease.Lease
	select {
	case secondLease = <-leaderCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for standby singleton worker failover")
	}
	assert.NotEqual(t, firstLease.OwnerID, secondLease.OwnerID, "standby replica must acquire leadership after leader stops")
	assert.Greater(t, secondLease.FencingToken, firstLease.FencingToken, "new leader must receive strictly higher fencing token")

	// Stale fenced write using the old leader's lease/token MUST be rejected.
	staleErr := haworker.RunFencedTx(ctx, checkConn, activeMgr, firstLease, func(_ *db.Tx) error {
		t.Error("stale leader callback must not execute")
		return nil
	})
	require.ErrorIs(t, staleErr, lease.ErrLeaseLost, "stale fencing token must be rejected by RunFencedTx")

	mu.Lock()
	observedMax := maxConcurrent
	mu.Unlock()
	assert.Equal(t, 1, observedMax, "singleton worker must never run concurrently on two replicas")
}

func waitForRemotePeerInSync(t *testing.T, stream *syncStreamHandle, peerPubKey string, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case upd := <-stream.updates:
			if hasRemotePeer(upd, peerPubKey) {
				return
			}
		case err := <-stream.errCh:
			t.Fatalf("sync stream closed while waiting for peer %s: %v", peerPubKey, err)
		case <-deadline:
			t.Fatalf("timed out after %s waiting for peer %s in SyncResponse", timeout, peerPubKey)
		}
	}
}

func hasRemotePeer(upd *mgmtproto.SyncResponse, peerPubKey string) bool {
	if upd == nil {
		return false
	}
	for _, rp := range upd.GetRemotePeers() {
		if rp.GetWgPubKey() == peerPubKey {
			return true
		}
	}
	if nm := upd.GetNetworkMap(); nm != nil {
		for _, rp := range nm.GetRemotePeers() {
			if rp.GetWgPubKey() == peerPubKey {
				return true
			}
		}
	}
	return false
}

func newTestBundleJob(triggeredBy, accountID, peerID string) *types.Job {
	params, _ := json.Marshal(map[string]any{
		"bundle_for":      false,
		"bundle_for_time": 0,
		"log_file_count":  1,
		"wait_for_upload": false,
	})
	return &types.Job{
		ID:          uuid.New().String(),
		CreatedAt:   time.Now().UTC(),
		TriggeredBy: triggeredBy,
		AccountID:   accountID,
		PeerID:      peerID,
		Status:      types.JobStatusPending,
		Workload: types.Workload{
			Type:       types.JobTypeBundle,
			Parameters: params,
			Result:     []byte("{}"),
		},
	}
}

func syncExpectError(t *testing.T, client mgmtproto.ManagementServiceClient, serverPubKey wgtypes.Key, peerPrivKey wgtypes.Key, hostname string) error {
	t.Helper()
	req := &mgmtproto.SyncRequest{
		Meta: &mgmtproto.PeerSystemMeta{
			Hostname: hostname,
			GoOS:     "linux",
			OS:       "linux",
			Core:     "6.8.0",
			Platform: "amd64",
		},
	}
	encrypted, err := encryption.EncryptMessage(serverPubKey, peerPrivKey, req)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Sync(ctx, &mgmtproto.EncryptedMessage{
		WgPubKey: peerPrivKey.PublicKey().String(),
		Body:     encrypted,
	})
	if err != nil {
		return err
	}
	_, recvErr := stream.Recv()
	return recvErr
}

// blockedSignalStream implements signalproto.SignalExchange_ConnectStreamServer
// and intentionally stalls inside Send so the per-peer inbound queue saturates.
type blockedSignalStream struct {
	signalproto.SignalExchange_ConnectStreamServer
	ctx        context.Context
	registered chan struct{}
	unblock    chan struct{}
}

func newBlockedSignalStream(ctx context.Context, peerID string) *blockedSignalStream {
	return &blockedSignalStream{
		ctx:        metadata.NewIncomingContext(ctx, metadata.Pairs(signalproto.HeaderId, peerID)),
		registered: make(chan struct{}, 1),
		unblock:    make(chan struct{}),
	}
}

func (s *blockedSignalStream) Context() context.Context { return s.ctx }

func (s *blockedSignalStream) SendHeader(_ metadata.MD) error {
	select {
	case s.registered <- struct{}{}:
	default:
	}
	return nil
}

func (s *blockedSignalStream) Send(_ *signalproto.EncryptedMessage) error {
	select {
	case <-s.unblock:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}
