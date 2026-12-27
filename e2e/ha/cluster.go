//go:build hae2e

package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/netbirdio/netbird/encryption"
	accesslogsmanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/accesslogs/manager"
	mgmtserver "github.com/netbirdio/netbird/management/internals/server"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/ha/health"
	hanats "github.com/netbirdio/netbird/shared/ha/nats"
	mgmtproto "github.com/netbirdio/netbird/shared/management/proto"
	signalproto "github.com/netbirdio/netbird/shared/signal/proto"
	signaldispatcher "github.com/netbirdio/netbird/signal/dispatcher"
	signalserver "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
	"github.com/netbirdio/netbird/util/crypt"
)

type mgmtReplica struct {
	name    string
	srv     *mgmtserver.BaseServer
	addr    string
	reader  *sdkmetric.ManualReader
	mp      *sdkmetric.MeterProvider
	cancel  context.CancelFunc
	stopped atomic.Bool
}

type mgmtReplicaOpts struct {
	name              string
	dataDir           string
	pgDSN             string
	valkeyURL         string
	natsURLs          string
	encKey            string
	lbBaseURL         string
	lbAddr            string
	reconcileInterval time.Duration
	signalURI         string
}

func startMgmtReplicaE(opts mgmtReplicaOpts) (*mgmtReplica, error) {
	if opts.reconcileInterval <= 0 {
		opts.reconcileInterval = 1 * time.Second
	}

	issuer := opts.lbBaseURL + "/oauth2"
	cfg := &nbconfig.Config{
		Datadir:                opts.dataDir,
		DataStoreEncryptionKey: opts.encKey,
		StoreConfig:            nbconfig.StoreConfig{Engine: types.PostgresStoreEngine},
		Signal: &nbconfig.Host{
			Proto: nbconfig.HTTP,
			URI:   opts.signalURI,
		},
		EmbeddedIdP: &idp.EmbeddedIdPConfig{
			Enabled:                    true,
			Issuer:                     issuer,
			LocalAddress:               opts.lbAddr,
			SessionCookieEncryptionKey: opts.encKey,
			Storage: idp.EmbeddedStorageConfig{
				Type: "postgres",
				Config: idp.EmbeddedStorageTypeConfig{
					DSN: opts.pgDSN,
				},
			},
		},
		HttpConfig: &nbconfig.HttpServerConfig{
			AuthIssuer:               issuer,
			AuthAudience:             idp.StaticClientDashboard,
			AuthClientID:             idp.StaticClientDashboard,
			CLIAuthAudience:          idp.StaticClientCLI,
			AuthUserIDClaim:          "sub",
			AuthKeysLocation:         issuer + "/keys",
			OIDCConfigEndpoint:       issuer + "/.well-known/openid-configuration",
			IdpSignKeyRefreshEnabled: true,
			AuthCallbackURL:          opts.lbBaseURL + types.ProxyCallbackEndpointFull,
		},
		HA: nbconfig.HAConfig{
			Enabled:           true,
			NATSEndpoints:     opts.natsURLs,
			RedisAddr:         opts.valkeyURL,
			ReconcileInterval: &util.Duration{Duration: opts.reconcileInterval},
			HealthListenAddr:  "127.0.0.1:0",
		},
	}

	srv := mgmtserver.NewServer(&mgmtserver.Config{
		NbConfig:                    cfg,
		DNSDomain:                   mgmtserver.DefaultSelfHostedDomain,
		MgmtSingleAccModeDomain:     mgmtserver.DefaultSelfHostedDomain,
		MgmtPort:                    0,
		DisableLegacyManagementPort: true,
		DisableMetrics:              true,
		DisableGeoliteUpdate:        true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, mp.Meter("gannet-ha-e2e-"+opts.name))
	if err != nil {
		cancel()
		_ = mp.Shutdown(context.Background())
		return nil, fmt.Errorf("create app metrics for %s: %w", opts.name, err)
	}
	mgmtserver.Inject[telemetry.AppMetrics](srv, appMetrics)
	mgmtserver.Inject[geolocation.Geolocation](srv, &geolocation.Mock{})

	if err := srv.Start(ctx); err != nil {
		cancel()
		_ = mp.Shutdown(context.Background())
		return nil, fmt.Errorf("start management replica %s: %w", opts.name, err)
	}

	addr, err := loopbackAddrE(srv.ListenAddr())
	if err != nil {
		_ = srv.Stop()
		cancel()
		_ = mp.Shutdown(context.Background())
		return nil, err
	}

	r := &mgmtReplica{
		name:   opts.name,
		srv:    srv,
		addr:   addr,
		reader: reader,
		mp:     mp,
		cancel: cancel,
	}

	if err := waitForNATSConnectedE(srv.HANATSClient(), 10*time.Second); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func startMgmtReplica(t *testing.T, opts mgmtReplicaOpts) *mgmtReplica {
	t.Helper()
	if opts.dataDir == "" {
		opts.dataDir = t.TempDir()
	}
	r, err := startMgmtReplicaE(opts)
	require.NoError(t, err, "start management replica %s", opts.name)
	t.Cleanup(r.Stop)
	return r
}

func loopbackAddrE(addr string) (string, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("split listener addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", fmt.Errorf("parse listener port %q: %w", portStr, err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port), nil
}

func (r *mgmtReplica) Addr() string {
	return r.addr
}

func (r *mgmtReplica) BaseURL() string {
	return "http://" + r.addr
}

func (r *mgmtReplica) HealthBaseURL() string {
	return "http://" + r.srv.HAHealthServer().Addr()
}

func (r *mgmtReplica) Stop() {
	if !r.stopped.CompareAndSwap(false, true) {
		return
	}
	_ = r.srv.Stop()
	if r.cancel != nil {
		r.cancel()
	}
	if r.mp != nil {
		_ = r.mp.Shutdown(context.Background())
	}
}

func (r *mgmtReplica) DialGRPC(t *testing.T) mgmtproto.ManagementServiceClient {
	t.Helper()
	return dialMgmtGRPC(t, r.addr)
}

func dialMgmtGRPC(t *testing.T, addr string) mgmtproto.ManagementServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err, "dial management gRPC %s", addr)
	t.Cleanup(func() { _ = conn.Close() })
	return mgmtproto.NewManagementServiceClient(conn)
}

type signalReplica struct {
	name       string
	natsClient *hanats.Client
	dispatcher *signaldispatcher.NATSDispatcher
	srv        *signalserver.Server
	grpcSrv    *grpc.Server
	httpSrv    *http.Server
	listener   net.Listener
	healthSrv  *health.Server
	healthHdl  *health.Handler
	reader     *sdkmetric.ManualReader
	addr       string
	stopped    atomic.Bool
	done       chan struct{}
}

func startSignalReplica(t *testing.T, name, natsURLs string, peerQueueSize int) *signalReplica {
	t.Helper()
	ctx := context.Background()

	if peerQueueSize <= 0 {
		peerQueueSize = signaldispatcher.DefaultPeerQueueSize
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	meter := mp.Meter("gannet-signal-e2e-" + name)

	natsClient, err := hanats.Connect(hanats.Config{
		Endpoints: natsURLs,
		Name:      "gannet-signal-e2e-" + name,
	})
	require.NoError(t, err, "connect signal NATS client %s", name)
	natsOwnedByDispatcher := false
	t.Cleanup(func() {
		if !natsOwnedByDispatcher {
			_ = natsClient.Close()
		}
	})

	disp, err := signaldispatcher.NewNATSDispatcher(
		ctx,
		meter,
		signaldispatcher.NewClientBus(natsClient),
		signaldispatcher.WithPeerQueueSize(peerQueueSize),
		signaldispatcher.WithOwnedCloser(natsClient),
	)
	require.NoError(t, err, "create signal NATS dispatcher %s", name)
	natsOwnedByDispatcher = true
	dispOwnedByServer := false
	t.Cleanup(func() {
		if !dispOwnedByServer {
			_ = disp.Close()
		}
	})

	sigSrv, err := signalserver.NewServerWithOptions(
		ctx,
		meter,
		signalserver.WithMessageDispatcher(disp),
	)
	require.NoError(t, err, "create signal server %s", name)
	dispOwnedByServer = true
	srvOwnedByReplica := false
	t.Cleanup(func() {
		if !srvOwnedByReplica {
			sigSrv.Stop()
		}
	})

	grpcSrv := grpc.NewServer()
	signalproto.RegisterSignalExchangeServer(grpcSrv, sigSrv)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen signal replica %s", name)
	lnOwnedByReplica := false
	t.Cleanup(func() {
		if !lnOwnedByReplica {
			_ = ln.Close()
		}
	})

	//nolint:staticcheck // h2c matches signal/cmd/run.go plain HTTP/2 + HTTP/1.1 handling
	httpSrv := &http.Server{
		Handler:           h2c.NewHandler(grpcSrv, &http2.Server{}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	healthHdl := health.NewHandler()
	healthHdl.RegisterDependency(health.DependencyNATS, natsClient.HealthCheck)
	healthSrv := health.NewServer(healthHdl)
	_, err = healthSrv.Start("127.0.0.1:0")
	require.NoError(t, err, "start signal internal health server %s", name)
	healthHdl.SetReady()

	done := make(chan struct{})
	go func(srv *http.Server, l net.Listener, finished chan struct{}) {
		defer close(finished)
		if serveErr := srv.Serve(l); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			return
		}
	}(httpSrv, ln, done)

	r := &signalReplica{
		name:       name,
		natsClient: natsClient,
		dispatcher: disp,
		srv:        sigSrv,
		grpcSrv:    grpcSrv,
		httpSrv:    httpSrv,
		listener:   ln,
		healthSrv:  healthSrv,
		healthHdl:  healthHdl,
		reader:     reader,
		addr:       ln.Addr().String(),
		done:       done,
	}
	srvOwnedByReplica = true
	lnOwnedByReplica = true
	t.Cleanup(r.Stop)

	waitForNATSConnected(t, natsClient, 10*time.Second)
	return r
}

func (r *signalReplica) Addr() string {
	return r.addr
}

func (r *signalReplica) BaseURL() string {
	return "http://" + r.addr
}

func (r *signalReplica) HealthBaseURL() string {
	return "http://" + r.healthSrv.Addr()
}

func (r *signalReplica) Stop() {
	if !r.stopped.CompareAndSwap(false, true) {
		return
	}
	r.healthHdl.StartDraining()
	r.srv.StartDraining()
	r.srv.DisconnectPeers()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = r.httpSrv.Shutdown(ctx)
	r.grpcSrv.Stop()
	_ = r.listener.Close()
	<-r.done

	r.srv.Stop()
	_ = r.healthSrv.Shutdown(ctx)
}

func (r *signalReplica) DialGRPC(t *testing.T) signalproto.SignalExchangeClient {
	t.Helper()
	return dialSignalGRPC(t, r.addr)
}

func dialSignalGRPC(t *testing.T, addr string) signalproto.SignalExchangeClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err, "dial signal gRPC %s", addr)
	t.Cleanup(func() { _ = conn.Close() })
	return signalproto.NewSignalExchangeClient(conn)
}

func (r *signalReplica) MetricSum(t *testing.T, metricName string) int64 {
	t.Helper()
	return readInt64MetricSum(t, r.reader, metricName)
}

func readInt64MetricSum(t *testing.T, reader *sdkmetric.ManualReader, metricName string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != metricName {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				continue
			}
			for _, dp := range sum.DataPoints {
				total += dp.Value
			}
		}
	}
	return total
}

type haCluster struct {
	infra    *haInfra
	encKey   string
	mgmtLB   *h2LoadBalancer
	signalLB *h2LoadBalancer
	mgmtA    *mgmtReplica
	mgmtB    *mgmtReplica
	sigA     *signalReplica
	sigB     *signalReplica
}

type clusterOpts struct {
	blockSamePeers    bool
	reconcileInterval time.Duration
	signalQueueSize   int
}

func startHACluster(t *testing.T, opts clusterOpts) *haCluster {
	t.Helper()

	infra := startHAInfra(t)
	configureHAEnv(t, infra.pgDSN, opts.blockSamePeers)

	encKey, err := crypt.GenerateKey()
	require.NoError(t, err, "generate shared store encryption key")

	mgmtLB := startH2LoadBalancer(t)
	signalLB := startH2LoadBalancer(t)

	sigA := startSignalReplica(t, "sig-a", infra.natsURLs, opts.signalQueueSize)
	sigB := startSignalReplica(t, "sig-b", infra.natsURLs, opts.signalQueueSize)
	signalLB.SetBackends(sigA.Addr(), sigB.Addr())

	mgmtOpts := func(name string) mgmtReplicaOpts {
		return mgmtReplicaOpts{
			name:              name,
			pgDSN:             infra.pgDSN,
			valkeyURL:         infra.valkeyURL,
			natsURLs:          infra.natsURLs,
			encKey:            encKey,
			lbBaseURL:         mgmtLB.BaseURL(),
			lbAddr:            mgmtLB.Addr(),
			reconcileInterval: opts.reconcileInterval,
			signalURI:         signalLB.Addr(),
		}
	}

	mgmtA := startMgmtReplica(t, mgmtOpts("mgmt-a"))
	mgmtB := startMgmtReplica(t, mgmtOpts("mgmt-b"))
	mgmtLB.SetBackends(mgmtA.Addr(), mgmtB.Addr())

	return &haCluster{
		infra:    infra,
		encKey:   encKey,
		mgmtLB:   mgmtLB,
		signalLB: signalLB,
		mgmtA:    mgmtA,
		mgmtB:    mgmtB,
		sigA:     sigA,
		sigB:     sigB,
	}
}

func configureHAEnv(t *testing.T, pgDSN string, blockSamePeers bool) {
	t.Helper()
	t.Setenv("NETBIRD_STORE_ENGINE_POSTGRES_DSN", pgDSN)
	t.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", "postgres")
	t.Setenv("NB_ACTIVITY_EVENT_POSTGRES_DSN", pgDSN)
	t.Setenv(accesslogsmanager.StoreEngineEnv, "postgres")
	t.Setenv(accesslogsmanager.PostgresDSNEnv, pgDSN)
	t.Setenv(nbcache.RedisStoreEnvVar, "")
	if blockSamePeers {
		t.Setenv("NB_BLOCK_SAME_PEERS", "true")
	} else {
		t.Setenv("NB_BLOCK_SAME_PEERS", "false")
	}
}

func waitForNATSConnectedE(client *hanats.Client, timeout time.Duration) error {
	if client == nil {
		return errors.New("NATS client is nil")
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if client.Status().Connected {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("NATS client did not connect within %s (status=%+v)", timeout, client.Status())
}

func waitForNATSConnected(t *testing.T, client *hanats.Client, timeout time.Duration) {
	t.Helper()
	require.NoError(t, waitForNATSConnectedE(client, timeout))
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func httpProbe(t *testing.T, url string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	require.NoError(t, err, "GET %s", url)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "read body %s", url)
	return resp.StatusCode, string(body)
}

func probeDependencies(t *testing.T, healthBaseURL string) (int, health.DependenciesResponse, string) {
	t.Helper()
	code, raw := httpProbe(t, healthBaseURL+health.DependenciesPath)
	var parsed health.DependenciesResponse
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed), "decode dependencies JSON: %s", raw)
	return code, parsed, raw
}

func seedAccountAndSetupKey(t *testing.T, replica *mgmtReplica, domain string) (string, string, string) {
	t.Helper()
	ctx := context.Background()
	userID := "ha-owner-" + domain
	acc, err := replica.srv.AccountManager().GetOrCreateAccountByUser(ctx, auth.UserAuth{
		UserId: userID,
		Domain: domain,
		Email:  userID + "@gannet.test",
		Name:   "HA Test Owner",
	})
	require.NoError(t, err, "create HA test account")

	sk, err := replica.srv.AccountManager().CreateSetupKey(
		ctx, acc.Id, "ha-e2e-reusable", types.SetupKeyReusable,
		time.Hour, nil, 100, userID, false, false,
	)
	require.NoError(t, err, "create reusable setup key")
	return acc.Id, userID, sk.Key
}

func fetchServerKey(t *testing.T, client mgmtproto.ManagementServiceClient) wgtypes.Key {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.GetServerKey(ctx, &mgmtproto.Empty{})
	require.NoError(t, err, "GetServerKey RPC")
	key, err := wgtypes.ParseKey(resp.GetKey())
	require.NoError(t, err, "parse server public key")
	return key
}

func loginPeer(t *testing.T, client mgmtproto.ManagementServiceClient, serverPubKey wgtypes.Key, peerPrivKey wgtypes.Key, setupKey, hostname string) (*mgmtproto.LoginResponse, error) {
	t.Helper()
	req := &mgmtproto.LoginRequest{
		SetupKey: setupKey,
		Meta: &mgmtproto.PeerSystemMeta{
			Hostname: hostname,
			GoOS:     "linux",
			OS:       "linux",
			Core:     "6.8.0",
			Platform: "amd64",
		},
	}
	encrypted, err := encryption.EncryptMessage(serverPubKey, peerPrivKey, req)
	require.NoError(t, err, "encrypt LoginRequest")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.Login(ctx, &mgmtproto.EncryptedMessage{
		WgPubKey: peerPrivKey.PublicKey().String(),
		Body:     encrypted,
	})
	if err != nil {
		return nil, err
	}
	loginResp := &mgmtproto.LoginResponse{}
	require.NoError(t, encryption.DecryptMessage(serverPubKey, peerPrivKey, resp.GetBody(), loginResp), "decrypt LoginResponse")
	return loginResp, nil
}

type syncStreamHandle struct {
	updates chan *mgmtproto.SyncResponse
	errCh   chan error
	cancel  context.CancelFunc
	closed  atomic.Bool
}

func (h *syncStreamHandle) Close() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.cancel()
}

func openSyncStream(t *testing.T, client mgmtproto.ManagementServiceClient, serverPubKey wgtypes.Key, peerPrivKey wgtypes.Key, hostname string) *syncStreamHandle {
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
	require.NoError(t, err, "encrypt SyncRequest")

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.Sync(ctx, &mgmtproto.EncryptedMessage{
		WgPubKey: peerPrivKey.PublicKey().String(),
		Body:     encrypted,
	})
	require.NoError(t, err, "open Sync stream")

	h := &syncStreamHandle{
		updates: make(chan *mgmtproto.SyncResponse, 32),
		errCh:   make(chan error, 1),
		cancel:  cancel,
	}
	go func() {
		for {
			msg, recvErr := stream.Recv()
			if recvErr != nil {
				select {
				case h.errCh <- recvErr:
				default:
				}
				return
			}
			syncResp := &mgmtproto.SyncResponse{}
			if decErr := encryption.DecryptMessage(serverPubKey, peerPrivKey, msg.GetBody(), syncResp); decErr != nil {
				select {
				case h.errCh <- decErr:
				default:
				}
				return
			}
			select {
			case h.updates <- syncResp:
			case <-ctx.Done():
				return
			}
		}
	}()

	t.Cleanup(h.Close)
	return h
}

func waitSyncUpdate(t *testing.T, h *syncStreamHandle, timeout time.Duration) *mgmtproto.SyncResponse {
	t.Helper()
	select {
	case upd := <-h.updates:
		return upd
	case err := <-h.errCh:
		t.Fatalf("sync stream closed unexpectedly before update: %v", err)
		return nil
	case <-time.After(timeout):
		t.Fatalf("timed out after %s waiting for SyncResponse", timeout)
		return nil
	}
}

type jobStreamHandle struct {
	stream       mgmtproto.ManagementService_JobClient
	serverPubKey wgtypes.Key
	peerPrivKey  wgtypes.Key
	requests     chan *mgmtproto.JobRequest
	errCh        chan error
	cancel       context.CancelFunc
	sendMu       sync.Mutex
	closed       atomic.Bool
}

func (h *jobStreamHandle) Close() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.cancel()
}

func (h *jobStreamHandle) SendResponse(t *testing.T, resp *mgmtproto.JobResponse) {
	t.Helper()
	encrypted, err := encryption.EncryptMessage(h.serverPubKey, h.peerPrivKey, resp)
	require.NoError(t, err, "encrypt JobResponse")

	h.sendMu.Lock()
	err = h.stream.Send(&mgmtproto.EncryptedMessage{
		WgPubKey: h.peerPrivKey.PublicKey().String(),
		Body:     encrypted,
	})
	h.sendMu.Unlock()
	require.NoError(t, err, "send JobResponse on job stream")
}

func openJobStream(t *testing.T, client mgmtproto.ManagementServiceClient, serverPubKey wgtypes.Key, peerPrivKey wgtypes.Key) *jobStreamHandle {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.Job(ctx)
	require.NoError(t, err, "open Job gRPC stream")

	helloBody, err := encryption.EncryptMessage(serverPubKey, peerPrivKey, &mgmtproto.JobRequest{})
	require.NoError(t, err, "encrypt Job hello")
	require.NoError(t, stream.Send(&mgmtproto.EncryptedMessage{
		WgPubKey: peerPrivKey.PublicKey().String(),
		Body:     helloBody,
	}), "send Job hello")

	h := &jobStreamHandle{
		stream:       stream,
		serverPubKey: serverPubKey,
		peerPrivKey:  peerPrivKey,
		requests:     make(chan *mgmtproto.JobRequest, 16),
		errCh:        make(chan error, 1),
		cancel:       cancel,
	}
	go func() {
		for {
			msg, recvErr := stream.Recv()
			if recvErr != nil {
				select {
				case h.errCh <- recvErr:
				default:
				}
				return
			}
			jobReq := &mgmtproto.JobRequest{}
			if decErr := encryption.DecryptMessage(serverPubKey, peerPrivKey, msg.GetBody(), jobReq); decErr != nil {
				select {
				case h.errCh <- decErr:
				default:
				}
				return
			}
			select {
			case h.requests <- jobReq:
			case <-ctx.Done():
				return
			}
		}
	}()

	t.Cleanup(h.Close)
	return h
}

type signalPeerHandle struct {
	peerKey  string
	messages chan *signalproto.EncryptedMessage
	errCh    chan error
	cancel   context.CancelFunc
	closed   atomic.Bool
}

func (h *signalPeerHandle) Close() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.cancel()
}

func connectSignalPeer(t *testing.T, client signalproto.SignalExchangeClient, peerKey string) *signalPeerHandle {
	t.Helper()

	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(signalproto.HeaderId, peerKey)))
	stream, err := client.ConnectStream(ctx)
	require.NoError(t, err, "connect signal stream for peer")

	// Wait until Signal sends the registration header so its NATS subscription is active.
	_, err = stream.Header()
	require.NoError(t, err, "wait for signal registration header")

	h := &signalPeerHandle{
		peerKey:  peerKey,
		messages: make(chan *signalproto.EncryptedMessage, 32),
		errCh:    make(chan error, 1),
		cancel:   cancel,
	}
	go func() {
		for {
			msg, recvErr := stream.Recv()
			if recvErr != nil {
				select {
				case h.errCh <- recvErr:
				default:
				}
				return
			}
			select {
			case h.messages <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	t.Cleanup(h.Close)
	return h
}

func newPeerKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err, "generate peer WireGuard key")
	return k
}
