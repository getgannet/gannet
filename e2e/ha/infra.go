//go:build hae2e

package ha

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	testcontainerspostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	postgresImage = "postgres:16-alpine"
	valkeyImage   = "valkey/valkey:8-alpine"
	redisImage    = "redis:7-alpine"
	natsImage     = "nats:2.10-alpine"

	testPGUser     = "gannet"
	testPGPass     = "pg_ha_e2e_secret_901" //nolint:gosec // throwaway testcontainer credential
	testPGDB       = "gannet_ha_e2e"
	testCachePass  = "valkey_ha_e2e_secret_902" //nolint:gosec // throwaway testcontainer credential
	testNATSUser   = "gannetsvc"
	testNATSPass   = "nats_ha_e2e_secret_903" //nolint:gosec // throwaway testcontainer credential
	natsNodeCount  = 3
	natsRoutePort  = "6222"
	natsClientPort = "4222/tcp"
	natsMonPort    = "8222/tcp"
)

type natsNode struct {
	name      string
	container testcontainers.Container
	proxy     *faultProxy
	monURL    string
}

type haInfra struct {
	net *testcontainers.DockerNetwork

	pgContainer testcontainers.Container
	pgProxy     *faultProxy
	pgDSN       string

	valkeyContainer testcontainers.Container
	valkeyProxy     *faultProxy
	valkeyURL       string

	natsNodes []*natsNode
	natsURLs  string
}

func startHAInfra(t *testing.T) *haInfra {
	t.Helper()
	ctx := context.Background()

	dockerNet, err := network.New(ctx)
	require.NoError(t, err, "create shared docker network for HA e2e")
	t.Cleanup(func() {
		_ = dockerNet.Remove(context.Background())
	})

	infra := &haInfra{net: dockerNet}
	infra.startPostgres(t, ctx)
	infra.startValkey(t, ctx)
	infra.startNATSCluster(t, ctx)
	return infra
}

func (in *haInfra) startPostgres(t *testing.T, ctx context.Context) {
	t.Helper()

	pgC, err := testcontainerspostgres.Run(
		ctx,
		postgresImage,
		testcontainerspostgres.WithDatabase(testPGDB),
		testcontainerspostgres.WithUsername(testPGUser),
		testcontainerspostgres.WithPassword(testPGPass),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start postgres container")
	t.Cleanup(func() {
		_ = pgC.Terminate(context.Background())
	})

	host, err := pgC.Host(ctx)
	require.NoError(t, err, "postgres container host")
	port, err := pgC.MappedPort(ctx, "5432/tcp")
	require.NoError(t, err, "postgres container port")

	in.pgContainer = pgC
	in.pgProxy = startFaultProxy(t, fmt.Sprintf("%s:%s", host, port.Port()))
	in.pgDSN = fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable",
		testPGUser, testPGPass, in.pgProxy.Addr(), testPGDB)
}

func (in *haInfra) startValkey(t *testing.T, ctx context.Context) {
	t.Helper()

	req := testcontainers.ContainerRequest{
		Image:        valkeyImage,
		ExposedPorts: []string{"6379/tcp"},
		Cmd:          []string{"valkey-server", "--requirepass", testCachePass, "--save", "", "--appendonly", "no"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(30 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	require.NoError(t, err, "start valkey container")
	t.Cleanup(func() {
		_ = c.Terminate(context.Background())
	})

	host, err := c.Host(ctx)
	require.NoError(t, err, "valkey container host")
	port, err := c.MappedPort(ctx, "6379/tcp")
	require.NoError(t, err, "valkey container port")

	in.valkeyContainer = c
	in.valkeyProxy = startFaultProxy(t, fmt.Sprintf("%s:%s", host, port.Port()))
	in.valkeyURL = fmt.Sprintf("redis://:%s@%s/0", testCachePass, in.valkeyProxy.Addr())
}

func (in *haInfra) startNATSCluster(t *testing.T, ctx context.Context) {
	t.Helper()

	routes := make([]string, 0, natsNodeCount)
	for i := 1; i <= natsNodeCount; i++ {
		routes = append(routes, fmt.Sprintf("nats://nats-%d:%s", i, natsRoutePort))
	}
	routesCSV := strings.Join(routes, ",")

	nodes := make([]*natsNode, 0, natsNodeCount)
	endpoints := make([]string, 0, natsNodeCount)

	for i := 1; i <= natsNodeCount; i++ {
		name := fmt.Sprintf("nats-%d", i)
		req := testcontainers.ContainerRequest{
			Image:        natsImage,
			ExposedPorts: []string{natsClientPort, natsMonPort},
			Networks:     []string{in.net.Name},
			NetworkAliases: map[string][]string{
				in.net.Name: {name},
			},
			Cmd: []string{
				"-n", name,
				"--cluster_name", "gannet-ha-e2e",
				"--cluster", "nats://0.0.0.0:" + natsRoutePort,
				"--routes", routesCSV,
				"-js",
				"-m", "8222",
				"--no_advertise=true",
				"--user", testNATSUser,
				"--pass", testNATSPass,
			},
			WaitingFor: wait.ForLog("Server is ready").WithStartupTimeout(30 * time.Second),
		}

		c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: req,
			Started:          true,
		})
		require.NoError(t, err, "start %s container", name)
		containerRef := c
		t.Cleanup(func() {
			_ = containerRef.Terminate(context.Background())
		})

		host, err := c.Host(ctx)
		require.NoError(t, err, "%s host", name)
		clientPort, err := c.MappedPort(ctx, natsClientPort)
		require.NoError(t, err, "%s client port", name)
		monPort, err := c.MappedPort(ctx, natsMonPort)
		require.NoError(t, err, "%s monitor port", name)

		proxy := startFaultProxy(t, fmt.Sprintf("%s:%s", host, clientPort.Port()))
		node := &natsNode{
			name:      name,
			container: c,
			proxy:     proxy,
			monURL:    fmt.Sprintf("http://%s:%s", host, monPort.Port()),
		}
		nodes = append(nodes, node)
		endpoints = append(endpoints, fmt.Sprintf("nats://%s:%s@%s", testNATSUser, testNATSPass, proxy.Addr()))
	}

	in.natsNodes = nodes
	in.natsURLs = strings.Join(endpoints, ",")

	in.waitForNATSClusterReady(t)
}

func (in *haInfra) waitForNATSClusterReady(t *testing.T) {
	t.Helper()

	httpClient := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		allReady := true
		for _, node := range in.natsNodes {
			if !natsNodeReady(httpClient, node.monURL, natsNodeCount-1) {
				allReady = false
				break
			}
		}
		if allReady {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("3-node NATS cluster did not form full route mesh and JetStream readiness within timeout")
}

func natsNodeReady(client *http.Client, monURL string, expectedRoutes int) bool {
	var routez struct {
		NumRoutes int `json:"num_routes"`
	}
	if !fetchJSON(client, monURL+"/routez", &routez) || routez.NumRoutes < expectedRoutes {
		return false
	}

	var jsz struct {
		Disabled bool `json:"disabled"`
	}
	return fetchJSON(client, monURL+"/jsz", &jsz) && !jsz.Disabled
}

func fetchJSON(client *http.Client, url string, dst any) bool {
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	return json.NewDecoder(resp.Body).Decode(dst) == nil
}

func (in *haInfra) blockAllNATS() {
	for _, n := range in.natsNodes {
		n.proxy.Block()
	}
}

func (in *haInfra) unblockAllNATS() {
	for _, n := range in.natsNodes {
		n.proxy.Unblock()
	}
}

func (in *haInfra) terminateNATSNode(t *testing.T, idx int) {
	t.Helper()
	require.GreaterOrEqual(t, idx, 0)
	require.Less(t, idx, len(in.natsNodes))
	node := in.natsNodes[idx]
	node.proxy.Block()
	require.NoError(t, node.container.Terminate(context.Background()), "terminate %s", node.name)
}

func startStandalonePostgres(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	pgC, err := testcontainerspostgres.Run(
		ctx,
		postgresImage,
		testcontainerspostgres.WithDatabase(testPGDB),
		testcontainerspostgres.WithUsername(testPGUser),
		testcontainerspostgres.WithPassword(testPGPass),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	require.NoError(t, err, "start fresh postgres container")
	t.Cleanup(func() {
		_ = pgC.Terminate(context.Background())
	})

	dsn, err := pgC.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err, "fresh postgres connection string")
	return dsn
}

func startStandaloneRedis(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	req := testcontainers.ContainerRequest{
		Image:        redisImage,
		ExposedPorts: []string{"6379/tcp"},
		Cmd:          []string{"redis-server", "--requirepass", testCachePass, "--save", "", "--appendonly", "no"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(30 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	require.NoError(t, err, "start redis compatibility container")
	t.Cleanup(func() {
		_ = c.Terminate(context.Background())
	})

	host, err := c.Host(ctx)
	require.NoError(t, err, "redis container host")
	port, err := c.MappedPort(ctx, "6379/tcp")
	require.NoError(t, err, "redis container port")
	return fmt.Sprintf("redis://:%s@%s:%s/0", testCachePass, host, port.Port())
}
