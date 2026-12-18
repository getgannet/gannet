package manager

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

func seedEnricherAccount(t *testing.T, st *store.SqlStore) (string, *nbpeer.Peer, *nbpeer.Peer) {
	t.Helper()
	ctx := context.Background()
	accountID := "acc-enrich"

	require.NoError(t, st.SaveUser(ctx, &types.User{
		Id:        "user-alice",
		AccountID: accountID,
		Role:      types.UserRoleAdmin,
		Email:     "alice@example.com",
		Name:      "Alice Smith",
	}))

	peerA := &nbpeer.Peer{
		ID:        "peer-a",
		AccountID: accountID,
		Key:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		IP:        netip.MustParseAddr("100.64.0.10"),
		IPv6:      netip.MustParseAddr("fd00::10"),
		Name:      "alice-laptop",
		DNSLabel:  "alice-laptop",
		UserID:    "user-alice",
		Meta:      nbpeer.PeerSystemMeta{OS: "linux"},
		Location:  nbpeer.Location{CityName: "Helsinki", CountryCode: "FI"},
		Status:    &nbpeer.PeerStatus{},
	}
	peerB := &nbpeer.Peer{
		ID:        "peer-b",
		AccountID: accountID,
		Key:       "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		IP:        netip.MustParseAddr("100.64.0.20"),
		Name:      "db-server",
		DNSLabel:  "db-server",
		Meta:      nbpeer.PeerSystemMeta{OS: "ubuntu"},
		Status:    &nbpeer.PeerStatus{},
	}
	require.NoError(t, st.AddPeerToAccount(ctx, peerA))
	require.NoError(t, st.AddPeerToAccount(ctx, peerB))

	require.NoError(t, st.CreatePolicy(ctx, &types.Policy{
		ID:        "pol-allow-db",
		AccountID: accountID,
		Name:      "Allow DB",
		Enabled:   true,
		Rules: []*types.PolicyRule{
			{ID: "rule-allow-db", PolicyID: "pol-allow-db", Name: "Rule DB", Enabled: true},
		},
	}))
	require.NoError(t, st.SaveRoute(ctx, &route.Route{
		ID:        "route-corp",
		AccountID: accountID,
		NetID:     "corp-lan",
		Network:   netip.MustParsePrefix("10.20.0.0/16"),
		Enabled:   true,
	}))
	require.NoError(t, st.SaveNetworkResource(ctx, &resourceTypes.NetworkResource{
		ID:        "res-domain-1",
		AccountID: accountID,
		NetworkID: "net-1",
		Name:      "Internal API",
		Type:      resourceTypes.Domain,
		Domain:    "api.internal.example",
		Enabled:   true,
	}))

	return accountID, peerA, peerB
}

func TestEnricher_P2PAndV4MappedIPUnmap(t *testing.T) {
	ctx := context.Background()
	_, sqlStore := newTestSQLiteRepo(t)
	accountID, peerA, peerB := seedEnricherAccount(t, sqlStore)

	enricher := NewEnricher(sqlStore, nil, time.Minute)
	eventID := uuid.New()
	flowID := uuid.New()
	ts := time.Date(2026, 6, 10, 15, 0, 0, 0, time.UTC)

	// Encode peerA's IPv4 address as a v4-mapped IPv6 address (::ffff:100.64.0.10) to verify Unmap().
	v4MappedSrc := netip.MustParseAddr("::ffff:100.64.0.10")

	enriched := enricher.Enrich(ctx, RawFlowEvent{
		AccountID:        trafficflow.AccountID(accountID),
		ReporterPeerID:   trafficflow.PeerID(peerA.ID),
		ReceiveTimestamp: ts.Add(time.Second),
		Event: &flowproto.FlowEvent{
			EventId:     eventID[:],
			Timestamp:   timestamppb.New(ts),
			WindowStart: timestamppb.New(ts.Add(-30 * time.Second)),
			WindowEnd:   timestamppb.New(ts),
			FlowFields: &flowproto.FlowFields{
				FlowId:    flowID[:],
				Type:      flowproto.Type_TYPE_START,
				Direction: flowproto.Direction_EGRESS,
				RuleId:    []byte("pol-allow-db"),
				Protocol:  6,
				SourceIp:  v4MappedSrc.AsSlice(),
				DestIp:    peerB.IP.AsSlice(),
				ConnectionInfo: &flowproto.FlowFields_PortInfo{
					PortInfo: &flowproto.PortInfo{SourcePort: 51000, DestPort: 5432},
				},
				RxBytes:     1200,
				TxBytes:     3400,
				RxPackets:   10,
				TxPackets:   20,
				NumOfStarts: 1,
			},
		},
	})

	require.NotNil(t, enriched)
	assert.Equal(t, eventID.String(), enriched.ID)
	assert.Equal(t, flowID.String(), enriched.FlowID)
	assert.Equal(t, trafficflow.ConnectionTypeP2P, enriched.ConnectionType)
	assert.Equal(t, trafficflow.EventTypeStart, enriched.EventType)
	assert.Equal(t, trafficflow.DirectionEgress, enriched.Direction)

	// Source resolved to peerA with unmapped IPv4 address.
	assert.Equal(t, peerA.ID, enriched.SourceID)
	assert.Equal(t, trafficflow.EndpointTypePeer, enriched.SourceType)
	assert.Equal(t, "alice-laptop", enriched.SourceName)
	assert.Equal(t, "100.64.0.10:51000", enriched.SourceAddress)
	assert.Equal(t, "linux", enriched.SourceOS)
	assert.Equal(t, "Helsinki", enriched.SourceCity)
	assert.Equal(t, "FI", enriched.SourceCountryCode)

	// Destination resolved to peerB.
	assert.Equal(t, peerB.ID, enriched.DestinationID)
	assert.Equal(t, trafficflow.EndpointTypePeer, enriched.DestinationType)
	assert.Equal(t, "db-server", enriched.DestinationName)
	assert.Equal(t, "100.64.0.20:5432", enriched.DestinationAddress)

	// User and policy resolved.
	assert.Equal(t, "user-alice", enriched.UserID)
	assert.Equal(t, "alice@example.com", enriched.UserEmail)
	assert.Equal(t, "Alice Smith", enriched.UserName)
	assert.Equal(t, "pol-allow-db", enriched.PolicyID)
	assert.Equal(t, "Allow DB", enriched.PolicyName)

	// API response contains non-empty correlated sub-events.
	apiResp := enriched.ToAPIResponse()
	require.Len(t, apiResp.Events, 1)
	assert.Equal(t, "TYPE_START", apiResp.Events[0].Type)
	assert.Equal(t, ts, apiResp.Events[0].Timestamp)
}

func TestEnricher_RoutedResourceRouteAndICMP(t *testing.T) {
	ctx := context.Background()
	_, sqlStore := newTestSQLiteRepo(t)
	accountID, peerA, _ := seedEnricherAccount(t, sqlStore)

	enricher := NewEnricher(sqlStore, nil, time.Minute)
	ts := time.Now().UTC().Truncate(time.Second)

	// Routed event reported by a third peer (peer-router) -> ConnectionTypeRouted.
	enriched := enricher.Enrich(ctx, RawFlowEvent{
		AccountID:        trafficflow.AccountID(accountID),
		ReporterPeerID:   "peer-router",
		ReceiveTimestamp: ts,
		Event: &flowproto.FlowEvent{
			Timestamp: timestamppb.New(ts),
			FlowFields: &flowproto.FlowFields{
				Type:           flowproto.Type_TYPE_DROP,
				Direction:      flowproto.Direction_INGRESS,
				RuleId:         []byte("rule-allow-db"), // matches by rule ID
				Protocol:       1,
				SourceIp:       peerA.IPv6.AsSlice(),
				DestIp:         netip.MustParseAddr("10.20.1.5").AsSlice(),
				DestResourceId: []byte("res-domain-1"),
				ConnectionInfo: &flowproto.FlowFields_IcmpInfo{
					IcmpInfo: &flowproto.ICMPInfo{IcmpType: 8, IcmpCode: 0},
				},
				NumOfDrops: 2,
			},
		},
	})

	require.NotNil(t, enriched)
	assert.Equal(t, trafficflow.ConnectionTypeRouted, enriched.ConnectionType)
	assert.Equal(t, peerA.ID, enriched.SourceID)
	assert.Equal(t, "fd00::10", enriched.SourceAddress)
	assert.Equal(t, "res-domain-1", enriched.DestinationID)
	assert.Equal(t, trafficflow.EndpointTypeDomainResource, enriched.DestinationType)
	assert.Equal(t, "Internal API", enriched.DestinationName)
	assert.Equal(t, "api.internal.example", enriched.DestinationDNSLabel)
	assert.Equal(t, "10.20.1.5", enriched.DestinationAddress)
	assert.Equal(t, "pol-allow-db", enriched.PolicyID)
	assert.Equal(t, "Allow DB", enriched.PolicyName)
	assert.Equal(t, uint16(8), enriched.ICMPType)
	assert.Equal(t, uint16(0), enriched.ICMPCode)

	// Route resource enrichment.
	routeEnriched := enricher.Enrich(ctx, RawFlowEvent{
		AccountID:        trafficflow.AccountID(accountID),
		ReporterPeerID:   "peer-router",
		ReceiveTimestamp: ts,
		Event: &flowproto.FlowEvent{
			Timestamp: timestamppb.New(ts),
			FlowFields: &flowproto.FlowFields{
				Type:           flowproto.Type_TYPE_START,
				Direction:      flowproto.Direction_EGRESS,
				Protocol:       6,
				SourceIp:       peerA.IP.AsSlice(),
				DestIp:         netip.MustParseAddr("10.20.2.9").AsSlice(),
				DestResourceId: []byte("route-corp"),
			},
		},
	})
	require.NotNil(t, routeEnriched)
	assert.Equal(t, "route-corp", routeEnriched.DestinationID)
	assert.Equal(t, trafficflow.EndpointTypeRoute, routeEnriched.DestinationType)
	assert.Equal(t, "corp-lan", routeEnriched.DestinationName)
}

func TestEnricher_SanitizesUntrustedByteIDs(t *testing.T) {
	ctx := context.Background()
	enricher := NewEnricher(nil, nil, time.Minute)
	ts := time.Now().UTC()

	oversized := bytes.Repeat([]byte("a"), maxFlowFieldIDBytes+10)
	ev := enricher.Enrich(ctx, RawFlowEvent{
		AccountID:        "acc-1",
		ReporterPeerID:   "peer-1",
		ReceiveTimestamp: ts,
		Event: &flowproto.FlowEvent{
			Timestamp: timestamppb.New(ts),
			FlowFields: &flowproto.FlowFields{
				FlowId:           []byte("bad\x00flow"),
				RuleId:           []byte{0xff, 0xfe, 0xfd},
				SourceResourceId: oversized,
				DestResourceId:   []byte("res\x00nul"),
				SourceIp:         netip.MustParseAddr("100.64.0.1").AsSlice(),
				DestIp:           netip.MustParseAddr("100.64.0.2").AsSlice(),
			},
		},
	})
	require.NotNil(t, ev)
	assert.Equal(t, ev.ID, ev.FlowID, "invalid FlowId must fall back to generated event UUID")
	assert.Empty(t, ev.PolicyID, "invalid UTF-8 RuleId must be discarded")
	assert.Empty(t, ev.SourceID, "oversized SourceResourceId must be discarded")
	assert.Empty(t, ev.DestinationID, "NUL-bearing DestResourceId must be discarded")
}

type flakyEnricherStore struct {
	store.Store
	failPeers atomic.Bool
	peerCalls atomic.Int32
	onLoad    func()
}

func (s *flakyEnricherStore) GetAccountPeers(ctx context.Context, lock store.LockingStrength, accountID, nameFilter, ipFilter, macFilter string) ([]*nbpeer.Peer, error) {
	s.peerCalls.Add(1)
	if s.onLoad != nil {
		s.onLoad()
	}
	if s.failPeers.Load() {
		return nil, errors.New("transient store failure")
	}
	return s.Store.GetAccountPeers(ctx, lock, accountID, nameFilter, ipFilter, macFilter)
}

func TestEnricher_DoesNotCacheFailedLoadsAndHandlesInvalidationRace(t *testing.T) {
	ctx := context.Background()
	_, sqlStore := newTestSQLiteRepo(t)
	accountID, peerA, peerB := seedEnricherAccount(t, sqlStore)

	flaky := &flakyEnricherStore{Store: sqlStore}
	flaky.failPeers.Store(true)
	enricher := NewEnricher(flaky, nil, time.Minute)

	ts := time.Now().UTC()
	makeEvt := func() RawFlowEvent {
		return RawFlowEvent{
			AccountID:        trafficflow.AccountID(accountID),
			ReporterPeerID:   trafficflow.PeerID(peerA.ID),
			ReceiveTimestamp: ts,
			Event: &flowproto.FlowEvent{
				Timestamp: timestamppb.New(ts),
				FlowFields: &flowproto.FlowFields{
					SourceIp: peerA.IP.AsSlice(),
					DestIp:   peerB.IP.AsSlice(),
				},
			},
		}
	}

	// Failed load must NOT be cached.
	first := enricher.Enrich(ctx, makeEvt())
	require.NotNil(t, first)
	assert.Empty(t, first.SourceID)

	flaky.failPeers.Store(false)
	second := enricher.Enrich(ctx, makeEvt())
	require.NotNil(t, second)
	assert.Equal(t, peerA.ID, second.SourceID, "enricher must reload after failed load was not cached")

	// Invalidation while loadSnapshot is in flight must prevent repopulating stale cache.
	enricher.InvalidateAccount(trafficflow.AccountID(accountID))
	started := make(chan struct{})
	release := make(chan struct{})
	var blockOnce atomic.Bool
	blockOnce.Store(true)
	flaky.onLoad = func() {
		if blockOnce.CompareAndSwap(true, false) {
			close(started)
			<-release
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = enricher.Enrich(ctx, makeEvt())
	}()

	<-started
	enricher.InvalidateAccount(trafficflow.AccountID(accountID))
	close(release)
	<-done

	callsBefore := flaky.peerCalls.Load()
	_ = enricher.Enrich(ctx, makeEvt())
	assert.Greater(t, flaky.peerCalls.Load(), callsBefore, "invalidated in-flight load must not repopulate cache")
}
