package manager

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/server/geolocation"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

const (
	maxEnricherCacheAccounts = 256
	maxFlowFieldIDBytes      = 256
	maxUint16                = 65535
)

// RawFlowEvent wraps a protobuf FlowEvent received on an authenticated peer stream.
type RawFlowEvent struct {
	AccountID        trafficflow.AccountID
	ReporterPeerID   trafficflow.PeerID
	Event            *flowproto.FlowEvent
	ReceiveTimestamp time.Time
}

type accountMetaSnapshot struct {
	loadedAt      time.Time
	peersByID     map[string]*nbpeer.Peer
	peersByIP     map[netip.Addr]*nbpeer.Peer
	usersByID     map[string]*types.User
	policiesByID  map[string]*types.Policy
	ruleToPolicy  map[string]*types.Policy
	resourcesByID map[string]*resourceTypes.NetworkResource
	routesByID    map[string]*route.Route
}

// Enricher resolves raw protobuf FlowEvent fields against account peers, users,
// policies, network resources, routes, and optional geolocation metadata.
type Enricher struct {
	store store.Store
	geo   geolocation.Geolocation
	ttl   time.Duration

	mu    sync.RWMutex
	cache map[trafficflow.AccountID]*accountMetaSnapshot
	gen   map[trafficflow.AccountID]uint64
}

// NewEnricher creates a flow event enricher backed by st and optional geo lookup.
func NewEnricher(st store.Store, geo geolocation.Geolocation, cacheTTL time.Duration) *Enricher {
	if cacheTTL <= 0 {
		cacheTTL = defaultEnricherTTL
	}
	return &Enricher{
		store: st,
		geo:   geo,
		ttl:   cacheTTL,
		cache: make(map[trafficflow.AccountID]*accountMetaSnapshot),
		gen:   make(map[trafficflow.AccountID]uint64),
	}
}

// InvalidateAccount evicts cached enrichment metadata for accountID and advances its
// invalidation generation so an in-flight snapshot load cannot repopulate stale state.
func (e *Enricher) InvalidateAccount(accountID trafficflow.AccountID) {
	e.mu.Lock()
	e.gen[accountID]++
	delete(e.cache, accountID)
	e.mu.Unlock()
}

// Enrich converts a RawFlowEvent into a stored TrafficEvent populated with account metadata.
func (e *Enricher) Enrich(ctx context.Context, raw RawFlowEvent) *trafficflow.TrafficEvent {
	if raw.Event == nil || raw.Event.FlowFields == nil {
		return nil
	}

	ff := raw.Event.FlowFields
	recvTime := raw.ReceiveTimestamp.UTC()
	if recvTime.IsZero() {
		recvTime = time.Now().UTC()
	}

	eventTS := recvTime
	if raw.Event.Timestamp != nil && raw.Event.Timestamp.IsValid() {
		if ts := raw.Event.Timestamp.AsTime().UTC(); !ts.IsZero() {
			eventTS = ts
		}
	}

	windowStart := eventTS
	if raw.Event.WindowStart != nil && raw.Event.WindowStart.IsValid() {
		if ts := raw.Event.WindowStart.AsTime().UTC(); !ts.IsZero() {
			windowStart = ts
		}
	}

	windowEnd := eventTS
	if raw.Event.WindowEnd != nil && raw.Event.WindowEnd.IsValid() {
		if ts := raw.Event.WindowEnd.AsTime().UTC(); !ts.IsZero() {
			windowEnd = ts
		}
	}

	eventID := parseUUIDOrGenerate(raw.Event.EventId)
	flowID := parseUUIDOrFallback(ff.FlowId, eventID)

	srcIP, srcIPValid := parseAddr(ff.SourceIp)
	dstIP, dstIPValid := parseAddr(ff.DestIp)

	var srcPort, dstPort uint16
	var icmpType, icmpCode uint16
	switch info := ff.ConnectionInfo.(type) {
	case *flowproto.FlowFields_PortInfo:
		if info.PortInfo != nil {
			srcPort = clampUint16(info.PortInfo.SourcePort)
			dstPort = clampUint16(info.PortInfo.DestPort)
		}
	case *flowproto.FlowFields_IcmpInfo:
		if info.IcmpInfo != nil {
			icmpType = clampUint16(info.IcmpInfo.IcmpType)
			icmpCode = clampUint16(info.IcmpInfo.IcmpCode)
		}
	}

	snap := e.getSnapshot(ctx, raw.AccountID)

	srcEndpoint := e.resolveEndpoint(snap, sanitizeUTF8ID(ff.SourceResourceId), srcIP, srcIPValid, srcPort)
	dstEndpoint := e.resolveEndpoint(snap, sanitizeUTF8ID(ff.DestResourceId), dstIP, dstIPValid, dstPort)

	connType := trafficflow.ConnectionTypeRouted
	if srcEndpoint.id == string(raw.ReporterPeerID) || dstEndpoint.id == string(raw.ReporterPeerID) {
		connType = trafficflow.ConnectionTypeP2P
	}

	policyID, policyName := resolvePolicy(snap, sanitizeUTF8ID(ff.RuleId))
	userID, userEmail, userName := resolveUser(snap, srcEndpoint.peer, dstEndpoint.peer, string(raw.ReporterPeerID))

	return &trafficflow.TrafficEvent{
		ID:             eventID,
		AccountID:      raw.AccountID,
		FlowID:         flowID,
		EventType:      trafficflow.EventTypeFromProto(ff.Type),
		Direction:      trafficflow.DirectionFromProto(ff.Direction),
		ConnectionType: connType,
		Protocol:       clampUint16(ff.Protocol),
		ReporterID:     raw.ReporterPeerID,

		SourceID:          srcEndpoint.id,
		SourceType:        srcEndpoint.epType,
		SourceName:        srcEndpoint.name,
		SourceOS:          srcEndpoint.os,
		SourceAddress:     srcEndpoint.address,
		SourceDNSLabel:    srcEndpoint.dnsLabel,
		SourceCity:        srcEndpoint.city,
		SourceCountryCode: srcEndpoint.countryCode,

		DestinationID:          dstEndpoint.id,
		DestinationType:        dstEndpoint.epType,
		DestinationName:        dstEndpoint.name,
		DestinationOS:          dstEndpoint.os,
		DestinationAddress:     dstEndpoint.address,
		DestinationDNSLabel:    dstEndpoint.dnsLabel,
		DestinationCity:        dstEndpoint.city,
		DestinationCountryCode: dstEndpoint.countryCode,

		UserID:    userID,
		UserEmail: userEmail,
		UserName:  userName,

		PolicyID:   policyID,
		PolicyName: policyName,

		ICMPType: icmpType,
		ICMPCode: icmpCode,

		RxBytes:   ff.RxBytes,
		RxPackets: ff.RxPackets,
		TxBytes:   ff.TxBytes,
		TxPackets: ff.TxPackets,

		NumOfStarts: ff.NumOfStarts,
		NumOfEnds:   ff.NumOfEnds,
		NumOfDrops:  ff.NumOfDrops,

		Timestamp:        eventTS,
		ReceiveTimestamp: recvTime,
		WindowStart:      windowStart,
		WindowEnd:        windowEnd,
	}
}

type resolvedEndpoint struct {
	id          string
	epType      trafficflow.EndpointType
	name        string
	os          string
	address     string
	dnsLabel    string
	city        string
	countryCode string
	peer        *nbpeer.Peer
}

func (e *Enricher) resolveEndpoint(snap *accountMetaSnapshot, resourceID string, ip netip.Addr, ipValid bool, port uint16) resolvedEndpoint {
	ep := resolvedEndpoint{
		epType:  trafficflow.EndpointTypeUnknown,
		address: formatAddrPort(ip, ipValid, port),
	}

	if snap != nil && resourceID != "" {
		if res, ok := snap.resourcesByID[resourceID]; ok {
			ep.id = res.ID
			ep.name = res.Name
			ep.epType = mapResourceType(res.Type)
			ep.dnsLabel = res.Domain
			e.fillGeo(&ep, ip, ipValid)
			return ep
		}
		if rt, ok := snap.routesByID[resourceID]; ok {
			ep.id = string(rt.ID)
			ep.name = string(rt.NetID)
			ep.epType = trafficflow.EndpointTypeRoute
			e.fillGeo(&ep, ip, ipValid)
			return ep
		}
		ep.id = resourceID
	}

	if snap != nil && ipValid {
		if p, ok := snap.peersByIP[ip]; ok {
			ep.id = p.ID
			ep.epType = trafficflow.EndpointTypePeer
			ep.name = p.Name
			ep.os = p.Meta.OS
			ep.dnsLabel = p.DNSLabel
			ep.city = p.Location.CityName
			ep.countryCode = p.Location.CountryCode
			ep.peer = p
			return ep
		}
	}

	if ep.name == "" && ipValid {
		ep.name = ip.String()
	}
	e.fillGeo(&ep, ip, ipValid)
	return ep
}

func (e *Enricher) fillGeo(ep *resolvedEndpoint, ip netip.Addr, ipValid bool) {
	if e.geo == nil || !ipValid || ep.countryCode != "" {
		return
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return
	}
	rec, err := e.geo.Lookup(ip.AsSlice())
	if err != nil || rec == nil {
		return
	}
	ep.countryCode = rec.Country.ISOCode
	ep.city = rec.City.Names.En
}

func (e *Enricher) getSnapshot(ctx context.Context, accountID trafficflow.AccountID) *accountMetaSnapshot {
	if e.store == nil || accountID == "" {
		return nil
	}

	now := time.Now()
	e.mu.RLock()
	cached := e.cache[accountID]
	startGen := e.gen[accountID]
	e.mu.RUnlock()
	if cached != nil && now.Sub(cached.loadedAt) < e.ttl {
		return cached
	}

	snap, complete := e.loadSnapshot(ctx, accountID, now)
	if !complete {
		return snap
	}

	e.mu.Lock()
	if e.gen[accountID] == startGen {
		if len(e.cache) >= maxEnricherCacheAccounts {
			e.evictOldestLocked()
		}
		e.cache[accountID] = snap
	}
	e.mu.Unlock()

	return snap
}

func (e *Enricher) evictOldestLocked() {
	var oldestKey trafficflow.AccountID
	var oldestTime time.Time
	for k, v := range e.cache {
		if oldestKey == "" || v.loadedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.loadedAt
		}
	}
	if oldestKey != "" {
		delete(e.cache, oldestKey)
	}
}

func (e *Enricher) loadSnapshot(ctx context.Context, accountID trafficflow.AccountID, now time.Time) (*accountMetaSnapshot, bool) {
	aid := string(accountID)
	complete := true
	snap := &accountMetaSnapshot{
		loadedAt:      now,
		peersByID:     make(map[string]*nbpeer.Peer),
		peersByIP:     make(map[netip.Addr]*nbpeer.Peer),
		usersByID:     make(map[string]*types.User),
		policiesByID:  make(map[string]*types.Policy),
		ruleToPolicy:  make(map[string]*types.Policy),
		resourcesByID: make(map[string]*resourceTypes.NetworkResource),
		routesByID:    make(map[string]*route.Route),
	}

	if peers, err := e.store.GetAccountPeers(ctx, store.LockingStrengthNone, aid, "", "", ""); err == nil {
		for _, p := range peers {
			if p == nil {
				continue
			}
			snap.peersByID[p.ID] = p
			if p.IP.IsValid() {
				snap.peersByIP[p.IP.Unmap()] = p
			}
			if p.IPv6.IsValid() {
				snap.peersByIP[p.IPv6.Unmap()] = p
			}
		}
	} else {
		complete = false
		log.WithContext(ctx).WithField("account_id", aid).Debugf("enricher load peers: %v", err)
	}

	if users, err := e.store.GetAccountUsers(ctx, store.LockingStrengthNone, aid); err == nil {
		for _, u := range users {
			if u != nil {
				snap.usersByID[u.Id] = u
			}
		}
	} else {
		complete = false
		log.WithContext(ctx).WithField("account_id", aid).Debugf("enricher load users: %v", err)
	}

	if policies, err := e.store.GetAccountPolicies(ctx, store.LockingStrengthNone, aid); err == nil {
		for _, pol := range policies {
			if pol == nil {
				continue
			}
			snap.policiesByID[pol.ID] = pol
			for _, rule := range pol.Rules {
				if rule != nil && rule.ID != "" {
					snap.ruleToPolicy[rule.ID] = pol
				}
			}
		}
	} else {
		complete = false
		log.WithContext(ctx).WithField("account_id", aid).Debugf("enricher load policies: %v", err)
	}

	if resources, err := e.store.GetNetworkResourcesByAccountID(ctx, store.LockingStrengthNone, aid); err == nil {
		for _, res := range resources {
			if res != nil {
				snap.resourcesByID[res.ID] = res
			}
		}
	} else {
		complete = false
		log.WithContext(ctx).WithField("account_id", aid).Debugf("enricher load resources: %v", err)
	}

	if routes, err := e.store.GetAccountRoutes(ctx, store.LockingStrengthNone, aid); err == nil {
		for _, rt := range routes {
			if rt != nil {
				snap.routesByID[string(rt.ID)] = rt
			}
		}
	} else {
		complete = false
		log.WithContext(ctx).WithField("account_id", aid).Debugf("enricher load routes: %v", err)
	}

	return snap, complete
}

func resolvePolicy(snap *accountMetaSnapshot, ruleID string) (string, string) {
	if ruleID == "" {
		return "", ""
	}
	if snap != nil {
		if pol, ok := snap.policiesByID[ruleID]; ok {
			return pol.ID, pol.Name
		}
		if pol, ok := snap.ruleToPolicy[ruleID]; ok {
			return pol.ID, pol.Name
		}
	}
	return ruleID, ""
}

func resolveUser(snap *accountMetaSnapshot, srcPeer, dstPeer *nbpeer.Peer, reporterID string) (string, string, string) {
	if snap == nil {
		return "", "", ""
	}
	var userID string
	switch {
	case srcPeer != nil && srcPeer.UserID != "":
		userID = srcPeer.UserID
	case snap.peersByID[reporterID] != nil && snap.peersByID[reporterID].UserID != "":
		userID = snap.peersByID[reporterID].UserID
	case dstPeer != nil && dstPeer.UserID != "":
		userID = dstPeer.UserID
	}
	if userID == "" {
		return "", "", ""
	}
	if u, ok := snap.usersByID[userID]; ok {
		return u.Id, u.Email, u.Name
	}
	return userID, "", ""
}

func mapResourceType(t resourceTypes.NetworkResourceType) trafficflow.EndpointType {
	switch t {
	case resourceTypes.Host:
		return trafficflow.EndpointTypeHostResource
	case resourceTypes.Subnet:
		return trafficflow.EndpointTypeSubnetResource
	case resourceTypes.Domain:
		return trafficflow.EndpointTypeDomainResource
	default:
		return trafficflow.EndpointTypeUnknown
	}
}

func parseAddr(raw []byte) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func formatAddrPort(addr netip.Addr, valid bool, port uint16) string {
	if !valid {
		return ""
	}
	if port == 0 {
		return addr.String()
	}
	return netip.AddrPortFrom(addr, port).String()
}

func parseUUIDOrGenerate(raw []byte) string {
	if len(raw) == 16 {
		if id, err := uuid.FromBytes(raw); err == nil {
			return id.String()
		}
	}
	return uuid.New().String()
}

func parseUUIDOrFallback(raw []byte, fallback string) string {
	if len(raw) == 16 {
		if id, err := uuid.FromBytes(raw); err == nil {
			return id.String()
		}
	}
	if s := sanitizeUTF8ID(raw); s != "" {
		return s
	}
	return fallback
}

// isValidUTF8ID reports whether raw is valid UTF-8 within maxFlowFieldIDBytes and free of NUL bytes.
func isValidUTF8ID(raw []byte) bool {
	if len(raw) > maxFlowFieldIDBytes {
		return false
	}
	if !utf8.Valid(raw) {
		return false
	}
	return bytes.IndexByte(raw, 0) < 0
}

// sanitizeUTF8ID converts raw to a string when valid UTF-8 without NUL bytes and bounded in length.
func sanitizeUTF8ID(raw []byte) string {
	if len(raw) == 0 || !isValidUTF8ID(raw) {
		return ""
	}
	return string(raw)
}

func clampUint16(v uint32) uint16 {
	if v > maxUint16 {
		return maxUint16
	}
	return uint16(v)
}
