package trafficflow

import (
	"slices"
	"time"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// AccountID identifies a Gannet account.
type AccountID string

// PeerID identifies a peer within an account.
type PeerID string

// EventType identifies the lifecycle type of a network traffic flow event.
type EventType string

const (
	EventTypeUnknown EventType = "TYPE_UNKNOWN"
	EventTypeStart   EventType = "TYPE_START"
	EventTypeEnd     EventType = "TYPE_END"
	EventTypeDrop    EventType = "TYPE_DROP"
)

// IsValid reports whether t is a supported EventType value.
func (t EventType) IsValid() bool {
	switch t {
	case EventTypeUnknown, EventTypeStart, EventTypeEnd, EventTypeDrop:
		return true
	default:
		return false
	}
}

// EventTypeFromProto converts a flow protobuf Type enum into EventType.
func EventTypeFromProto(t flowproto.Type) EventType {
	switch t {
	case flowproto.Type_TYPE_START:
		return EventTypeStart
	case flowproto.Type_TYPE_END:
		return EventTypeEnd
	case flowproto.Type_TYPE_DROP:
		return EventTypeDrop
	default:
		return EventTypeUnknown
	}
}

// Direction identifies the initiating direction of a traffic flow.
type Direction string

const (
	DirectionUnknown Direction = "DIRECTION_UNKNOWN"
	DirectionIngress Direction = "INGRESS"
	DirectionEgress  Direction = "EGRESS"
)

// IsValid reports whether d is a supported Direction value.
func (d Direction) IsValid() bool {
	switch d {
	case DirectionUnknown, DirectionIngress, DirectionEgress:
		return true
	default:
		return false
	}
}

// DirectionFromProto converts a flow protobuf Direction enum into Direction.
func DirectionFromProto(d flowproto.Direction) Direction {
	switch d {
	case flowproto.Direction_INGRESS:
		return DirectionIngress
	case flowproto.Direction_EGRESS:
		return DirectionEgress
	default:
		return DirectionUnknown
	}
}

// ConnectionType classifies whether a flow is peer-to-peer or routed through an intermediary.
type ConnectionType string

const (
	ConnectionTypeP2P    ConnectionType = "P2P"
	ConnectionTypeRouted ConnectionType = "ROUTED"
)

// IsValid reports whether c is a supported ConnectionType value.
func (c ConnectionType) IsValid() bool {
	switch c {
	case ConnectionTypeP2P, ConnectionTypeRouted:
		return true
	default:
		return false
	}
}

// EndpointType identifies the entity kind of a traffic source or destination.
type EndpointType string

const (
	EndpointTypeUnknown        EndpointType = "UNKNOWN"
	EndpointTypePeer           EndpointType = "PEER"
	EndpointTypeHostResource   EndpointType = "HOST_RESOURCE"
	EndpointTypeSubnetResource EndpointType = "SUBNET_RESOURCE"
	EndpointTypeDomainResource EndpointType = "DOMAIN_RESOURCE"
	EndpointTypeRoute          EndpointType = "ROUTE"
)

// FlowSettings stores per-account traffic-flow logging configuration in SQL.
type FlowSettings struct {
	AccountID            AccountID `gorm:"primaryKey;column:account_id"`
	FlowEnabled          bool      `gorm:"column:network_traffic_logs_enabled;default:false"`
	FlowGroups           []string  `gorm:"column:network_traffic_logs_groups;serializer:json"`
	PacketCounterEnabled bool      `gorm:"column:network_traffic_packet_counter_enabled;default:false"`
	ExitNodeCollection   bool      `gorm:"column:network_traffic_exit_node_collection_enabled;default:false"`
	DNSCollection        bool      `gorm:"column:network_traffic_dns_collection_enabled;default:false"`
	UserEmailMapping     bool      `gorm:"column:user_email_mapping_enabled;default:false"`
	UpdatedAt            time.Time `gorm:"column:updated_at"`
}

// TableName returns the GORM table name for FlowSettings.
func (FlowSettings) TableName() string {
	return "flow_settings"
}

// Copy returns a deep copy of FlowSettings.
func (s *FlowSettings) Copy() *FlowSettings {
	if s == nil {
		return nil
	}
	cp := *s
	cp.FlowGroups = slices.Clone(s.FlowGroups)
	return &cp
}

// ToExtraSettings converts persisted FlowSettings into management ExtraSettings.
func (s *FlowSettings) ToExtraSettings() *types.ExtraSettings {
	if s == nil {
		return &types.ExtraSettings{FlowGroups: []string{}}
	}
	groups := slices.Clone(s.FlowGroups)
	if groups == nil {
		groups = []string{}
	}
	return &types.ExtraSettings{
		FlowEnabled:              s.FlowEnabled,
		FlowGroups:               groups,
		FlowPacketCounterEnabled: s.PacketCounterEnabled,
		FlowENCollectionEnabled:  s.ExitNodeCollection,
		FlowDnsCollectionEnabled: s.DNSCollection,
		UserEmailMappingEnabled:  s.UserEmailMapping,
	}
}

// FlowSettingsFromExtra converts management ExtraSettings into persisted FlowSettings.
func FlowSettingsFromExtra(accountID AccountID, extra *types.ExtraSettings) *FlowSettings {
	fs := &FlowSettings{
		AccountID:  accountID,
		FlowGroups: []string{},
	}
	if extra == nil {
		return fs
	}
	fs.FlowEnabled = extra.FlowEnabled
	fs.FlowGroups = normalizeGroupIDs(extra.FlowGroups)
	fs.PacketCounterEnabled = extra.FlowPacketCounterEnabled
	fs.ExitNodeCollection = extra.FlowENCollectionEnabled
	fs.DNSCollection = extra.FlowDnsCollectionEnabled
	fs.UserEmailMapping = extra.UserEmailMappingEnabled
	return fs
}

// FlowSettingsEqual reports whether two FlowSettings represent the same flow configuration
// affecting peer FlowConfig delivery.
func FlowSettingsEqual(a, b *FlowSettings) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.FlowEnabled == b.FlowEnabled &&
		a.PacketCounterEnabled == b.PacketCounterEnabled &&
		a.ExitNodeCollection == b.ExitNodeCollection &&
		a.DNSCollection == b.DNSCollection &&
		slices.Equal(normalizeGroupIDs(a.FlowGroups), normalizeGroupIDs(b.FlowGroups))
}

// normalizeGroupIDs returns a sorted, deduplicated slice of non-empty group IDs.
func normalizeGroupIDs(groups []string) []string {
	if len(groups) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(groups))
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if g == "" {
			continue
		}
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	slices.Sort(out)
	return out
}

// PeerEnabled reports whether a peer belonging to peerGroups should emit flow events.
// When FlowEnabled is true and FlowGroups is empty, all peers in the account are enabled.
func (s *FlowSettings) PeerEnabled(peerGroups []string) bool {
	if s == nil || !s.FlowEnabled {
		return false
	}
	if len(s.FlowGroups) == 0 {
		return true
	}
	for _, allowed := range s.FlowGroups {
		if slices.Contains(peerGroups, allowed) {
			return true
		}
	}
	return false
}

// TrafficEvent stores a single enriched network traffic flow event in SQL.
type TrafficEvent struct {
	ID             string         `gorm:"primaryKey;column:id"`
	AccountID      AccountID      `gorm:"column:account_id;not null;index:idx_nte_account_ts,priority:1;index:idx_nte_account_reporter_ts,priority:1"`
	FlowID         string         `gorm:"column:flow_id;not null;index"`
	EventType      EventType      `gorm:"column:event_type;not null;index"`
	Direction      Direction      `gorm:"column:direction;not null"`
	ConnectionType ConnectionType `gorm:"column:connection_type;not null"`
	Protocol       uint16         `gorm:"column:protocol;not null"`
	ReporterID     PeerID         `gorm:"column:reporter_id;not null;index:idx_nte_account_reporter_ts,priority:2"`

	SourceID          string       `gorm:"column:source_id;index"`
	SourceType        EndpointType `gorm:"column:source_type"`
	SourceName        string       `gorm:"column:source_name"`
	SourceOS          string       `gorm:"column:source_os"`
	SourceAddress     string       `gorm:"column:source_address"`
	SourceDNSLabel    string       `gorm:"column:source_dns_label"`
	SourceCity        string       `gorm:"column:source_city"`
	SourceCountryCode string       `gorm:"column:source_country_code"`

	DestinationID          string       `gorm:"column:destination_id;index"`
	DestinationType        EndpointType `gorm:"column:destination_type"`
	DestinationName        string       `gorm:"column:destination_name"`
	DestinationOS          string       `gorm:"column:destination_os"`
	DestinationAddress     string       `gorm:"column:destination_address"`
	DestinationDNSLabel    string       `gorm:"column:destination_dns_label"`
	DestinationCity        string       `gorm:"column:destination_city"`
	DestinationCountryCode string       `gorm:"column:destination_country_code"`

	UserID    string `gorm:"column:user_id;index"`
	UserEmail string `gorm:"column:user_email"`
	UserName  string `gorm:"column:user_name"`

	PolicyID   string `gorm:"column:policy_id"`
	PolicyName string `gorm:"column:policy_name"`

	ICMPType uint16 `gorm:"column:icmp_type"`
	ICMPCode uint16 `gorm:"column:icmp_code"`

	RxBytes   uint64 `gorm:"column:rx_bytes"`
	RxPackets uint64 `gorm:"column:rx_packets"`
	TxBytes   uint64 `gorm:"column:tx_bytes"`
	TxPackets uint64 `gorm:"column:tx_packets"`

	NumOfStarts uint64 `gorm:"column:num_of_starts"`
	NumOfEnds   uint64 `gorm:"column:num_of_ends"`
	NumOfDrops  uint64 `gorm:"column:num_of_drops"`

	Timestamp        time.Time `gorm:"column:timestamp;not null;index:idx_nte_account_ts,priority:2;index:idx_nte_account_reporter_ts,priority:3;index:idx_nte_ts"`
	ReceiveTimestamp time.Time `gorm:"column:receive_timestamp;not null"`
	WindowStart      time.Time `gorm:"column:window_start"`
	WindowEnd        time.Time `gorm:"column:window_end"`
}

// TableName returns the GORM table name for TrafficEvent.
func (TrafficEvent) TableName() string {
	return "network_traffic_events"
}

// ToAPIResponse converts a stored TrafficEvent into the REST API representation.
func (e *TrafficEvent) ToAPIResponse() api.NetworkTrafficEvent {
	windowStart := e.WindowStart
	if windowStart.IsZero() {
		windowStart = e.Timestamp
	}
	windowEnd := e.WindowEnd
	if windowEnd.IsZero() {
		windowEnd = e.Timestamp
	}

	return api.NetworkTrafficEvent{
		FlowId:     e.FlowID,
		ReporterId: string(e.ReporterID),
		Source: api.NetworkTrafficEndpoint{
			Id:       e.SourceID,
			Type:     string(e.SourceType),
			Name:     e.SourceName,
			Os:       optionalStringPtr(e.SourceOS),
			Address:  e.SourceAddress,
			DnsLabel: optionalStringPtr(e.SourceDNSLabel),
			GeoLocation: api.NetworkTrafficLocation{
				CityName:    e.SourceCity,
				CountryCode: e.SourceCountryCode,
			},
		},
		Destination: api.NetworkTrafficEndpoint{
			Id:       e.DestinationID,
			Type:     string(e.DestinationType),
			Name:     e.DestinationName,
			Os:       optionalStringPtr(e.DestinationOS),
			Address:  e.DestinationAddress,
			DnsLabel: optionalStringPtr(e.DestinationDNSLabel),
			GeoLocation: api.NetworkTrafficLocation{
				CityName:    e.DestinationCity,
				CountryCode: e.DestinationCountryCode,
			},
		},
		User: api.NetworkTrafficUser{
			Id:    e.UserID,
			Email: e.UserEmail,
			Name:  e.UserName,
		},
		Policy: api.NetworkTrafficPolicy{
			Id:   e.PolicyID,
			Name: e.PolicyName,
		},
		Icmp: api.NetworkTrafficICMP{
			Type: int(e.ICMPType),
			Code: int(e.ICMPCode),
		},
		Protocol:    int(e.Protocol),
		Direction:   string(e.Direction),
		RxBytes:     saturatingInt(e.RxBytes),
		RxPackets:   saturatingInt(e.RxPackets),
		TxBytes:     saturatingInt(e.TxBytes),
		TxPackets:   saturatingInt(e.TxPackets),
		NumOfStarts: saturatingInt(e.NumOfStarts),
		NumOfEnds:   saturatingInt(e.NumOfEnds),
		NumOfDrops:  saturatingInt(e.NumOfDrops),
		WindowStart: windowStart.UTC(),
		WindowEnd:   windowEnd.UTC(),
		Events: []api.NetworkTrafficSubEvent{
			{
				Type:      string(e.EventType),
				Timestamp: e.Timestamp.UTC(),
			},
		},
	}
}

// EventHook is invoked asynchronously after a traffic event is persisted.
type EventHook func(event *TrafficEvent)

func optionalStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func saturatingInt(v uint64) int {
	const maxInt = uint64(^uint(0) >> 1)
	if v > maxInt {
		return int(maxInt)
	}
	return int(v)
}
