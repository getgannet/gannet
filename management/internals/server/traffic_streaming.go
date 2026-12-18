package server

import (
	"github.com/netbirdio/netbird/management/internals/modules/eventstreaming"
	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
)

const trafficStreamActivityCode = "network.traffic"

// trafficEventToStreamEvent converts a persisted TrafficEvent into the canonical
// StreamEvent payload delivered by the shared event streaming dispatcher.
func trafficEventToStreamEvent(event *trafficflow.TrafficEvent) (eventstreaming.StreamEvent, bool) {
	if event == nil || event.AccountID == "" {
		return eventstreaming.StreamEvent{}, false
	}

	ts := event.Timestamp.UTC()
	windowStart := event.WindowStart.UTC()
	if event.WindowStart.IsZero() {
		windowStart = ts
	}
	windowEnd := event.WindowEnd.UTC()
	if event.WindowEnd.IsZero() {
		windowEnd = ts
	}

	initiatorID := event.UserID
	if initiatorID == "" {
		initiatorID = string(event.ReporterID)
	}

	meta := map[string]any{
		"traffic_event_id": event.ID,
		"flow_id":          event.FlowID,
		"event_type":       string(event.EventType),
		"direction":        string(event.Direction),
		"connection_type":  string(event.ConnectionType),
		"protocol":         event.Protocol,
		"reporter_id":      string(event.ReporterID),
		"source": map[string]any{
			"id":           event.SourceID,
			"type":         string(event.SourceType),
			"name":         event.SourceName,
			"os":           event.SourceOS,
			"address":      event.SourceAddress,
			"dns_label":    event.SourceDNSLabel,
			"city":         event.SourceCity,
			"country_code": event.SourceCountryCode,
		},
		"destination": map[string]any{
			"id":           event.DestinationID,
			"type":         string(event.DestinationType),
			"name":         event.DestinationName,
			"os":           event.DestinationOS,
			"address":      event.DestinationAddress,
			"dns_label":    event.DestinationDNSLabel,
			"city":         event.DestinationCity,
			"country_code": event.DestinationCountryCode,
		},
		"policy_id":     event.PolicyID,
		"policy_name":   event.PolicyName,
		"icmp_type":     event.ICMPType,
		"icmp_code":     event.ICMPCode,
		"rx_bytes":      event.RxBytes,
		"rx_packets":    event.RxPackets,
		"tx_bytes":      event.TxBytes,
		"tx_packets":    event.TxPackets,
		"num_of_starts": event.NumOfStarts,
		"num_of_ends":   event.NumOfEnds,
		"num_of_drops":  event.NumOfDrops,
		"window_start":  windowStart,
		"window_end":    windowEnd,
	}

	return eventstreaming.StreamEvent{
		Timestamp:      ts,
		Activity:       "Network traffic event",
		ActivityCode:   trafficStreamActivityCode,
		Message:        "Network traffic event",
		AccountID:      string(event.AccountID),
		InitiatorID:    initiatorID,
		InitiatorName:  event.UserName,
		InitiatorEmail: event.UserEmail,
		TargetID:       event.DestinationID,
		Meta:           meta,
	}, true
}

func forwardTrafficEventToStreaming(dispatcher *eventstreaming.Dispatcher) trafficflow.EventHook {
	return func(event *trafficflow.TrafficEvent) {
		if dispatcher == nil {
			return
		}
		streamEvent, ok := trafficEventToStreamEvent(event)
		if !ok {
			return
		}
		dispatcher.EnqueueStreamEvent(streamEvent)
	}
}
