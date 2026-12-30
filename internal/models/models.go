// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package models defines the flow record written to the hourly log files.
package models

import (
	"net/netip"
	"strconv"
	"time"
)

// CSVHeader is the first line of every hourly log file. It is not part of
// the hash chain. Files written by older versions carry NATCSVHeader or
// LegacyCSVHeader; all of them start with HeaderPrefix, and every header is
// a prefix of the next one, so readers tell the formats apart by the number
// of columns of a row.
const CSVHeader = NATCSVHeader + ",flow_start,flow_end,nat_event,nat_port_start,nat_port_end"

// NATCSVHeader is the header of log files written by versions 1.0 and 1.1,
// which had the NAT columns but not the device times and NAT events.
const NATCSVHeader = LegacyCSVHeader + ",nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port"

// LegacyCSVHeader is the header of log files written before NAT support.
const LegacyCSVHeader = "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets"

// Column counts of the three formats.
const (
	Columns       = 17
	NATColumns    = 12
	LegacyColumns = 8
)

// HeaderPrefix starts every header line. Data lines start with a date, so
// this prefix tells the two apart.
const HeaderPrefix = "time,"

// TimeLayout is the layout of the time column (server local time).
const TimeLayout = "2006-01-02 15:04:05"

// DeviceTimeLayout is the layout of the flow_start and flow_end columns: the
// times reported by the exporter, in server local time, with milliseconds.
const DeviceTimeLayout = "2006-01-02 15:04:05.000"

var protocolNames = map[uint8]string{
	1:  "ICMP",
	6:  "TCP",
	17: "UDP",
	58: "ICMPv6",
}

// NoPort marks a NAT port that the exporter did not report.
const NoPort = -1

// NAT and firewall event names written to the nat_event column. Exporters
// report them as numbers (IPFIX natEvent, NSEL firewallEvent); the names are
// the same for every exporter so that searches do not depend on the device.
const (
	EventCreate    = "create"    // NAT session or flow created
	EventDelete    = "delete"    // NAT session or flow deleted
	EventAlloc     = "alloc"     // port block allocated (CGNAT)
	EventDealloc   = "dealloc"   // port block released (CGNAT)
	EventBind      = "bind"      // address or port binding created
	EventUnbind    = "unbind"    // address or port binding deleted
	EventExhausted = "exhausted" // NAT addresses or ports exhausted
	EventQuota     = "quota"     // per-subscriber quota exceeded
	EventThreshold = "threshold" // pool usage threshold reached
	EventDenied    = "denied"    // flow denied by the firewall
	EventAlert     = "alert"     // firewall alert
	EventUpdate    = "update"    // periodic update of a long flow
)

// FlowRecord is a single flow as written to the hourly log.
type FlowRecord struct {
	Time     time.Time  // server-side receive time
	SrcIP    netip.Addr // always valid
	DstIP    netip.Addr // invalid for NAT events without a destination
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	Bytes    uint64
	Packets  uint64

	// Post-NAT (translated) endpoints, when the exporter reports an address
	// translation. An invalid address means no translation was reported for
	// that side; the port is then ignored. NoPort means the address was
	// translated but the port was not reported.
	NatSrcIP   netip.Addr
	NatDstIP   netip.Addr
	NatSrcPort int32
	NatDstPort int32

	// FlowStart and FlowEnd are the flow times reported by the exporter
	// (zero when it reported none). They come from the device's clock, unlike
	// Time, and are logged as evidence of when the flow actually took place.
	FlowStart, FlowEnd time.Time

	// NatEvent is the NAT or firewall event, one of the Event constants or
	// "nat:N" / "fw:N" for an unknown event number; "" when none was reported.
	NatEvent string

	// PortStart and PortEnd are the port block allocated to the translated
	// source address (CGNAT port block allocation); zero when none.
	PortStart, PortEnd uint16
}

// AppendCSV appends the record as one CSV line, without the trailing newline.
func (r *FlowRecord) AppendCSV(b []byte) []byte {
	b = r.Time.AppendFormat(b, TimeLayout)
	b = append(b, ',')
	b = r.SrcIP.AppendTo(b)
	b = append(b, ',')
	b = strconv.AppendUint(b, uint64(r.SrcPort), 10)
	b = append(b, ',')
	if r.DstIP.IsValid() {
		b = r.DstIP.AppendTo(b)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(r.DstPort), 10)
	} else {
		b = append(b, ',')
	}
	b = append(b, ',')
	if name, ok := protocolNames[r.Protocol]; ok {
		b = append(b, name...)
	} else {
		b = strconv.AppendUint(b, uint64(r.Protocol), 10)
	}
	b = append(b, ',')
	b = strconv.AppendUint(b, r.Bytes, 10)
	b = append(b, ',')
	b = strconv.AppendUint(b, r.Packets, 10)
	b = append(b, ',')
	b = appendEndpoint(b, r.NatSrcIP, r.NatSrcPort)
	b = append(b, ',')
	b = appendEndpoint(b, r.NatDstIP, r.NatDstPort)
	b = append(b, ',')
	b = appendTime(b, r.FlowStart)
	b = append(b, ',')
	b = appendTime(b, r.FlowEnd)
	b = append(b, ',')
	b = append(b, r.NatEvent...)
	b = append(b, ',')
	if r.PortStart != 0 || r.PortEnd != 0 {
		b = strconv.AppendUint(b, uint64(r.PortStart), 10)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(r.PortEnd), 10)
	} else {
		b = append(b, ',')
	}
	return b
}

// appendEndpoint writes "ip,port"; both are empty when there is no address.
func appendEndpoint(b []byte, a netip.Addr, port int32) []byte {
	if a.IsValid() {
		b = a.AppendTo(b)
	}
	b = append(b, ',')
	if a.IsValid() && port >= 0 {
		b = strconv.AppendInt(b, int64(port), 10)
	}
	return b
}

func appendTime(b []byte, t time.Time) []byte {
	if t.IsZero() {
		return b
	}
	return t.Local().AppendFormat(b, DeviceTimeLayout)
}
