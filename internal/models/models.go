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
// the hash chain. Files written before the NAT columns were added carry
// LegacyCSVHeader; both start with HeaderPrefix.
const CSVHeader = "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets,nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port"

// LegacyCSVHeader is the header of log files written by older versions.
const LegacyCSVHeader = "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets"

// HeaderPrefix starts every header line. Data lines start with a date, so
// this prefix tells the two apart.
const HeaderPrefix = "time,"

// TimeLayout is the layout of the time column (server local time).
const TimeLayout = "2006-01-02 15:04:05"

var protocolNames = map[uint8]string{
	1:  "ICMP",
	6:  "TCP",
	17: "UDP",
	58: "ICMPv6",
}

// NoPort marks a NAT port that the exporter did not report.
const NoPort = -1

// FlowRecord is a single flow as written to the hourly log.
type FlowRecord struct {
	Time     time.Time // server-side receive time
	SrcIP    netip.Addr
	DstIP    netip.Addr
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
}

// AppendCSV appends the record as one CSV line, without the trailing newline.
func (r *FlowRecord) AppendCSV(b []byte) []byte {
	b = r.Time.AppendFormat(b, TimeLayout)
	b = append(b, ',')
	b = r.SrcIP.AppendTo(b)
	b = append(b, ',')
	b = strconv.AppendUint(b, uint64(r.SrcPort), 10)
	b = append(b, ',')
	b = r.DstIP.AppendTo(b)
	b = append(b, ',')
	b = strconv.AppendUint(b, uint64(r.DstPort), 10)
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
