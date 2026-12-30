// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package viewer

// FlowRecord is one log line as returned by the web API. The NAT fields are
// omitted when the exporter reported no translation, the device times and
// the NAT event when it reported none (and all of them for log files written
// before the columns existed). DstIP is empty for NAT events without a
// destination, such as CGNAT port block allocations.
type FlowRecord struct {
	Time         string  `json:"time"`
	SrcIP        string  `json:"src_ip"`
	SrcPort      uint16  `json:"src_port"`
	DstIP        string  `json:"dst_ip"`
	DstPort      uint16  `json:"dst_port"`
	Protocol     string  `json:"proto"`
	Bytes        uint64  `json:"bytes"`
	Packets      uint64  `json:"packets"`
	NatSrcIP     string  `json:"nat_src_ip,omitempty"`
	NatSrcPort   *uint16 `json:"nat_src_port,omitempty"`
	NatDstIP     string  `json:"nat_dst_ip,omitempty"`
	NatDstPort   *uint16 `json:"nat_dst_port,omitempty"`
	FlowStart    string  `json:"flow_start,omitempty"`
	FlowEnd      string  `json:"flow_end,omitempty"`
	NatEvent     string  `json:"nat_event,omitempty"`
	NatPortStart *uint16 `json:"nat_port_start,omitempty"`
	NatPortEnd   *uint16 `json:"nat_port_end,omitempty"`
}

// NatPortRange returns the allocated port block, if any.
func (r *FlowRecord) NatPortRange() (lo, hi uint16, ok bool) {
	if r.NatPortStart == nil || r.NatPortEnd == nil {
		return 0, 0, false
	}
	return *r.NatPortStart, *r.NatPortEnd, true
}
