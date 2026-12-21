// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package viewer

// FlowRecord is one log line as returned by the web API. The NAT fields are
// omitted when the exporter reported no translation (and for log files
// written before the NAT columns existed).
type FlowRecord struct {
	Time       string  `json:"time"`
	SrcIP      string  `json:"src_ip"`
	SrcPort    uint16  `json:"src_port"`
	DstIP      string  `json:"dst_ip"`
	DstPort    uint16  `json:"dst_port"`
	Protocol   string  `json:"proto"`
	Bytes      uint64  `json:"bytes"`
	Packets    uint64  `json:"packets"`
	NatSrcIP   string  `json:"nat_src_ip,omitempty"`
	NatSrcPort *uint16 `json:"nat_src_port,omitempty"`
	NatDstIP   string  `json:"nat_dst_ip,omitempty"`
	NatDstPort *uint16 `json:"nat_dst_port,omitempty"`
}
