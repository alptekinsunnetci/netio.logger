// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

const exportUnix = 1767261600 // export time in the test packet headers

func (b *buf) u64(v uint64) { *b = binary.BigEndian.AppendUint64(*b, v) }

// NetFlow v9 FIRST_SWITCHED / LAST_SWITCHED are uptime milliseconds; the
// header gives the uptime (1000 ms) at the export time.
func TestDeviceTimesV9(t *testing.T) {
	d, s := newTestDecoder()
	layout := append(append([]field(nil), layoutA...), field{22, 4}, field{21, 4})
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))

	rec := recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 10, 1)
	rec.u32(400)
	rec.u32(900)
	wrapped := recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 10, 1)
	wrapped.u32(0xFFFFFF00) // started 256 ms before the uptime counter wrapped
	wrapped.u32(1000)
	d.handle(pkt("192.0.2.1:5000", append(v9Header(2, 0), set(256, append(rec, wrapped...))...)))

	got := s.all()
	if len(got) != 2 {
		t.Fatalf("got %d records", len(got))
	}
	if want := time.UnixMilli(exportUnix*1000 - 600); !got[0].FlowStart.Equal(want) {
		t.Errorf("start = %v, want %v", got[0].FlowStart, want)
	}
	if want := time.UnixMilli(exportUnix*1000 - 100); !got[0].FlowEnd.Equal(want) {
		t.Errorf("end = %v, want %v", got[0].FlowEnd, want)
	}
	if want := time.UnixMilli(exportUnix*1000 - 1256); !got[1].FlowStart.Equal(want) {
		t.Errorf("wrapped start = %v, want %v", got[1].FlowStart, want)
	}
	if !got[1].FlowEnd.Equal(time.Unix(exportUnix, 0)) {
		t.Errorf("wrapped end = %v", got[1].FlowEnd)
	}
	line := string(got[0].AppendCSV(nil))
	want := time.Unix(exportUnix, 0).Format(models.TimeLayout) + ",10.0.0.1,1,1.1.1.1,2,TCP,10,1,,,,," +
		time.UnixMilli(exportUnix*1000-600).Format(models.DeviceTimeLayout) + "," +
		time.UnixMilli(exportUnix*1000-100).Format(models.DeviceTimeLayout) + ",,,"
	if line != want {
		t.Errorf("got  %s\nwant %s", line, want)
	}
}

func TestDeviceTimesIPFIX(t *testing.T) {
	d, s := newTestDecoder()
	absolute := append(append([]field(nil), layoutA...), field{152, 8}, field{153, 8})
	delta := append(append([]field(nil), layoutA...), field{158, 4}, field{159, 4})
	ntp := append(append([]field(nil), layoutA...), field{156, 8}, field{151, 4})
	d.handle(pkt("192.0.2.1:4739", ipfixMessage(1, set(2, append(append(template(300, absolute...), template(301, delta...)...), template(302, ntp...)...)))))

	a := recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 10, 1)
	a.u64(exportUnix*1000 - 5500)
	a.u64(exportUnix*1000 - 250)
	b := recordA("10.0.0.2", "1.1.1.1", 1, 2, 6, 10, 1)
	b.u32(3_000_000) // started 3 s before the export
	b.u32(500)
	c := recordA("10.0.0.3", "1.1.1.1", 1, 2, 6, 10, 1)
	c.u32(exportUnix + ntpEpochOffset - 7)
	c.u32(1 << 31) // half a second
	c.u32(1)       // flowEndSeconds = 1970: not plausible
	d.handle(pkt("192.0.2.1:4739", ipfixMessage(1, set(300, a), set(301, b), set(302, c))))

	got := s.all()
	if len(got) != 3 {
		t.Fatalf("got %d records", len(got))
	}
	checks := []struct {
		name      string
		got, want time.Time
	}{
		{"absolute start", got[0].FlowStart, time.UnixMilli(exportUnix*1000 - 5500)},
		{"absolute end", got[0].FlowEnd, time.UnixMilli(exportUnix*1000 - 250)},
		{"delta start", got[1].FlowStart, time.Unix(exportUnix-3, 0)},
		{"delta end", got[1].FlowEnd, time.UnixMicro(exportUnix*1_000_000 - 500)},
		{"ntp start", got[2].FlowStart, time.Unix(exportUnix-7, 500_000_000)},
	}
	for _, c := range checks {
		if !c.got.Equal(c.want) {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if !got[2].FlowEnd.IsZero() {
		t.Errorf("end = %v, want none", got[2].FlowEnd)
	}
}

func TestDeviceTimesV5(t *testing.T) {
	d, s := newTestDecoder()
	var b buf
	b.u16(5)
	b.u16(1)
	b.u32(1000)       // uptime
	b.u32(exportUnix) // seconds
	b.u32(0)          // nanoseconds
	b.u32(1)
	b.u8(0)
	b.u8(0)
	b.u16(0)
	b.ip("10.1.1.1")
	b.ip("8.8.4.4")
	b.ip("0.0.0.0")
	b.u16(1)
	b.u16(2)
	b.u32(4)
	b.u32(4096)
	b.u32(200) // first
	b.u32(700) // last
	b.u16(5353)
	b.u16(853)
	b.u8(0)
	b.u8(0)
	b.u8(6)
	b.u8(0)
	b.u16(0)
	b.u16(0)
	b.u8(0)
	b.u8(0)
	b.u16(0)
	d.handle(pkt("192.0.2.9:2055", b))
	got := s.all()
	if len(got) != 1 || !got[0].FlowStart.Equal(time.UnixMilli(exportUnix*1000-800)) ||
		!got[0].FlowEnd.Equal(time.UnixMilli(exportUnix*1000-300)) {
		t.Fatalf("got %+v", got)
	}
}

// layoutPBA is a CGNAT port block allocation record (Juniper, Cisco CGN,
// A10 style): inside address, public address, event, port range, time.
var layoutPBA = []field{{8, 4}, {225, 4}, {230, 1}, {361, 2}, {362, 2}, {323, 8}}

func recordPBA(inside, public string, event uint8, lo, hi uint16, ms uint64) buf {
	var b buf
	b.ip(inside)
	b.ip(public)
	b.u8(event)
	b.u16(lo)
	b.u16(hi)
	b.u64(ms)
	return b
}

func TestCGNATPortBlockAllocation(t *testing.T) {
	d, s := newTestDecoder()
	d.handle(pkt("192.0.2.1:4739", ipfixMessage(7, set(2, template(400, layoutPBA...)))))
	alloc := recordPBA("100.64.1.10", "203.0.113.10", 16, 1024, 1535, exportUnix*1000-60_000)
	dealloc := recordPBA("100.64.1.10", "203.0.113.10", 17, 1024, 1535, exportUnix*1000-1_000)
	d.handle(pkt("192.0.2.1:4739", ipfixMessage(7, set(400, append(alloc, dealloc...)))))

	got := s.all()
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2 (port blocks have no destination)", len(got))
	}
	prefix := time.Unix(exportUnix, 0).Format(models.TimeLayout) + ",100.64.1.10,0,,,0,0,0,203.0.113.10,,,,"
	allocAt := time.UnixMilli(exportUnix*1000 - 60_000).Format(models.DeviceTimeLayout)
	deallocAt := time.UnixMilli(exportUnix*1000 - 1_000).Format(models.DeviceTimeLayout)
	for i, want := range []string{
		prefix + allocAt + ",,alloc,1024,1535",
		prefix + "," + deallocAt + ",dealloc,1024,1535",
	} {
		if line := string(got[i].AppendCSV(nil)); line != want {
			t.Errorf("record %d:\ngot  %s\nwant %s", i, line, want)
		}
	}
}

func TestPortRange(t *testing.T) {
	cases := []struct {
		name   string
		b      flowBuilder
		lo, hi uint16
	}{
		{"start and end", flowBuilder{portStart: 2048, portEnd: 4095, hasPortStart: true, hasPortEnd: true}, 2048, 4095},
		{"start and count", flowBuilder{portStart: 2048, ports: 512, hasPortStart: true}, 2048, 2559},
		{"count past the end", flowBuilder{portStart: 65500, ports: 512, hasPortStart: true}, 65500, 65535},
		{"start only", flowBuilder{portStart: 2048, hasPortStart: true}, 2048, 2048},
		{"end before start", flowBuilder{portStart: 2048, portEnd: 10, hasPortStart: true, hasPortEnd: true}, 2048, 2048},
		{"end only", flowBuilder{portEnd: 4095, hasPortEnd: true}, 0, 0},
		{"zeros", flowBuilder{hasPortStart: true, hasPortEnd: true}, 0, 0},
	}
	for _, c := range cases {
		if lo, hi := c.b.portRange(); lo != c.lo || hi != c.hi {
			t.Errorf("%s: got %d-%d, want %d-%d", c.name, lo, hi, c.lo, c.hi)
		}
	}
}

func TestEventName(t *testing.T) {
	cases := []struct {
		nat, fw uint8
		want    string
	}{
		{0, 0, ""},
		{4, 0, models.EventCreate},
		{5, 0, models.EventDelete},
		{16, 0, models.EventAlloc},
		{17, 0, models.EventDealloc},
		{14, 0, models.EventBind},
		{12, 0, models.EventExhausted},
		{99, 0, "nat:99"},
		{0, 3, models.EventDenied},
		{0, 9, "fw:9"},
		{5, 1, models.EventDelete}, // natEvent wins
	}
	for _, c := range cases {
		if got := eventName(c.nat, c.fw); got != c.want {
			t.Errorf("eventName(%d, %d) = %q, want %q", c.nat, c.fw, got, c.want)
		}
	}
}

// NAT bindings without a destination are logged; records with neither a
// destination nor a translation are not.
func TestRecordsWithoutDestination(t *testing.T) {
	d, s := newTestDecoder()
	layout := []field{{8, 4}, {12, 4}, {225, 4}, {230, 1}}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))
	rec := func(src, dst, nat string, event uint8) buf {
		var b buf
		b.ip(src)
		b.ip(dst)
		b.ip(nat)
		b.u8(event)
		return b
	}
	var records buf
	records = append(records, rec("100.64.0.5", "0.0.0.0", "203.0.113.9", 14)...) // address binding: kept
	records = append(records, rec("100.64.0.6", "0.0.0.0", "203.0.113.9", 0)...)  // translation only: kept
	records = append(records, rec("100.64.0.7", "0.0.0.0", "0.0.0.0", 0)...)      // nothing: dropped
	records = append(records, rec("100.64.0.8", "0.0.0.0", "100.64.0.8", 0)...)   // no translation: dropped
	records = append(records, rec("0.0.0.0", "0.0.0.0", "203.0.113.9", 14)...)    // no source: dropped
	d.handle(pkt("192.0.2.1:5000", append(v9Header(5, 0), set(256, records)...)))

	got := s.all()
	if len(got) != 2 {
		t.Fatalf("got %d records: %+v", len(got), got)
	}
	if got[0].SrcIP.String() != "100.64.0.5" || got[0].DstIP.IsValid() || got[0].NatEvent != models.EventBind ||
		got[0].NatSrcIP.String() != "203.0.113.9" {
		t.Errorf("binding: %+v", got[0])
	}
	if got[1].SrcIP.String() != "100.64.0.6" || got[1].NatEvent != "" {
		t.Errorf("translation: %+v", got[1])
	}
	want := time.Unix(exportUnix, 0).Format(models.TimeLayout) + ",100.64.0.5,0,,,0,0,0,203.0.113.9,,,,,,bind,,"
	if line := string(got[0].AppendCSV(nil)); line != want {
		t.Errorf("got  %s\nwant %s", line, want)
	}
}

// Firewall events alone do not keep a record without counters: an ASA
// reports every flow twice (created and torn down) and only the teardown
// carries counters.
func TestFirewallEventWithoutCounters(t *testing.T) {
	d, s := newTestDecoder()
	layout := []field{{8, 4}, {12, 4}, {233, 1}, {1, 4}, {2, 4}}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))
	rec := func(event uint8, bytes, packets uint32) buf {
		var b buf
		b.ip("10.0.0.1")
		b.ip("1.1.1.1")
		b.u8(event)
		b.u32(bytes)
		b.u32(packets)
		return b
	}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(2, 0), set(256, append(rec(1, 0, 0), rec(2, 500, 5)...))...)))
	if got := s.all(); len(got) != 1 || got[0].NatEvent != models.EventDelete || got[0].Bytes != 500 {
		t.Fatalf("got %+v", got)
	}
}

func TestShardByDomain(t *testing.T) {
	c := New(Options{Workers: 8}, func(models.FlowRecord) {})
	c.queues = make([]chan packet, 8)
	a := netip.MustParseAddr("192.0.2.1")
	used := map[int]bool{}
	for domain := uint32(0); domain < 64; domain++ {
		used[c.shard(a, domain)] = true
	}
	if len(used) < 4 {
		t.Fatalf("64 observation domains of one exporter use only %d of 8 workers", len(used))
	}
	if c.shard(a, 5) != c.shard(a, 5) {
		t.Fatal("shard is not stable")
	}
	if got := domainOf(v9Header(1, 77)); got != 77 {
		t.Errorf("v9 source ID = %d", got)
	}
	if got := domainOf(ipfixMessage(99)); got != 99 {
		t.Errorf("IPFIX domain = %d", got)
	}
	if got := domainOf([]byte{0, 5, 1, 2}); got != 0 {
		t.Errorf("v5 domain = %d", got)
	}
}
