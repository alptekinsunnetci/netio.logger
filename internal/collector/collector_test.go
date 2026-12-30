// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

type sink struct {
	mu   sync.Mutex
	recs []models.FlowRecord
}

func (s *sink) add(r models.FlowRecord) { s.mu.Lock(); s.recs = append(s.recs, r); s.mu.Unlock() }
func (s *sink) all() []models.FlowRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]models.FlowRecord(nil), s.recs...)
}

func newTestDecoder() (*decoder, *sink) {
	return newTestDecoderWith(Options{LogIPv6: true})
}

func newTestDecoderWith(opts Options) (*decoder, *sink) {
	s := &sink{}
	c := New(opts, s.add)
	return &decoder{c: c, sessions: make(map[sessionKey]*sessionEntry)}, s
}

func pkt(from string, data []byte) packet {
	return packet{data: data, from: netip.MustParseAddrPort(from), at: time.Unix(1767261600, 0)}
}

type field struct{ ie, length uint16 }

// buf is a tiny big-endian builder.
type buf []byte

func (b *buf) u8(v uint8)   { *b = append(*b, v) }
func (b *buf) u16(v uint16) { *b = binary.BigEndian.AppendUint16(*b, v) }
func (b *buf) u32(v uint32) { *b = binary.BigEndian.AppendUint32(*b, v) }
func (b *buf) ip(s string)  { a := netip.MustParseAddr(s).As4(); *b = append(*b, a[:]...) }
func (b *buf) ip6(s string) { a := netip.MustParseAddr(s).As16(); *b = append(*b, a[:]...) }

func v9Header(count uint16, sourceID uint32) buf {
	var b buf
	b.u16(9)
	b.u16(count)
	b.u32(1000)
	b.u32(1767261600)
	b.u32(1)
	b.u32(sourceID)
	return b
}

func set(id uint16, body buf) buf {
	pad := (4 - (len(body)+4)%4) % 4
	var b buf
	b.u16(id)
	b.u16(uint16(4 + len(body) + pad))
	b = append(b, body...)
	return append(b, make([]byte, pad)...)
}

func template(id uint16, fields ...field) buf {
	var b buf
	b.u16(id)
	b.u16(uint16(len(fields)))
	for _, f := range fields {
		b.u16(f.ie)
		b.u16(f.length)
	}
	return b
}

// layoutA: src, dst, sport, dport, proto, bytes, packets
var layoutA = []field{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 4}, {2, 4}}

// layoutB: bytes, packets, src, dst (no ports)
var layoutB = []field{{1, 4}, {2, 4}, {8, 4}, {12, 4}}

func recordA(src, dst string, sport, dport uint16, proto uint8, bytes, packets uint32) buf {
	var b buf
	b.ip(src)
	b.ip(dst)
	b.u16(sport)
	b.u16(dport)
	b.u8(proto)
	b.u32(bytes)
	b.u32(packets)
	return b
}

func TestNetFlowV9MultipleTemplatesInOneSet(t *testing.T) {
	d, s := newTestDecoder()

	// Two templates in one template flow set. The netflow library registers
	// both through the same loop variable; template 256 must still keep
	// layout A.
	tpl := append(template(256, layoutA...), template(257, layoutB...)...)
	p1 := append(v9Header(2, 7), set(0, tpl)...)
	d.handle(pkt("192.0.2.1:5000", p1))

	p2 := append(v9Header(1, 7), set(256, recordA("10.0.0.5", "8.8.8.8", 40000, 53, 17, 120, 2))...)
	d.handle(pkt("192.0.2.1:5000", p2))

	got := s.all()
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	line := string(got[0].AppendCSV(nil))
	want := time.Unix(1767261600, 0).Format(models.TimeLayout) + ",10.0.0.5,40000,8.8.8.8,53,UDP,120,2,,,,,,,,,"
	if line != want {
		t.Fatalf("got  %s\nwant %s", line, want)
	}
}

func TestTemplatesAreScopedPerExporter(t *testing.T) {
	d, s := newTestDecoder()
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layoutA...))...)))
	d.handle(pkt("192.0.2.2:5000", append(v9Header(1, 0), set(0, template(256, layoutB...))...)))

	var recB buf
	recB.u32(999)
	recB.u32(9)
	recB.ip("172.16.0.1")
	recB.ip("9.9.9.9")
	d.handle(pkt("192.0.2.2:5000", append(v9Header(1, 0), set(256, recB)...)))
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 50, 1))...)))

	got := s.all()
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2", len(got))
	}
	if got[0].SrcIP.String() != "172.16.0.1" || got[0].Bytes != 999 {
		t.Errorf("exporter 2 record decoded with the wrong template: %+v", got[0])
	}
	if got[1].SrcIP.String() != "10.0.0.1" || got[1].DstPort != 2 {
		t.Errorf("exporter 1 record decoded with the wrong template: %+v", got[1])
	}
}

func ipfixMessage(domain uint32, sets ...buf) buf {
	var body buf
	for _, s := range sets {
		body = append(body, s...)
	}
	var b buf
	b.u16(10)
	b.u16(uint16(16 + len(body)))
	b.u32(1767261600)
	b.u32(1)
	b.u32(domain)
	return append(b, body...)
}

func TestIPFIXTemplateInEarlierPacket(t *testing.T) {
	d, s := newTestDecoder()

	// Template with an enterprise-specific element whose number (1) collides
	// with octetDeltaCount; it must be ignored.
	var tpl buf
	tpl.u16(300)
	tpl.u16(uint16(len(layoutA) + 1))
	for _, f := range layoutA {
		tpl.u16(f.ie)
		tpl.u16(f.length)
	}
	tpl.u16(1 | 0x8000)
	tpl.u16(4)
	tpl.u32(9) // Cisco
	d.handle(pkt("[2001:db8::1]:4739", ipfixMessage(1, set(2, tpl))))

	rec := recordA("100.64.1.2", "93.184.216.34", 51000, 443, 6, 1500, 3)
	rec.u32(0xffffffff) // enterprise field value
	d.handle(pkt("[2001:db8::1]:4739", ipfixMessage(1, set(300, rec))))

	got := s.all()
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1 (IPFIX templates must persist across packets)", len(got))
	}
	r := got[0]
	if r.SrcIP.String() != "100.64.1.2" || r.DstPort != 443 || r.Protocol != 6 || r.Bytes != 1500 || r.Packets != 3 {
		t.Fatalf("unexpected record %+v", r)
	}
}

func TestIPFIXTemplateWithdrawalDoesNotHang(t *testing.T) {
	d, s := newTestDecoder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.handle(pkt("192.0.2.1:4739", ipfixMessage(1, set(2, template(300)))))
		d.handle(pkt("192.0.2.1:4739", ipfixMessage(1, set(300, recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 1, 1)))))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("decoder hangs on a template without fields")
	}
	if n := len(s.all()); n != 0 {
		t.Fatalf("got %d records from a withdrawn template", n)
	}
}

func TestNetFlowV5(t *testing.T) {
	d, s := newTestDecoder()
	var b buf
	b.u16(5)
	b.u16(1)
	b.u32(1000)
	b.u32(1767261600)
	b.u32(0)
	b.u32(1)
	b.u8(0)
	b.u8(0)
	b.u16(0)
	b.ip("10.1.1.1")
	b.ip("8.8.4.4")
	b.ip("0.0.0.0")
	b.u16(1)
	b.u16(2)
	b.u32(4)    // packets
	b.u32(4096) // bytes
	b.u32(0)
	b.u32(0)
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
	if len(got) != 1 || got[0].SrcIP.String() != "10.1.1.1" || got[0].DstPort != 853 || got[0].Bytes != 4096 || got[0].Packets != 4 {
		t.Fatalf("got %+v", got)
	}
}

func TestFiltering(t *testing.T) {
	d, s := newTestDecoder()
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layoutA...))...)))
	for _, r := range []buf{
		recordA("0.0.0.0", "1.1.1.1", 1, 2, 6, 10, 1),          // unspecified source
		recordA("10.0.0.1", "224.0.0.251", 1, 2, 17, 1, 1),     // multicast
		recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 0, 0),          // empty flow
		recordA("10.0.0.1", "1.1.1.1", 1, 2, 6, 0, 1),          // kept: packets only
		recordA("10.0.0.1", "255.255.255.255", 1, 2, 17, 1, 1), // broadcast
	} {
		d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, r)...)))
	}
	if got := s.all(); len(got) != 1 || got[0].Packets != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestAddrFrom(t *testing.T) {
	cases := map[string]struct {
		in   []byte
		want string
	}{
		"v4":         {[]byte{10, 0, 0, 1}, "10.0.0.1"},
		"mapped":     {append(make([]byte, 10), 0xff, 0xff, 10, 0, 0, 2), "10.0.0.2"},
		"compatible": {append(make([]byte, 12), 10, 0, 0, 3), "10.0.0.3"},
		"v6":         {netip.MustParseAddr("2001:db8::1").AsSlice(), "2001:db8::1"},
		"loopback":   {netip.MustParseAddr("::1").AsSlice(), "::1"},
		"zero v6":    {make([]byte, 16), "::"},
		"bad length": {[]byte{1, 2, 3}, ""},
	}
	for name, c := range cases {
		a, ok := addrFrom(c.in)
		if (c.want == "") == ok || (ok && a.String() != c.want) {
			t.Errorf("%s: got %v %v, want %q", name, a, ok, c.want)
		}
	}
}

func TestLoggable(t *testing.T) {
	for s, want := range map[string]bool{
		"10.0.0.1":        true,
		"0.0.0.0":         false,
		"224.0.0.1":       false,
		"240.0.0.1":       false,
		"255.255.255.255": false,
		"2001:db8::1":     true,
		"::":              false,
		"ff02::1":         false,
	} {
		if got := loggable(netip.MustParseAddr(s)); got != want {
			t.Errorf("loggable(%s) = %v, want %v", s, got, want)
		}
	}
	if loggable(netip.Addr{}) {
		t.Error("loggable(invalid)")
	}
}

// layoutV6: src6, dst6, sport, dport, proto, bytes, packets
var layoutV6 = []field{{27, 16}, {28, 16}, {7, 2}, {11, 2}, {4, 1}, {1, 4}, {2, 4}}

func recordV6(src, dst string, sport, dport uint16) buf {
	var b buf
	b.ip6(src)
	b.ip6(dst)
	b.u16(sport)
	b.u16(dport)
	b.u8(6)
	b.u32(800)
	b.u32(4)
	return b
}

func TestIPv6Flows(t *testing.T) {
	tpl := append(v9Header(1, 0), set(0, template(256, layoutV6...))...)
	data := append(v9Header(1, 0), set(256, recordV6("2001:db8:1::10", "2a00:1450::5", 50000, 443))...)

	d, s := newTestDecoder()
	d.handle(pkt("192.0.2.1:5000", tpl))
	d.handle(pkt("192.0.2.1:5000", data))
	got := s.all()
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	line := string(got[0].AppendCSV(nil))
	want := time.Unix(1767261600, 0).Format(models.TimeLayout) + ",2001:db8:1::10,50000,2a00:1450::5,443,TCP,800,4,,,,,,,,,"
	if line != want {
		t.Fatalf("got  %s\nwant %s", line, want)
	}

	d, s = newTestDecoderWith(Options{LogIPv6: false})
	d.handle(pkt("192.0.2.1:5000", tpl))
	d.handle(pkt("192.0.2.1:5000", data))
	if n := len(s.all()); n != 0 {
		t.Fatalf("IPv6 logging disabled, got %d records", n)
	}
}

// A template that carries both the IPv4 and the IPv6 address elements must
// keep whichever one is filled in.
func TestDualStackTemplate(t *testing.T) {
	d, s := newTestDecoder()
	layout := []field{{8, 4}, {27, 16}, {12, 4}, {28, 16}, {1, 4}, {2, 4}}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))

	var v4 buf
	v4.ip("10.0.0.1")
	v4.ip6("::")
	v4.ip("1.1.1.1")
	v4.ip6("::")
	v4.u32(10)
	v4.u32(1)
	var v6 buf
	v6.ip("0.0.0.0")
	v6.ip6("2001:db8::1")
	v6.ip("0.0.0.0")
	v6.ip6("2001:db8::2")
	v6.u32(10)
	v6.u32(1)
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, append(v4, v6...))...)))

	got := s.all()
	if len(got) != 2 || got[0].SrcIP.String() != "10.0.0.1" || got[0].DstIP.String() != "1.1.1.1" ||
		got[1].SrcIP.String() != "2001:db8::1" || got[1].DstIP.String() != "2001:db8::2" {
		t.Fatalf("got %+v", got)
	}
}

// layoutNAT: layout A followed by the post-NAT source and destination.
var layoutNAT = append(append([]field(nil), layoutA...), field{225, 4}, field{227, 2}, field{226, 4}, field{228, 2})

func recordNAT(natSrc string, natSport uint16, natDst string, natDport uint16) buf {
	b := recordA("192.168.1.10", "93.184.216.34", 51000, 443, 6, 1500, 3)
	b.ip(natSrc)
	b.u16(natSport)
	b.ip(natDst)
	b.u16(natDport)
	return b
}

func TestNATFields(t *testing.T) {
	prefix := time.Unix(1767261600, 0).Format(models.TimeLayout) + ",192.168.1.10,51000,93.184.216.34,443,TCP,1500,3,"
	cases := []struct {
		name string
		rec  buf
		want string
	}{
		{"source NAT", recordNAT("203.0.113.5", 40001, "93.184.216.34", 443), "203.0.113.5,40001,,"},
		{"no translation (zeros)", recordNAT("0.0.0.0", 0, "0.0.0.0", 0), ",,,"},
		{"no translation (copy)", recordNAT("192.168.1.10", 51000, "93.184.216.34", 443), ",,,"},
		{"destination NAT", recordNAT("0.0.0.0", 0, "10.0.0.80", 8443), ",,10.0.0.80,8443"},
		{"port only", recordNAT("0.0.0.0", 61000, "0.0.0.0", 0), "192.168.1.10,61000,,"},
		{"address only", recordNAT("203.0.113.5", 0, "0.0.0.0", 0), "203.0.113.5,,,"},
		{"multicast NAT address", recordNAT("239.1.1.1", 40001, "0.0.0.0", 0), ",,,"},
	}
	for _, c := range cases {
		d, s := newTestDecoder()
		d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layoutNAT...))...)))
		d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, c.rec)...)))
		got := s.all()
		if len(got) != 1 {
			t.Fatalf("%s: got %d records", c.name, len(got))
		}
		if line := string(got[0].AppendCSV(nil)); line != prefix+c.want+",,,,," {
			t.Errorf("%s:\ngot  %s\nwant %s", c.name, line, prefix+c.want+",,,,,")
		}
	}
}

// NAT events (Cisco IOS NAT logging, ASA flow creation) carry a translation
// but no counters; they must be logged. Flows with neither are dropped.
func TestNATEventWithoutCounters(t *testing.T) {
	d, s := newTestDecoder()
	layout := []field{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {225, 4}, {227, 2}}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))
	event := func(natSrc string, natPort uint16) buf {
		var b buf
		b.ip("192.168.1.10")
		b.ip("93.184.216.34")
		b.u16(51000)
		b.u16(443)
		b.u8(6)
		b.ip(natSrc)
		b.u16(natPort)
		return b
	}
	records := append(event("203.0.113.5", 40001), event("0.0.0.0", 0)...)
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, records)...)))
	got := s.all()
	if len(got) != 1 || got[0].NatSrcIP.String() != "203.0.113.5" || got[0].Bytes != 0 {
		t.Fatalf("got %+v", got)
	}
}

// Firewalls such as the Cisco ASA report bidirectional counters.
func TestInitiatorResponderCounters(t *testing.T) {
	d, s := newTestDecoder()
	layout := []field{{8, 4}, {12, 4}, {231, 8}, {232, 8}, {298, 8}, {299, 8}}
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))
	var b buf
	b.ip("10.0.0.1")
	b.ip("1.1.1.1")
	b = binary.BigEndian.AppendUint64(b, 1000)
	b = binary.BigEndian.AppendUint64(b, 5000)
	b = binary.BigEndian.AppendUint64(b, 4)
	b = binary.BigEndian.AppendUint64(b, 6)
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, b)...)))
	if got := s.all(); len(got) != 1 || got[0].Bytes != 6000 || got[0].Packets != 10 {
		t.Fatalf("got %+v", got)
	}
}

// Cisco ASA (NSEL) reports translations in NetFlow v9 vendor fields.
func TestNSELTranslation(t *testing.T) {
	d, s := newTestDecoder()
	layout := append(append([]field(nil), layoutA...), field{40001, 4}, field{40003, 2})
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(0, template(256, layout...))...)))
	rec := recordA("192.168.1.10", "93.184.216.34", 51000, 443, 6, 1500, 3)
	rec.ip("198.51.100.7")
	rec.u16(1024)
	d.handle(pkt("192.0.2.1:5000", append(v9Header(1, 0), set(256, rec)...)))
	got := s.all()
	if len(got) != 1 || got[0].NatSrcIP.String() != "198.51.100.7" || got[0].NatSrcPort != 1024 || got[0].NatDstIP.IsValid() {
		t.Fatalf("got %+v", got)
	}
}

func TestBeUint(t *testing.T) {
	if beUint([]byte{0x01, 0x02}) != 0x0102 || beUint(nil) != 0 ||
		beUint([]byte{9, 0, 0, 0, 0, 0, 0, 0, 0x2a}) != 0x2a {
		t.Fatal("beUint")
	}
}

// Random garbage must never crash or hang a worker.
func TestGarbageInput(t *testing.T) {
	d, _ := newTestDecoder()
	rng := rand.New(rand.NewSource(1))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20000; i++ {
			data := make([]byte, rng.Intn(300))
			rng.Read(data)
			if len(data) >= 2 {
				data[0], data[1] = 0, []byte{5, 9, 10}[i%3]
			}
			// Occasionally make it look like a template set to exercise
			// template parsing with random fields.
			if len(data) > 24 && i%2 == 0 {
				binary.BigEndian.PutUint16(data[20:], 0)
			}
			d.handle(pkt("192.0.2.1:1", data))
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("decoder hangs on garbage input")
	}
}

func TestCollectorUDPAndAllowList(t *testing.T) {
	s := &sink{}
	allowed := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()

	c := New(Options{Port: port, Workers: 2, Allowed: allowed}, s.add)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(append(v9Header(1, 0), set(0, template(256, layoutA...))...))
	time.Sleep(50 * time.Millisecond) // templates must arrive before data
	for i := 0; i < 10; i++ {
		conn.Write(append(v9Header(1, 0), set(256, recordA("10.0.0.1", "1.1.1.1", uint16(i), 2, 6, 10, 1))...))
	}
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for len(s.all()) < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c.Stop()
	if n := len(s.all()); n != 10 {
		t.Fatalf("got %d records, want 10", n)
	}
	st := c.Stats()
	if st.Port != port || st.Packets != 11 || st.Flows != 10 || st.Rejected != 0 || !st.Filtered || len(st.Exporters) != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if e := st.Exporters[0]; e.Addr != "127.0.0.1" || !e.Allowed || e.Packets != 11 || e.Flows != 10 ||
		e.Errors != 0 || fmt.Sprint(e.Versions) != "[v9]" || e.LastSeen.IsZero() {
		t.Fatalf("exporter stats: %+v", e)
	}

	// Packets from addresses outside the allow list are counted, not decoded.
	c2 := New(Options{Port: port, Allowed: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, s.add)
	if c2.isAllowed(netip.MustParseAddr("127.0.0.1")) || !c2.isAllowed(netip.MustParseAddr("192.0.2.77")) {
		t.Fatal("allow list")
	}
	if err := c2.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err = net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(append(v9Header(1, 0), set(0, template(256, layoutA...))...))
	conn.Close()
	deadline = time.Now().Add(5 * time.Second)
	for c2.Stats().Rejected == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c2.Stop()
	st = c2.Stats()
	if st.Rejected != 1 || len(st.Exporters) != 1 || st.Exporters[0].Allowed || len(st.Exporters[0].Versions) != 0 {
		t.Fatalf("rejected exporter: %+v", st)
	}
}

func TestStatsHistoryAndErrors(t *testing.T) {
	c := New(Options{}, func(models.FlowRecord) {})
	for i := 0; i < historySize+5; i++ {
		c.record(Sample{Flows: uint64(i)})
	}
	h := c.Stats().History
	if len(h) != historySize || h[0].Flows != 5 || h[len(h)-1].Flows != historySize+4 {
		t.Fatalf("history: len %d, first %d, last %d", len(h), h[0].Flows, h[len(h)-1].Flows)
	}

	d := &decoder{c: c, sessions: make(map[sessionKey]*sessionEntry)}
	exp := c.exporterFor(netip.MustParseAddr("192.0.2.9"), true, time.Now())
	d.handle(packet{data: []byte{0, 7, 1, 2}, from: netip.MustParseAddrPort("192.0.2.9:2055"), at: time.Now(), exp: exp})
	e := c.Stats().Exporters[0]
	if e.Errors != 1 || !strings.Contains(e.LastError, "unsupported NetFlow version 7") || c.Stats().Errors != 1 {
		t.Fatalf("decode error stats: %+v", e)
	}
}

func TestExporterTableLimit(t *testing.T) {
	c := New(Options{}, func(models.FlowRecord) {})
	now := time.Now()
	for i := 0; i < maxExporters/2; i++ {
		a := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		if c.exporterFor(a, false, now) == nil {
			t.Fatalf("rejected exporter %d not tracked", i)
		}
	}
	if c.exporterFor(netip.MustParseAddr("203.0.113.1"), false, now) != nil {
		t.Fatal("rejected exporters may fill only half of the table")
	}
	if c.exporterFor(netip.MustParseAddr("192.0.2.1"), true, now) == nil {
		t.Fatal("allowed exporter not tracked")
	}
}
