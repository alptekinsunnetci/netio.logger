// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package collector receives NetFlow v5, NetFlow v9 and IPFIX packets over
// UDP and turns them into flow records.
package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/metrics"
	"github.com/alptekinsunnetci/netio.logger/internal/models"
	"github.com/tehmaze/netflow/ipfix"
	"github.com/tehmaze/netflow/netflow5"
	"github.com/tehmaze/netflow/netflow9"
)

const (
	queueSize       = 8192
	socketBuffer    = 8 << 20
	sessionIdleTime = 2 * time.Hour
	statsInterval   = time.Minute
	errLogInterval  = 10 * time.Second
)

// Information elements used (identical numbers in NetFlow v9 and IPFIX).
const (
	ieInBytes          = 1
	ieInPackets        = 2
	ieProtocol         = 4
	ieSrcPort          = 7
	ieSrcIPv4          = 8
	ieDstPort          = 11
	ieDstIPv4          = 12
	ieSrcIPv6          = 27
	ieDstIPv6          = 28
	ieOctetTotalCount  = 85
	iePacketTotalCount = 86

	// Bidirectional counters (Cisco ASA NSEL and other firewalls).
	ieInitiatorOctets  = 231
	ieResponderOctets  = 232
	ieInitiatorPackets = 298
	ieResponderPackets = 299

	// Post-NAT endpoints (RFC 5102 / IANA IPFIX registry).
	iePostNATSrcIPv4  = 225
	iePostNATDstIPv4  = 226
	iePostNAPTSrcPort = 227
	iePostNAPTDstPort = 228
	iePostNATSrcIPv6  = 281
	iePostNATDstIPv6  = 282

	// Cisco ASA NSEL (NetFlow v9 only; IPFIX element IDs stop at 32767).
	ieNSELXlateSrcIPv4 = 40001
	ieNSELXlateDstIPv4 = 40002
	ieNSELXlateSrcPort = 40003
	ieNSELXlateDstPort = 40004
)

type packet struct {
	data []byte
	from netip.AddrPort
	at   time.Time
	exp  *exporter // nil when the exporter table is full
}

// Options configures a Collector.
type Options struct {
	Port    int            // UDP port; 0 picks a free port
	Workers int            // decoder goroutines, at least 1
	Allowed []netip.Prefix // accepted exporters; empty accepts any
	LogIPv6 bool           // log IPv6 flows too (IPv4 flows are always logged)
}

// Collector listens for flow export packets. Packets are distributed to
// workers by exporter address, so every exporter's packets are decoded in
// order by the same worker, which owns that exporter's templates.
type Collector struct {
	port    int
	workers int
	allowed []netip.Prefix
	logIPv6 bool
	sink    func(models.FlowRecord)

	conn   *net.UDPConn
	queues []chan packet
	wg     sync.WaitGroup
	stop   chan struct{}

	flows, packets, errs atomic.Uint64 // since the last stats line

	totalPackets, totalFlows, totalErrs atomic.Uint64
	rejected, queueFull, untracked      atomic.Uint64

	expMu     sync.Mutex
	exporters map[netip.Addr]*exporter
	histMu    sync.Mutex
	history   []Sample
}

// New creates a collector. sink receives every accepted flow record and is
// called concurrently from the worker goroutines.
func New(opts Options, sink func(models.FlowRecord)) *Collector {
	return &Collector{
		port:      opts.Port,
		workers:   max(opts.Workers, 1),
		allowed:   opts.Allowed,
		logIPv6:   opts.LogIPv6,
		sink:      sink,
		stop:      make(chan struct{}),
		exporters: make(map[netip.Addr]*exporter),
	}
}

// Start opens the UDP socket and starts the workers.
func (c *Collector) Start() error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: c.port})
	if err != nil {
		return err
	}
	if err := conn.SetReadBuffer(socketBuffer); err != nil {
		log.Printf("Warning: cannot set UDP receive buffer: %v", err)
	}
	c.conn = conn
	c.port = conn.LocalAddr().(*net.UDPAddr).Port

	c.queues = make([]chan packet, c.workers)
	for i := range c.queues {
		c.queues[i] = make(chan packet, queueSize)
		c.wg.Add(1)
		go c.worker(c.queues[i])
	}
	go c.readLoop()
	go c.statsLoop()

	family := "IPv4 flows"
	if c.logIPv6 {
		family = "IPv4 and IPv6 flows"
	}
	log.Printf("Listening for NetFlow v5/v9 and IPFIX on udp/%d (%d workers, logging %s)",
		c.port, c.workers, family)
	if len(c.allowed) == 0 {
		log.Printf("Warning: accepting flows from any exporter; set ALLOWED_EXPORTERS to restrict")
	} else {
		log.Printf("Accepting flows from %v", c.allowed)
	}
	return nil
}

// Stop closes the socket and waits until every received packet has been
// decoded and handed to the sink.
func (c *Collector) Stop() {
	close(c.stop)
	if c.conn != nil {
		c.conn.Close()
	}
	c.wg.Wait()
}

func (c *Collector) isAllowed(a netip.Addr) bool {
	if len(c.allowed) == 0 {
		return true
	}
	for _, p := range c.allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (c *Collector) readLoop() {
	defer func() {
		for _, q := range c.queues {
			close(q)
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // e.g. ICMP port unreachable reported on Windows
		}
		now := time.Now()
		metrics.PacketsReceived.Inc()
		c.packets.Add(1)
		c.totalPackets.Add(1)
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		allowed := c.isAllowed(from.Addr())
		exp := c.exporterFor(from.Addr(), allowed, now)
		if exp != nil {
			exp.packets.Add(1)
			exp.lastSeen.Store(now.UnixNano())
		} else {
			c.untracked.Add(1)
		}
		if !allowed {
			metrics.PacketsDropped.WithLabelValues("not_allowed").Inc()
			c.rejected.Add(1)
			continue
		}
		p := packet{data: append([]byte(nil), buf[:n]...), from: from, at: now, exp: exp}
		select {
		case c.queues[c.shard(from.Addr())] <- p:
		default:
			metrics.PacketsDropped.WithLabelValues("queue_full").Inc()
			c.queueFull.Add(1)
		}
	}
}

func (c *Collector) shard(a netip.Addr) int {
	if len(c.queues) == 1 {
		return 0
	}
	h := fnv.New32a()
	b := a.As16()
	h.Write(b[:])
	return int(h.Sum32() % uint32(len(c.queues)))
}

func (c *Collector) statsLoop() {
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			p, f, e := c.packets.Swap(0), c.flows.Swap(0), c.errs.Swap(0)
			c.record(Sample{Time: time.Now(), Packets: p, Flows: f, Errors: e})
			if p > 0 || f > 0 || e > 0 {
				log.Printf("Last %s: %d packets, %d flows logged, %d decode errors", statsInterval, p, f, e)
			}
		}
	}
}

func (c *Collector) worker(q <-chan packet) {
	defer c.wg.Done()
	d := &decoder{c: c, sessions: make(map[sessionKey]*sessionEntry)}
	for p := range q {
		d.handle(p)
	}
}

// sessionKey identifies a template scope: the exporter address plus the
// NetFlow v9 source ID or IPFIX observation domain ID.
type sessionKey struct {
	addr    netip.Addr
	version uint16
	domain  uint32
}

type sessionEntry struct {
	s        *templateSession
	lastSeen time.Time
}

type decoder struct {
	c         *Collector
	sessions  map[sessionKey]*sessionEntry
	lastEvict time.Time
	lastErr   time.Time
	errCount  int
}

func (d *decoder) session(k sessionKey, now time.Time) *templateSession {
	if now.Sub(d.lastEvict) > 10*time.Minute {
		for key, e := range d.sessions {
			if now.Sub(e.lastSeen) > sessionIdleTime {
				delete(d.sessions, key)
			}
		}
		d.lastEvict = now
	}
	e, ok := d.sessions[k]
	if !ok {
		e = &sessionEntry{s: newTemplateSession()}
		d.sessions[k] = e
	}
	e.lastSeen = now
	return e.s
}

func (d *decoder) fail(p packet, err error) {
	metrics.DecodeErrors.Inc()
	d.c.errs.Add(1)
	d.c.totalErrs.Add(1)
	if p.exp != nil {
		p.exp.setError(p.at, err.Error())
	}
	d.errCount++
	if time.Since(d.lastErr) >= errLogInterval {
		log.Printf("Decode error from %s: %v (%d errors since last report)", p.from, err, d.errCount)
		d.lastErr = time.Now()
		d.errCount = 0
	}
}

func (d *decoder) handle(p packet) {
	// The netflow library can panic on malformed input; one bad packet must
	// not take the logger down.
	defer func() {
		if r := recover(); r != nil {
			d.fail(p, fmt.Errorf("panic while decoding: %v", r))
		}
	}()

	if len(p.data) < 2 {
		d.fail(p, io.ErrUnexpectedEOF)
		return
	}
	switch version := binary.BigEndian.Uint16(p.data); version {
	case 5:
		p.seen(seenV5)
		pk, err := netflow5.Read(bytes.NewReader(p.data))
		if err != nil {
			d.fail(p, err)
			return
		}
		d.handleV5(pk, p)
	case 9:
		p.seen(seenV9)
		if len(p.data) < 20 {
			d.fail(p, io.ErrUnexpectedEOF)
			return
		}
		key := sessionKey{p.from.Addr(), 9, binary.BigEndian.Uint32(p.data[16:20])}
		pk, err := netflow9.Read(bytes.NewReader(p.data), d.session(key, p.at), nil)
		// The library reports io.EOF when the header's record count exceeds
		// the flow sets actually present; the decoded sets are still valid.
		if err != nil && err != io.EOF {
			d.fail(p, err)
			return
		}
		if pk != nil {
			d.handleV9(pk, p)
		}
	case 10:
		p.seen(seenIPFIX)
		if len(p.data) < 16 {
			d.fail(p, io.ErrUnexpectedEOF)
			return
		}
		key := sessionKey{p.from.Addr(), 10, binary.BigEndian.Uint32(p.data[12:16])}
		msg, err := ipfix.Read(bytes.NewReader(p.data), d.session(key, p.at), nil)
		if err != nil && err != io.EOF {
			d.fail(p, err)
			return
		}
		if msg != nil {
			d.handleIPFIX(msg, p)
		}
	default:
		d.fail(p, fmt.Errorf("unsupported NetFlow version %d", version))
	}
}

func (p *packet) seen(version uint32) {
	if p.exp != nil {
		p.exp.versions.Or(version)
	}
}

// flowBuilder collects the fields of one data record.
type flowBuilder struct {
	r                        models.FlowRecord
	totalBytes, totalPackets uint64
	biBytes, biPackets       uint64 // initiator + responder

	natSrc, natDst               netip.Addr
	natSrcPort, natDstPort       uint16
	hasNatSrcPort, hasNatDstPort bool
}

func (b *flowBuilder) set(ie uint16, v []byte) {
	switch ie {
	case ieInBytes:
		b.r.Bytes = beUint(v)
	case ieInPackets:
		b.r.Packets = beUint(v)
	case ieOctetTotalCount:
		b.totalBytes = beUint(v)
	case iePacketTotalCount:
		b.totalPackets = beUint(v)
	case ieInitiatorOctets, ieResponderOctets:
		b.biBytes += beUint(v)
	case ieInitiatorPackets, ieResponderPackets:
		b.biPackets += beUint(v)
	case ieProtocol:
		if len(v) > 0 {
			b.r.Protocol = v[len(v)-1]
		}
	case ieSrcPort:
		b.r.SrcPort = uint16(beUint(v))
	case ieDstPort:
		b.r.DstPort = uint16(beUint(v))
	case ieSrcIPv4, ieSrcIPv6:
		setAddr(&b.r.SrcIP, v)
	case ieDstIPv4, ieDstIPv6:
		setAddr(&b.r.DstIP, v)
	case iePostNATSrcIPv4, iePostNATSrcIPv6, ieNSELXlateSrcIPv4:
		setAddr(&b.natSrc, v)
	case iePostNATDstIPv4, iePostNATDstIPv6, ieNSELXlateDstIPv4:
		setAddr(&b.natDst, v)
	case iePostNAPTSrcPort, ieNSELXlateSrcPort:
		b.natSrcPort, b.hasNatSrcPort = uint16(beUint(v)), true
	case iePostNAPTDstPort, ieNSELXlateDstPort:
		b.natDstPort, b.hasNatDstPort = uint16(beUint(v)), true
	}
}

// setAddr stores an address field. Templates that carry both the IPv4 and
// the IPv6 element fill the unused one with zeros, so an unspecified address
// never replaces one that is already set.
func setAddr(dst *netip.Addr, v []byte) {
	a, ok := addrFrom(v)
	if !ok || (a.IsUnspecified() && dst.IsValid()) {
		return
	}
	*dst = a
}

// emit validates the record and passes it to the sink.
func (d *decoder) emit(b *flowBuilder, p *packet) bool {
	r := &b.r
	if r.Bytes == 0 && r.Packets == 0 {
		r.Bytes, r.Packets = b.totalBytes, b.totalPackets
	}
	if r.Bytes == 0 && r.Packets == 0 {
		r.Bytes, r.Packets = b.biBytes, b.biPackets
	}
	if !loggable(r.SrcIP) || !loggable(r.DstIP) || r.SrcIP.Is4() != r.DstIP.Is4() {
		metrics.RecordsDropped.WithLabelValues("invalid_address").Inc()
		return false
	}
	if r.SrcIP.Is6() && !d.c.logIPv6 {
		metrics.RecordsDropped.WithLabelValues("ipv6_disabled").Inc()
		return false
	}
	r.NatSrcIP, r.NatSrcPort = natEndpoint(r.SrcIP, r.SrcPort, b.natSrc, b.natSrcPort, b.hasNatSrcPort)
	r.NatDstIP, r.NatDstPort = natEndpoint(r.DstIP, r.DstPort, b.natDst, b.natDstPort, b.hasNatDstPort)
	// Records without counters are dropped, except NAT events (Cisco IOS NAT
	// logging, ASA NSEL flow creation): they carry no counters, but the
	// translation is exactly what has to be logged.
	if r.Bytes == 0 && r.Packets == 0 && !r.NatSrcIP.IsValid() && !r.NatDstIP.IsValid() {
		metrics.RecordsDropped.WithLabelValues("empty_flow").Inc()
		return false
	}
	r.Time = p.at
	d.c.sink(*r)
	metrics.FlowsLogged.Inc()
	d.c.flows.Add(1)
	d.c.totalFlows.Add(1)
	if p.exp != nil {
		p.exp.flows.Add(1)
	}
	return true
}

// natEndpoint returns the translated endpoint of one side of a flow, or an
// invalid address if the exporter reported no translation for it. Exporters
// often send the post-NAT elements for every flow, as zeros or as a copy of
// the original endpoint when nothing was translated; those are not logged.
// A port of zero counts as not reported.
func natEndpoint(pre netip.Addr, prePort uint16, post netip.Addr, postPort uint16, hasPort bool) (netip.Addr, int32) {
	hasPort = hasPort && postPort != 0
	if !post.IsValid() || post.IsUnspecified() {
		if !hasPort || postPort == prePort {
			return netip.Addr{}, models.NoPort
		}
		post = pre // only the port was translated
	}
	if !loggable(post) {
		return netip.Addr{}, models.NoPort
	}
	if !hasPort {
		if post == pre {
			return netip.Addr{}, models.NoPort
		}
		return post, models.NoPort
	}
	if post == pre && postPort == prePort {
		return netip.Addr{}, models.NoPort
	}
	return post, int32(postPort)
}

func (d *decoder) handleV5(pk *netflow5.Packet, p packet) {
	for _, fr := range pk.Records {
		b := flowBuilder{r: models.FlowRecord{
			SrcPort:  fr.SrcPort,
			DstPort:  fr.DstPort,
			Protocol: fr.Protocol,
			Bytes:    uint64(fr.Bytes),
			Packets:  uint64(fr.Packets),
		}}
		setAddr(&b.r.SrcIP, fr.SrcAddr.To4())
		setAddr(&b.r.DstIP, fr.DstAddr.To4())
		d.emit(&b, &p)
	}
}

func (d *decoder) handleV9(pk *netflow9.Packet, p packet) {
	for _, ds := range pk.DataFlowSets {
		for _, dr := range ds.Records {
			var b flowBuilder
			for i := range dr.Fields {
				f := &dr.Fields[i]
				b.set(f.Type, f.Bytes)
			}
			d.emit(&b, &p)
		}
	}
}

func (d *decoder) handleIPFIX(m *ipfix.Message, p packet) {
	for _, ds := range m.DataSets {
		for _, dr := range ds.Records {
			var b flowBuilder
			for i := range dr.Fields {
				f := &dr.Fields[i]
				// Enterprise-specific elements reuse the IANA numbers with a
				// different meaning; skip them.
				if f.Translated == nil || f.Translated.EnterpriseNumber != 0 {
					continue
				}
				b.set(f.Translated.InformationElementID, f.Bytes)
			}
			d.emit(&b, &p)
		}
	}
}

// beUint decodes a big-endian unsigned integer of up to 8 bytes (reduced-size
// encoding is allowed by RFC 7011).
func beUint(b []byte) uint64 {
	if len(b) > 8 {
		b = b[len(b)-8:]
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}

// addrFrom decodes a 4-byte IPv4 or a 16-byte IPv6 address. IPv4-mapped
// addresses (::ffff:a.b.c.d) and the deprecated IPv4-compatible form
// (::a.b.c.d, with a non-zero first octet so that ::1 stays IPv6) are
// returned as IPv4.
func addrFrom(v []byte) (netip.Addr, bool) {
	switch len(v) {
	case 4:
		return netip.AddrFrom4([4]byte(v)), true
	case 16:
		a := netip.AddrFrom16([16]byte(v))
		if a.Is4In6() {
			return a.Unmap(), true
		}
		var zero [12]byte
		if bytes.Equal(v[:12], zero[:]) && v[12] != 0 {
			return netip.AddrFrom4([4]byte(v[12:])), true
		}
		return a, true
	}
	return netip.Addr{}, false
}

// loggable rejects missing, unspecified and multicast addresses, and for
// IPv4 also the reserved class E range and the broadcast address.
func loggable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if a.Is4() {
		return a.As4()[0] < 224
	}
	return true
}
