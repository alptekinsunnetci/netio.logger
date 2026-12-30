// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package dhcp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxSyslogMessage = 16 << 10
	maxTCPConns      = 64
	tcpIdleTimeout   = 10 * time.Minute
	maxSources       = 256
	keepUnparsed     = 10
)

// Receiver accepts syslog messages over UDP and TCP (RFC 3164, RFC 5424;
// TCP with octet counting or one message per line) and hands the lease
// events to Handle.
type Receiver struct {
	Port    int
	Allowed []netip.Prefix // empty: any sender
	Handle  func(Record)
	Now     func() time.Time

	udp   *net.UDPConn
	tcp   net.Listener
	wg    sync.WaitGroup
	conns atomic.Int32

	mu       sync.Mutex
	open     map[net.Conn]struct{}
	sources  map[netip.Addr]*SourceStats
	unparsed []Unparsed

	received, events, ignored, rejected atomic.Uint64
	closed                              atomic.Bool
}

// SourceStats describes one sender.
type SourceStats struct {
	Addr     string    `json:"addr"`
	Format   string    `json:"format,omitempty"` // server software of its last lease event
	LastSeen time.Time `json:"last_seen"`
	LastBind time.Time `json:"last_event,omitzero"`
	Messages uint64    `json:"messages"`
	Events   uint64    `json:"events"`
}

// Unparsed is a recent message that held no lease event, to help with the
// set-up of a server whose format is not recognised.
type Unparsed struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

// Stats is shown on the status page.
type Stats struct {
	Port     int           `json:"port"`
	Received uint64        `json:"received"`
	Events   uint64        `json:"events"`
	Ignored  uint64        `json:"ignored"`  // messages without a lease event
	Rejected uint64        `json:"rejected"` // from senders not allowed
	Sources  []SourceStats `json:"sources"`
	Unparsed []Unparsed    `json:"unparsed"`
}

func (rc *Receiver) now() time.Time {
	if rc.Now != nil {
		return rc.Now()
	}
	return time.Now()
}

// Start listens on the UDP and TCP port.
func (rc *Receiver) Start() error {
	addr := ":" + strconv.Itoa(rc.Port)
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	if rc.udp, err = net.ListenUDP("udp", ua); err != nil {
		return fmt.Errorf("syslog udp/%d: %w", rc.Port, err)
	}
	if rc.tcp, err = net.Listen("tcp", addr); err != nil {
		rc.udp.Close()
		return fmt.Errorf("syslog tcp/%d: %w", rc.Port, err)
	}
	rc.mu.Lock()
	rc.open = map[net.Conn]struct{}{}
	rc.sources = map[netip.Addr]*SourceStats{}
	rc.mu.Unlock()
	rc.wg.Add(2)
	go rc.serveUDP()
	go rc.serveTCP()
	log.Printf("DHCP syslog receiver listening on udp/%d and tcp/%d", rc.Port, rc.Port)
	return nil
}

// Addr returns the bound UDP and TCP addresses (tests use port 0).
func (rc *Receiver) Addr() (udp, tcp net.Addr) { return rc.udp.LocalAddr(), rc.tcp.Addr() }

// Stop closes the listeners and connections and waits for them.
func (rc *Receiver) Stop() {
	if rc.closed.Swap(true) {
		return
	}
	rc.udp.Close()
	rc.tcp.Close()
	rc.mu.Lock()
	for c := range rc.open {
		c.Close()
	}
	rc.mu.Unlock()
	rc.wg.Wait()
}

func (rc *Receiver) allowed(a netip.Addr) bool {
	if len(rc.Allowed) == 0 {
		return true
	}
	for _, p := range rc.Allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (rc *Receiver) serveUDP() {
	defer rc.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := rc.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if rc.closed.Load() {
				return
			}
			log.Printf("DHCP syslog: udp read: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		a := from.Addr().Unmap()
		if !rc.allowed(a) {
			rc.rejected.Add(1)
			continue
		}
		rc.message(a, buf[:min(n, maxSyslogMessage)])
	}
}

func (rc *Receiver) serveTCP() {
	defer rc.wg.Done()
	for {
		c, err := rc.tcp.Accept()
		if err != nil {
			if rc.closed.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("DHCP syslog: tcp accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		a := ap.Addr().Unmap()
		if !rc.allowed(a) || rc.conns.Load() >= maxTCPConns {
			rc.rejected.Add(1)
			c.Close()
			continue
		}
		rc.mu.Lock()
		if rc.closed.Load() {
			rc.mu.Unlock()
			c.Close()
			return
		}
		rc.open[c] = struct{}{}
		rc.mu.Unlock()
		rc.conns.Add(1)
		rc.wg.Add(1)
		go func() {
			defer func() {
				rc.mu.Lock()
				delete(rc.open, c)
				rc.mu.Unlock()
				c.Close()
				rc.conns.Add(-1)
				rc.wg.Done()
			}()
			rc.readTCP(c, a)
		}()
	}
}

// readTCP reads messages framed by octet counting ("LEN SP MSG") or by line
// breaks (RFC 6587), whichever each message uses.
func (rc *Receiver) readTCP(c net.Conn, from netip.Addr) {
	r := bufio.NewReaderSize(c, 64<<10)
	for {
		c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		first, err := r.Peek(1)
		if err != nil {
			return
		}
		var msg []byte
		if first[0] >= '1' && first[0] <= '9' {
			lenText, err := r.ReadString(' ')
			if err != nil {
				return
			}
			n, err := strconv.Atoi(strings.TrimSpace(lenText))
			switch {
			case err != nil:
				// A line that starts with a digit, not a frame length.
				rest, _ := r.ReadString('\n')
				msg = []byte(lenText + rest)
			case n <= 0 || n > maxSyslogMessage:
				return // not a frame we can follow
			default:
				msg = make([]byte, n)
				if _, err := io.ReadFull(r, msg); err != nil {
					return
				}
			}
		} else {
			line, err := r.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) {
				// Over-long line: keep the start, drop the rest.
				msg = slices.Clone(line)
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = r.ReadSlice('\n')
				}
			} else {
				msg = slices.Clone(line)
			}
			if err != nil && len(msg) == 0 {
				return
			}
			if len(msg) > maxSyslogMessage {
				msg = msg[:maxSyslogMessage]
			}
		}
		rc.message(from, msg)
	}
}

func (rc *Receiver) message(from netip.Addr, raw []byte) {
	now := rc.now()
	rc.received.Add(1)
	line := StripPriority(string(raw))
	if strings.TrimSpace(line) == "" {
		return
	}
	r, format, ok := Parse(line)

	rc.mu.Lock()
	st := rc.sources[from]
	if st == nil && len(rc.sources) < maxSources {
		st = &SourceStats{Addr: from.String()}
		rc.sources[from] = st
	}
	if st != nil {
		st.Messages++
		st.LastSeen = now
		if ok {
			st.Events++
			st.LastBind = now
			st.Format = format
		}
	}
	if !ok {
		rc.unparsed = append(rc.unparsed, Unparsed{Time: now, Source: from.String(), Message: Clean(line, 300)})
		if len(rc.unparsed) > keepUnparsed {
			rc.unparsed = rc.unparsed[len(rc.unparsed)-keepUnparsed:]
		}
	}
	rc.mu.Unlock()

	if !ok {
		rc.ignored.Add(1)
		return
	}
	rc.events.Add(1)
	r.Time, r.Source, r.Message = now, from, Clean(line, maxMessage)
	if rc.Handle != nil {
		rc.Handle(r)
	}
}

// Stats returns the counters, the senders (most recent first) and the last
// messages that held no lease event.
func (rc *Receiver) Stats() Stats {
	st := Stats{
		Port: rc.Port, Received: rc.received.Load(), Events: rc.events.Load(),
		Ignored: rc.ignored.Load(), Rejected: rc.rejected.Load(),
		Sources: []SourceStats{}, Unparsed: []Unparsed{},
	}
	rc.mu.Lock()
	for _, s := range rc.sources {
		st.Sources = append(st.Sources, *s)
	}
	st.Unparsed = append(st.Unparsed, rc.unparsed...)
	rc.mu.Unlock()
	slices.SortFunc(st.Sources, func(a, b SourceStats) int { return b.LastSeen.Compare(a.LastSeen) })
	slices.Reverse(st.Unparsed)
	return st
}
