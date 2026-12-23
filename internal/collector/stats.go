// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxExporters bounds the per-exporter table, since UDP source
	// addresses can be spoofed. Further addresses are counted only in the
	// totals.
	maxExporters = 1024
	historySize  = 60 // one sample per statsInterval
)

// Version bits seen from an exporter.
const (
	seenV5 uint32 = 1 << iota
	seenV9
	seenIPFIX
)

// exporter holds the counters of one source address. The read loop creates
// it; decoder workers update it concurrently.
type exporter struct {
	addr      netip.Addr
	allowed   bool
	firstSeen time.Time

	lastSeen             atomic.Int64 // unix nanoseconds
	packets, flows, errs atomic.Uint64
	versions             atomic.Uint32
	lastErrAt            atomic.Int64
	lastErrMu            sync.Mutex
	lastErr              string
}

func (e *exporter) setError(at time.Time, msg string) {
	e.errs.Add(1)
	e.lastErrAt.Store(at.UnixNano())
	e.lastErrMu.Lock()
	e.lastErr = msg
	e.lastErrMu.Unlock()
}

// ExporterStats describes one device that sent packets.
type ExporterStats struct {
	Addr        string    `json:"addr"`
	Allowed     bool      `json:"allowed"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Packets     uint64    `json:"packets"`
	Flows       uint64    `json:"flows"`
	Errors      uint64    `json:"errors"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
	Versions    []string  `json:"versions"`
}

// Sample counts one statsInterval.
type Sample struct {
	Time    time.Time `json:"time"` // end of the interval
	Packets uint64    `json:"packets"`
	Flows   uint64    `json:"flows"`
	Errors  uint64    `json:"errors"`
}

// Stats is a snapshot of the collector's counters.
type Stats struct {
	Port      int             `json:"port"`
	Workers   int             `json:"workers"`
	LogIPv6   bool            `json:"log_ipv6"`
	Filtered  bool            `json:"filtered"` // an exporter allow list is set
	Interval  string          `json:"interval"` // length of a history sample
	Packets   uint64          `json:"packets"`  // since start
	Flows     uint64          `json:"flows"`
	Errors    uint64          `json:"errors"`
	Rejected  uint64          `json:"rejected"`   // packets from exporters not allowed
	QueueFull uint64          `json:"queue_full"` // packets dropped because a worker was busy
	History   []Sample        `json:"history"`    // oldest first
	Exporters []ExporterStats `json:"exporters"`
	Untracked uint64          `json:"untracked"` // packets from addresses beyond the table limit
}

// exporterFor returns the counters of addr, creating them on first sight;
// nil when the table is full.
func (c *Collector) exporterFor(addr netip.Addr, allowed bool, now time.Time) *exporter {
	c.expMu.Lock()
	defer c.expMu.Unlock()
	e, ok := c.exporters[addr]
	if !ok {
		// Rejected addresses may use only half of the table, so that
		// spoofed packets cannot crowd out the real exporters.
		if len(c.exporters) >= maxExporters || (!allowed && len(c.exporters) >= maxExporters/2) {
			return nil
		}
		e = &exporter{addr: addr, allowed: allowed, firstSeen: now}
		c.exporters[addr] = e
	}
	return e
}

// record appends a finished interval to the history.
func (c *Collector) record(s Sample) {
	c.histMu.Lock()
	defer c.histMu.Unlock()
	if len(c.history) == historySize {
		copy(c.history, c.history[1:])
		c.history = c.history[:historySize-1]
	}
	c.history = append(c.history, s)
}

// Stats returns a snapshot of the counters. Exporters are listed by most
// recent activity.
func (c *Collector) Stats() Stats {
	s := Stats{
		Port:      c.port,
		Workers:   c.workers,
		LogIPv6:   c.logIPv6,
		Filtered:  len(c.allowed) > 0,
		Interval:  statsInterval.String(),
		Packets:   c.totalPackets.Load(),
		Flows:     c.totalFlows.Load(),
		Errors:    c.totalErrs.Load(),
		Rejected:  c.rejected.Load(),
		QueueFull: c.queueFull.Load(),
		Untracked: c.untracked.Load(),
	}
	c.histMu.Lock()
	s.History = append([]Sample(nil), c.history...)
	c.histMu.Unlock()

	c.expMu.Lock()
	exps := make([]*exporter, 0, len(c.exporters))
	for _, e := range c.exporters {
		exps = append(exps, e)
	}
	c.expMu.Unlock()

	s.Exporters = make([]ExporterStats, 0, len(exps))
	for _, e := range exps {
		es := ExporterStats{
			Addr:      e.addr.String(),
			Allowed:   e.allowed,
			FirstSeen: e.firstSeen,
			LastSeen:  time.Unix(0, e.lastSeen.Load()),
			Packets:   e.packets.Load(),
			Flows:     e.flows.Load(),
			Errors:    e.errs.Load(),
			Versions:  []string{},
		}
		if at := e.lastErrAt.Load(); at != 0 {
			es.LastErrorAt = time.Unix(0, at)
			e.lastErrMu.Lock()
			es.LastError = e.lastErr
			e.lastErrMu.Unlock()
		}
		v := e.versions.Load()
		for _, bit := range []struct {
			mask uint32
			name string
		}{{seenV5, "v5"}, {seenV9, "v9"}, {seenIPFIX, "IPFIX"}} {
			if v&bit.mask != 0 {
				es.Versions = append(es.Versions, bit.name)
			}
		}
		s.Exporters = append(s.Exporters, es)
	}
	sort.Slice(s.Exporters, func(i, j int) bool {
		a, b := s.Exporters[i], s.Exporters[j]
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.Addr < b.Addr
	})
	return s
}
