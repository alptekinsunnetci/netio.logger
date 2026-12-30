// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// NAT lookup ("who used this public address and port at that time?"), the
// question behind most information requests to an operator with CGNAT or
// any other source NAT. The answer comes from the records whose translated
// source is the address (and, if given, the port or a port block containing
// it): flows and NAT sessions whose interval covers the time, and port
// blocks allocated before and not released by then.

const (
	defaultLookback  = 24 * time.Hour
	maxLookback      = 7 * 24 * time.Hour
	lookAhead        = time.Hour // flows are exported when they end, often after the time asked about
	maxTolerance     = 5 * time.Minute
	nearWindow       = 5 * time.Minute // a record this close counts as a weak hint
	maxLookupMatches = 200_000
	maxEvidence      = 200
)

// natObservation is one matching record, reduced to what the lookup needs.
type natObservation struct {
	rec        viewer.FlowRecord
	inside     string
	kind       string // "session" or "block"
	start, end time.Time
	openStart  bool // a port block released in the window but allocated before it
	openEnd    bool // not ended as far as the window shows (create/alloc without delete/dealloc)
	covers     bool
	distance   time.Duration
	uncertain  bool // does not cover the time, but its start is unknown, so it might
}

type natEvidence struct {
	Record   viewer.FlowRecord `json:"record"`
	Kind     string            `json:"kind"` // session or block
	Start    string            `json:"start,omitempty"`
	End      string            `json:"end,omitempty"`
	Covers   bool              `json:"covers"`
	Distance float64           `json:"distance_sec"`
}

type natCandidate struct {
	InsideIP    string   `json:"inside_ip"`
	Covers      bool     `json:"covers"`       // a session or port block of it covers the time
	ActiveBlock string   `json:"active_block"` // the port block it held at that time, e.g. "1024-1535"
	Nearest     float64  `json:"nearest_sec"`  // distance of its closest record
	Records     int      `json:"records"`
	DHCP        *dhcpHit `json:"dhcp,omitempty"`

	hint float64 // distance of its closest record that might cover the time; -1 if none
}

type natVerdict struct {
	Status   string `json:"status"` // found, conflict, possible, none
	InsideIP string `json:"inside_ip,omitempty"`
	Message  string `json:"message"`
}

// dhcpHit is the DHCP lease of an inside address at the time, when DHCP
// logs are collected (see dhcp.go).
type dhcpHit struct {
	MAC      string `json:"mac,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Event    string `json:"event"`
	Time     string `json:"time"`
	Source   string `json:"source,omitempty"`
}

type natLookupRequest struct {
	ip        netip.Addr
	port      int // -1 = any
	at        time.Time
	lookback  time.Duration
	tolerance time.Duration
}

func parseNatLookup(r *http.Request) (*natLookupRequest, error) {
	q := r.URL.Query()
	req := &natLookupRequest{port: -1, lookback: defaultLookback, tolerance: 2 * time.Second}
	a, err := netip.ParseAddr(strings.TrimSpace(q.Get("ip")))
	if err != nil {
		return nil, errors.New("geçerli bir genel (NAT sonrası) IP adresi girin")
	}
	req.ip = a.Unmap()
	if v := strings.TrimSpace(q.Get("port")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("port 1-65535 arası olmalı")
		}
		req.port = p
	}
	if req.at, err = viewer.ParseTime(q.Get("time"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz zaman: %w", err)
	}
	if v := q.Get("lookback"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute || d > maxLookback {
			return nil, errors.New("geriye bakış süresi 1 dakika ile 7 gün arasında olmalı")
		}
		req.lookback = d
	}
	if v := q.Get("tolerance"); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil || sec < 0 || time.Duration(sec)*time.Second > maxTolerance {
			return nil, errors.New("tolerans 0-300 saniye arasında olmalı")
		}
		req.tolerance = time.Duration(sec) * time.Second
	}
	return req, nil
}

func (s *server) handleNatLookup(w http.ResponseWriter, r *http.Request) {
	req, err := parseNatLookup(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	q := viewer.Query{NatIP: req.ip.String()}
	if req.port >= 0 {
		q.NatPort = strconv.Itoa(req.port)
	}
	f, err := viewer.ParseFilter(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	from, to := req.at.Add(-req.lookback), req.at.Add(lookAhead)
	f.SetWindow(from, to)
	srch := &search{filter: f, from: from, to: to}
	detail := fmt.Sprintf("ip=%s port=%d time=%q lookback=%s", req.ip, req.port, req.at.Format(time.DateTime), req.lookback)
	s.audit.record(r, webauth.User(r), "nat_lookup", detail)

	started := time.Now()
	c := &natCollector{req: req}
	st, err := s.scan(r.Context(), srch, func(rec *viewer.FlowRecord, _ []string) bool {
		c.add(rec)
		return !c.truncated
	})
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		log.Printf("NAT lookup failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Log dosyası okunamadı")
		return
	}

	obs, cands, verdict := s.natResult(r.Context(), c)
	truncated := c.truncated
	evidence := make([]natEvidence, 0, min(len(obs), maxEvidence))
	for _, o := range obs[:min(len(obs), maxEvidence)] {
		evidence = append(evidence, o.evidence())
	}
	writeJSON(w, map[string]any{
		"ip":            req.ip.String(),
		"port":          req.port,
		"time":          req.at.Format(time.DateTime),
		"from":          from.Format(time.DateTime),
		"to":            to.Format(time.DateTime),
		"tolerance_sec": req.tolerance.Seconds(),
		"verdict":       verdict,
		"candidates":    cands,
		"evidence":      evidence,
		"matches":       len(obs),
		"truncated":     truncated,
		"files_read":    st.read,
		"files_skipped": st.skipped,
		"files_missing": st.missing,
		"elapsed_ms":    time.Since(started).Milliseconds(),
	})
}

// natCollector gathers the observations of a NAT lookup from the records of
// a scan. Past maxLookupMatches it sets truncated and ignores the rest.
type natCollector struct {
	req       *natLookupRequest
	obs       []natObservation
	truncated bool
}

func (c *natCollector) add(rec *viewer.FlowRecord) {
	// The NAT filter matches either translated endpoint; only the source
	// side identifies the subscriber.
	if rec.NatSrcIP == "" || !sameAddr(rec.NatSrcIP, c.req.ip) || !natSrcPortIs(rec, c.req.port) {
		return
	}
	if len(c.obs) >= maxLookupMatches {
		c.truncated = true
		return
	}
	c.obs = append(c.obs, observe(rec))
}

// natResult decides the lookup: it pairs the events, judges every
// observation against the time, groups them by inside address and adds the
// DHCP lease of each candidate. The observations come back sorted, those
// covering the time first.
func (s *server) natResult(ctx context.Context, c *natCollector) ([]natObservation, []natCandidate, natVerdict) {
	obs := pairEvents(c.obs)
	for i := range obs {
		obs[i].judge(c.req.at, c.req.tolerance)
	}
	cands, verdict := summarize(obs, c.req)
	for i := range cands {
		cands[i].DHCP = s.dhcpAt(ctx, cands[i].InsideIP, c.req.at)
	}
	slices.SortStableFunc(obs, func(a, b natObservation) int {
		if a.covers != b.covers {
			if a.covers {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.distance, b.distance)
	})
	return obs, cands, verdict
}

// natSrcPortIs reports whether the translated source port is port, or lies
// in the record's port block; any port matches -1.
func natSrcPortIs(rec *viewer.FlowRecord, port int) bool {
	if port < 0 || (rec.NatSrcPort != nil && int(*rec.NatSrcPort) == port) {
		return true
	}
	lo, hi, ok := rec.NatPortRange()
	return ok && port >= int(lo) && port <= int(hi)
}

func sameAddr(s string, a netip.Addr) bool {
	b, err := netip.ParseAddr(s)
	return err == nil && b.Unmap() == a
}

func parseLogTime(s, layout string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.ParseInLocation(layout, s, time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

// observe turns a record into an observation. Without device times a flow
// is known only by the time it was received, which is close to its end.
func observe(rec *viewer.FlowRecord) natObservation {
	o := natObservation{rec: *rec, inside: rec.SrcIP, kind: "session"}
	recv := parseLogTime(rec.Time, models.TimeLayout)
	start := parseLogTime(rec.FlowStart, models.DeviceTimeLayout)
	end := parseLogTime(rec.FlowEnd, models.DeviceTimeLayout)
	if _, _, ok := rec.NatPortRange(); ok {
		o.kind = "block"
	}
	switch rec.NatEvent {
	case models.EventCreate, models.EventAlloc, models.EventBind:
		o.start = cmp.Or(start, recv)
		o.end = end
		o.openEnd = end.IsZero()
	case models.EventDelete, models.EventDealloc, models.EventUnbind:
		o.start = start
		o.end = cmp.Or(end, recv)
		// A port block released after the time was held at that time unless
		// another allocation says otherwise; a session's delete event alone
		// does not tell when it began.
		o.openStart = start.IsZero() && o.kind == "block"
	default:
		o.start = start
		o.end = cmp.Or(end, recv)
	}
	return o
}

// pairKey identifies what a create/delete or alloc/dealloc pair is about.
func (o *natObservation) pairKey() string {
	r := &o.rec
	if o.kind == "block" {
		lo, hi, _ := r.NatPortRange()
		return fmt.Sprintf("b|%s|%s|%d-%d", o.inside, r.NatSrcIP, lo, hi)
	}
	port := -1
	if r.NatSrcPort != nil {
		port = int(*r.NatSrcPort)
	}
	return fmt.Sprintf("s|%s|%d|%s|%d|%s|%d", o.inside, r.SrcPort, r.DstIP, r.DstPort, r.Protocol, port)
}

// blockKey identifies a port block regardless of who holds it.
func (o *natObservation) blockKey() string {
	lo, hi, _ := o.rec.NatPortRange()
	return fmt.Sprintf("%s|%d-%d", o.rec.NatSrcIP, lo, hi)
}

// pairEvents closes the interval of every create/alloc with the next
// delete/dealloc of the same session or block (the two are merged into one
// observation), and the interval of a port block when the block is
// allocated to someone else without a release in between.
func pairEvents(obs []natObservation) []natObservation {
	slices.SortStableFunc(obs, func(a, b natObservation) int {
		return cmp.Compare(a.anchor().UnixNano(), b.anchor().UnixNano())
	})
	open := map[string]int{}   // pair key -> index of an open create/alloc
	holder := map[string]int{} // block key -> index of its open allocation
	out := obs[:0:0]
	for _, o := range obs {
		key := o.pairKey()
		isEnd := o.rec.NatEvent == models.EventDelete || o.rec.NatEvent == models.EventDealloc || o.rec.NatEvent == models.EventUnbind
		switch {
		case o.openEnd:
			if o.kind == "block" {
				if i, ok := holder[o.blockKey()]; ok && out[i].openEnd {
					out[i].end, out[i].openEnd = o.start, false
					delete(open, out[i].pairKey())
				}
				holder[o.blockKey()] = len(out)
			}
			open[key] = len(out)
			out = append(out, o)
		case isEnd:
			if i, ok := open[key]; ok {
				out[i].end, out[i].openEnd = o.end, false
				delete(open, key)
				continue
			}
			out = append(out, o)
		default:
			out = append(out, o)
		}
	}
	return out
}

// anchor is the time used to order observations.
func (o *natObservation) anchor() time.Time {
	if !o.start.IsZero() {
		return o.start
	}
	return o.end
}

// judge decides whether the observation covers t and how far it is.
func (o *natObservation) judge(t time.Time, tol time.Duration) {
	startsBefore := o.openStart || (!o.start.IsZero() && !o.start.After(t.Add(tol)))
	endsAfter := o.openEnd || (!o.end.IsZero() && !o.end.Before(t.Add(-tol)))
	o.covers = startsBefore && endsAfter
	if o.covers {
		return
	}
	o.uncertain = o.start.IsZero() && !o.openStart
	o.distance = time.Duration(1<<63 - 1)
	for _, x := range []time.Time{o.start, o.end} {
		if !x.IsZero() {
			o.distance = min(o.distance, x.Sub(t).Abs())
		}
	}
}

func fmtDeviceTime(t time.Time, open bool) string {
	if open || t.IsZero() {
		return ""
	}
	return t.Format(models.DeviceTimeLayout)
}

func (o *natObservation) evidence() natEvidence {
	e := natEvidence{
		Record: o.rec, Kind: o.kind, Covers: o.covers,
		Start: fmtDeviceTime(o.start, o.openStart), End: fmtDeviceTime(o.end, o.openEnd),
	}
	if !o.covers {
		e.Distance = o.distance.Seconds()
	}
	return e
}

// summarize groups the observations by inside address and decides.
func summarize(obs []natObservation, req *natLookupRequest) ([]natCandidate, natVerdict) {
	byIP := map[string]*natCandidate{}
	var order []string
	for i := range obs {
		o := &obs[i]
		c := byIP[o.inside]
		if c == nil {
			c = &natCandidate{InsideIP: o.inside, Nearest: -1, hint: -1}
			byIP[o.inside] = c
			order = append(order, o.inside)
		}
		c.Records++
		if o.covers {
			c.Covers = true
			if o.kind == "block" {
				lo, hi, _ := o.rec.NatPortRange()
				c.ActiveBlock = fmt.Sprintf("%d-%d", lo, hi)
			}
			c.Nearest = 0
		} else {
			d := o.distance.Seconds()
			if c.Nearest < 0 || d < c.Nearest {
				c.Nearest = d
			}
			if o.uncertain && (c.hint < 0 || d < c.hint) {
				c.hint = d
			}
		}
	}
	cands := make([]natCandidate, 0, len(order))
	for _, ip := range order {
		cands = append(cands, *byIP[ip])
	}
	slices.SortStableFunc(cands, func(a, b natCandidate) int {
		if a.Covers != b.Covers {
			if a.Covers {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Nearest, b.Nearest)
	})

	target := req.ip.String()
	if req.port >= 0 {
		target = netip.AddrPortFrom(req.ip, uint16(req.port)).String()
	}
	var covering []string
	var hint *natCandidate
	for i, c := range cands {
		if c.Covers {
			covering = append(covering, c.InsideIP)
		}
		if c.hint >= 0 && c.hint <= nearWindow.Seconds() && (hint == nil || c.hint < hint.hint) {
			hint = &cands[i]
		}
	}
	switch {
	case len(covering) == 1:
		return cands, natVerdict{Status: "found", InsideIP: covering[0], Message: fmt.Sprintf(
			"%s, %s anında %s iç adresine aitti: bu anı kapsayan bir oturum veya port bloğu kaydı var.",
			target, req.at.Format("02.01.2006 15:04:05"), covering[0])}
	case len(covering) > 1:
		return cands, natVerdict{Status: "conflict", Message: fmt.Sprintf(
			"%s anında %s için birden çok iç adres kaydı var (%s). Port belirtilmediyse port ekleyin; belirtildiyse toleransı azaltın ve kayıtları inceleyin.",
			req.at.Format("02.01.2006 15:04:05"), target, strings.Join(covering, ", "))}
	case hint != nil:
		return cands, natVerdict{Status: "possible", InsideIP: hint.InsideIP, Message: fmt.Sprintf(
			"Bu anı kesin kapsayan kayıt yok; en yakın kayıt %s iç adresine ait ve %.0f saniye uzakta. Kaydın başlangıç zamanı bilinmiyor (cihaz akış zamanlarını veya NAT olaylarını göndermiyor), bu yüzden sonuç kesin değildir.",
			hint.InsideIP, hint.hint)}
	case len(cands) > 0:
		return cands, natVerdict{Status: "none", Message: fmt.Sprintf(
			"%s için kayıt var, ancak hiçbiri %s anına yakın değil. Aşağıdaki kayıtlar zaman farkına göre sıralanmıştır.",
			target, req.at.Format("02.01.2006 15:04:05"))}
	}
	return cands, natVerdict{Status: "none", Message: fmt.Sprintf(
		"%s için %s – %s arasında NAT kaydı bulunamadı.", target,
		req.at.Add(-req.lookback).Format("02.01.2006 15:04"), req.at.Add(lookAhead).Format("02.01.2006 15:04"))}
}
