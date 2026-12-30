// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/dhcp"
	"github.com/alptekinsunnetci/netio.logger/internal/index"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
	"github.com/alptekinsunnetci/netio.logger/internal/writer"
)

// DHCP lease logs: kept like the flow logs (hourly files, hash chain,
// timestamp, archive) in the dhcp directory under the log and archive
// directories, and searched here by address, MAC address or host name.

const (
	maxDHCPRange        = 7 * 24 * time.Hour
	maxDHCPRangeFocused = 31 * 24 * time.Hour // with an address or MAC filter
	dhcpLeaseLookback   = 72 * time.Hour      // how far back a lease is looked for
)

// DHCPDir is the directory of the DHCP logs under LOG_DIR and ARCHIVE_DIR.
const DHCPDir = "dhcp"

// DHCPArchiveID is the system ID used in the names of DHCP archives, so
// that they cannot be mistaken for flow archives: SYS_DHCP_2026030610.zip.
func DHCPArchiveID(systemID string) string { return systemID + "_DHCP" }

type dhcpRow struct {
	Time     string `json:"time"`
	Source   string `json:"source"`
	Event    string `json:"event"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	Message  string `json:"message"`
}

type dhcpFilter struct {
	ip       netip.Prefix
	mac      string
	host     string
	event    string
	from, to time.Time
}

func (f *dhcpFilter) match(r *dhcpRow, t time.Time) bool {
	if t.Before(f.from) || t.After(f.to) {
		return false
	}
	if f.ip.IsValid() {
		a, err := netip.ParseAddr(r.IP)
		if err != nil || !f.ip.Contains(a.Unmap()) {
			return false
		}
	}
	if f.mac != "" && !strings.HasPrefix(r.MAC, f.mac) {
		return false
	}
	if f.host != "" && !strings.Contains(strings.ToLower(r.Hostname), f.host) {
		return false
	}
	return f.event == "" || r.Event == f.event
}

func parseDHCPFilter(qs map[string][]string) (*dhcpFilter, error) {
	get := func(k string) string {
		if v := qs[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	f := &dhcpFilter{host: strings.ToLower(get("host")), event: get("event")}
	if v := get("ip"); v != "" {
		p, err := viewer.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("geçersiz IP adresi: %s", v)
		}
		f.ip = p
	}
	if v := get("mac"); v != "" {
		f.mac = dhcp.NormalizeMAC(v)
		if f.mac == strings.ToLower(v) {
			f.mac = strings.ReplaceAll(f.mac, "-", ":")
		}
		if strings.Trim(f.mac, "0123456789abcdef:") != "" {
			return nil, fmt.Errorf("geçersiz MAC adresi: %s", v)
		}
	}
	switch f.event {
	case "", dhcp.EventLease, dhcp.EventRelease, dhcp.EventExpire, dhcp.EventDecline:
	default:
		return nil, fmt.Errorf("geçersiz olay: %s", f.event)
	}
	if len(f.host) > 64 {
		return nil, errors.New("host adı en fazla 64 karakter olabilir")
	}
	var err error
	if f.from, err = viewer.ParseTime(get("from"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz başlangıç zamanı: %w", err)
	}
	if f.to, err = viewer.ParseTime(get("to"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz bitiş zamanı: %w", err)
	}
	if f.to.Before(f.from) {
		return nil, errors.New("bitiş zamanı başlangıçtan önce olamaz")
	}
	focused := f.ip.IsValid() && ((f.ip.Addr().Is4() && f.ip.Bits() >= 24) || (f.ip.Addr().Is6() && f.ip.Bits() >= 48))
	focused = focused || len(strings.ReplaceAll(f.mac, ":", "")) == 12
	if d := f.to.Sub(f.from); d > maxDHCPRangeFocused || (d > maxDHCPRange && !focused) {
		return nil, errors.New("zaman aralığı en fazla 7 gün olabilir; bir IP adresi veya tam MAC adresi aranırken 31 güne kadar çıkabilir")
	}
	return f, nil
}

func (f *dhcpFilter) hours() []hourQuery {
	var out []hourQuery
	seen := map[hourQuery]bool{}
	start := time.Date(f.from.Year(), f.from.Month(), f.from.Day(), f.from.Hour(), 0, 0, 0, f.from.Location())
	for t := start; !t.After(f.to); t = t.Add(time.Hour) {
		if q := hourOfTime(t); !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// dhcpSources returns the files of the hour's DHCP log: its archives, then
// its file in the log directory.
func (s *server) dhcpSources(q hourQuery) []string {
	base := worker.ArchivePath(filepath.Join(s.cfg.ArchiveDir, DHCPDir), DHCPArchiveID(s.cfg.SystemID), q.year, q.month, q.day, q.hour)
	out := archivePartsOf(base)
	if p := q.logPath(filepath.Join(s.cfg.LogDir, DHCPDir)); fileExists(p) {
		out = append(out, p)
	}
	return out
}

// dhcpScan calls fn for every matching record of the hours, oldest first.
func (s *server) dhcpScan(ctx context.Context, f *dhcpFilter, hours []hourQuery, fn func(r *dhcpRow, t time.Time) bool) (st scanStats, err error) {
	select {
	case s.scans <- struct{}{}:
		defer func() { <-s.scans }()
	case <-ctx.Done():
		return st, ctx.Err()
	}
	var narrow []netip.Prefix
	if f.ip.IsValid() {
		narrow = []netip.Prefix{f.ip}
	}
	for _, q := range hours {
		srcs := s.dhcpSources(q)
		if len(srcs) == 0 {
			if !q.start(time.Local).After(s.Now()) {
				st.missing++
			}
			continue
		}
		for _, path := range srcs {
			if err := ctx.Err(); err != nil {
				return st, err
			}
			if narrow != nil && isArchive(path) {
				if ix, err := index.Load(path); err == nil && !ix.ContainsAll(narrow) {
					st.skipped++
					continue
				}
			}
			rc, err := openSource(q, path)
			if errors.Is(err, fs.ErrNotExist) {
				continue // archived meanwhile; its archive is read next time
			}
			if err != nil {
				return st, fmt.Errorf("%s: %w", q, err)
			}
			st.read++
			stop, err := readDHCP(ctxReader{ctx, rc}, f, fn)
			rc.Close()
			if err != nil {
				return st, fmt.Errorf("%s: %w", q, err)
			}
			if stop {
				return st, nil
			}
		}
	}
	return st, nil
}

func readDHCP(r io.Reader, f *dhcpFilter, fn func(r *dhcpRow, t time.Time) bool) (stop bool, err error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		var perr *csv.ParseError
		if errors.As(err, &perr) {
			continue // a damaged line; the chain verification reports it
		}
		if err != nil {
			return false, err
		}
		if len(rec) < dhcp.Columns || rec[0] == "time" {
			continue
		}
		t, err := time.ParseInLocation(dhcp.TimeLayout, rec[0], time.Local)
		if err != nil {
			continue
		}
		row := dhcpRow{Time: rec[0], Source: rec[1], Event: rec[2], IP: rec[3], MAC: rec[4], Hostname: rec[5], Message: rec[6]}
		if f.match(&row, t) && !fn(&row, t) {
			return true, nil
		}
	}
}

func (s *server) dhcpEnabled(w http.ResponseWriter) bool {
	if s.DHCP == nil {
		writeError(w, http.StatusNotFound, "DHCP log toplama kapalı (SYSLOG_PORT)")
		return false
	}
	return true
}

func (s *server) handleDHCP(w http.ResponseWriter, r *http.Request) {
	if !s.dhcpEnabled(w) {
		return
	}
	qs := r.URL.Query()
	f, err := parseDHCPFilter(qs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pageSize := 100
	if v, err := strconv.Atoi(qs.Get("page_size")); err == nil && v > 0 && v <= 500 {
		pageSize = v
	}
	page := 1
	if v, err := strconv.Atoi(qs.Get("page")); err == nil && v > 0 {
		page = v
	}
	s.audit.record(r, webauth.User(r), "dhcp_query", describeDHCP(f))
	started := time.Now()
	rows := []dhcpRow{}
	total := 0
	offset := (page - 1) * pageSize
	st, err := s.dhcpScan(r.Context(), f, f.hours(), func(row *dhcpRow, _ time.Time) bool {
		if total >= offset && len(rows) < pageSize {
			rows = append(rows, *row)
		}
		total++
		return true
	})
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		log.Printf("DHCP query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "DHCP logu okunamadı")
		return
	}
	writeJSON(w, map[string]any{
		"records": rows, "total": total, "page": page, "page_size": pageSize,
		"total_pages": max(1, (total+pageSize-1)/pageSize),
		"from":        f.from.Format(time.DateTime), "to": f.to.Format(time.DateTime),
		"files_read": st.read, "files_skipped": st.skipped, "files_missing": st.missing,
		"elapsed_ms": time.Since(started).Milliseconds(),
	})
}

func (s *server) handleDHCPExport(w http.ResponseWriter, r *http.Request) {
	if !s.dhcpEnabled(w) {
		return
	}
	f, err := parseDHCPFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := fmt.Sprintf("netio_dhcp_%s_%s_%s.csv", s.cfg.SystemID, f.from.Format("20060102-150405"), f.to.Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	sent := &countingWriter{w: w}
	cw := csv.NewWriter(sent)
	n := 0
	err = cw.Write(strings.Split(dhcp.CSVHeader, ","))
	var writeErr error
	if err == nil {
		_, err = s.dhcpScan(r.Context(), f, f.hours(), func(row *dhcpRow, _ time.Time) bool {
			// Host names and messages come from the network: keep them from
			// being run as spreadsheet formulas.
			writeErr = cw.Write([]string{row.Time, row.Source, row.Event, row.IP, row.MAC, csvSafe(row.Hostname), csvSafe(row.Message)})
			n++
			return writeErr == nil
		})
	}
	if err == nil {
		err = writeErr
	}
	if err == nil {
		cw.Flush()
		err = cw.Error()
	}
	detail := describeDHCP(f) + " rows=" + strconv.Itoa(n)
	switch {
	case err == nil:
		s.audit.record(r, webauth.User(r), "dhcp_export", detail)
	case r.Context().Err() != nil:
		s.audit.record(r, webauth.User(r), "dhcp_export", detail+" (istemci ayrıldı)")
	default:
		log.Printf("DHCP export failed after %d rows: %v", n, err)
		s.audit.record(r, webauth.User(r), "dhcp_export", detail+" (hata)")
		if sent.n == 0 {
			w.Header().Del("Content-Disposition")
			writeError(w, http.StatusInternalServerError, "DHCP logu okunamadı")
			return
		}
		panic(http.ErrAbortHandler)
	}
}

func describeDHCP(f *dhcpFilter) string {
	var b strings.Builder
	fmt.Fprintf(&b, "from=%q to=%q", f.from.Format(time.DateTime), f.to.Format(time.DateTime))
	for _, kv := range [][2]string{{"ip", ""}, {"mac", f.mac}, {"host", f.host}, {"event", f.event}} {
		v := kv[1]
		if kv[0] == "ip" && f.ip.IsValid() {
			v = f.ip.String()
		}
		if v != "" {
			fmt.Fprintf(&b, " %s=%q", kv[0], v)
		}
	}
	return b.String()
}

// dhcpAt returns the last DHCP event of ip at or before t, looking back
// dhcpLeaseLookback; nil without DHCP logs or without an event. An event
// other than lease means the address was not leased at t.
func (s *server) dhcpAt(ctx context.Context, ip string, t time.Time) *dhcpHit {
	if s.DHCP == nil {
		return nil
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	a = a.Unmap()
	f := &dhcpFilter{ip: netip.PrefixFrom(a, a.BitLen()), from: t.Add(-dhcpLeaseLookback), to: t}
	// Newest hour first; the first hour with an event of the address has
	// the answer.
	hours := f.hours()
	for i := len(hours) - 1; i >= 0; i-- {
		var hit *dhcpHit
		_, err := s.dhcpScan(ctx, f, hours[i:i+1], func(row *dhcpRow, _ time.Time) bool {
			hit = &dhcpHit{MAC: row.MAC, Hostname: row.Hostname, Event: row.Event, Time: row.Time, Source: row.Source}
			return true // keep the last one of the hour
		})
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("DHCP lookup of %s failed: %v", ip, err)
			}
			return nil
		}
		if hit != nil {
			return hit
		}
	}
	return nil
}

// handleDHCPAt answers which device held an address at a time.
func (s *server) handleDHCPAt(w http.ResponseWriter, r *http.Request) {
	if !s.dhcpEnabled(w) {
		return
	}
	q := r.URL.Query()
	a, err := netip.ParseAddr(strings.TrimSpace(q.Get("ip")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçerli bir IP adresi girin")
		return
	}
	t, err := viewer.ParseTime(q.Get("time"), time.Local)
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz zaman")
		return
	}
	s.audit.record(r, webauth.User(r), "dhcp_query", fmt.Sprintf("ip=%s at=%q", a, t.Format(time.DateTime)))
	writeJSON(w, map[string]any{"ip": a.String(), "time": t.Format(time.DateTime), "lease": s.dhcpAt(r.Context(), a.String(), t)})
}

func (s *server) handleDHCPSources(w http.ResponseWriter, r *http.Request) {
	if !s.dhcpEnabled(w) {
		return
	}
	writeJSON(w, s.DHCP.Stats())
}

// dhcpPending counts the closed DHCP hours waiting for a timestamp.
func (s *server) dhcpPending() int {
	dir := filepath.Join(s.cfg.LogDir, DHCPDir)
	if _, err := os.Stat(dir); err != nil {
		return 0
	}
	files, _ := writer.ListLogFiles(dir)
	n := 0
	current := hourOfTime(s.Now()).logPath(dir)
	for _, f := range files {
		if f != current {
			n++
		}
	}
	return n
}
