// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/index"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// MaxRange is the longest time window one search may cover, and
// MaxIndexedRange that of a search for a single address or a narrow prefix
// (viewer.Filter.Narrow), which reads only the archived hours whose address
// index contains it.
const (
	MaxRange        = 24 * time.Hour
	MaxIndexedRange = 31 * 24 * time.Hour
)

// search is a parsed /api/logs or /api/export request. It covers either a
// time window (from/to) or, for older clients, one hourly file (date/hour).
type search struct {
	filter   viewer.Filter
	from, to time.Time
	hour     *hourQuery // date/hour request
	query    url.Values
}

var filterParams = []string{"ip", "port", "proto", "src_ip", "src_port", "dst_ip", "dst_port", "nat_ip", "nat_port", "event"}

func parseSearch(qs url.Values) (*search, error) {
	f, err := viewer.ParseFilter(viewer.Query{
		IP: qs.Get("ip"), Port: qs.Get("port"), Proto: qs.Get("proto"),
		SrcIP: qs.Get("src_ip"), SrcPort: qs.Get("src_port"),
		DstIP: qs.Get("dst_ip"), DstPort: qs.Get("dst_port"),
		NatIP: qs.Get("nat_ip"), NatPort: qs.Get("nat_port"),
		Event: qs.Get("event"),
	})
	if err != nil {
		return nil, err
	}
	s := &search{filter: f, query: qs}
	if qs.Get("from") == "" && qs.Get("to") == "" {
		q, err := parseHour(qs.Get("date"), qs.Get("hour"))
		if err != nil {
			return nil, errors.New("from/to (zaman aralığı) veya date/hour verilmeli: " + err.Error())
		}
		s.hour = &q
		s.from = q.start(time.Local)
		s.to = s.from.Add(time.Hour - time.Second)
		return s, nil
	}
	if s.from, err = viewer.ParseTime(qs.Get("from"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz başlangıç zamanı: %w", err)
	}
	if s.to, err = viewer.ParseTime(qs.Get("to"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz bitiş zamanı: %w", err)
	}
	if s.to.Before(s.from) {
		return nil, errors.New("bitiş zamanı başlangıçtan önce olamaz")
	}
	if d := s.to.Sub(s.from); d > MaxIndexedRange || (d > MaxRange && !s.filter.Narrow()) {
		return nil, errors.New("zaman aralığı en fazla 24 saat olabilir; tek bir IP adresi veya /24'ten (IPv6'da /48'den) dar bir ağ aranırken 31 güne kadar çıkabilir")
	}
	s.filter.SetWindow(s.from, s.to)
	return s, nil
}

// hours returns the files to read. Records are filed by the hour in which
// they were written, so the hour after the window is read too when a late
// record of the window can be in it.
func (s *search) hours() []hourQuery {
	if s.hour != nil {
		return []hourQuery{*s.hour}
	}
	// Step through absolute hours from the local start of the first one and
	// take each one's local clock hour, so that zones with non-hour offsets
	// and DST changes (an hour repeated or skipped) are handled.
	var out []hourQuery
	seen := map[hourQuery]bool{}
	last := s.to.Add(viewer.LateWrite)
	start := time.Date(s.from.Year(), s.from.Month(), s.from.Day(), s.from.Hour(), 0, 0, 0, s.from.Location())
	for t := start; !t.After(last); t = t.Add(time.Hour) {
		if q := hourOfTime(t); !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// describe summarises the request for the audit log.
func (s *search) describe() string {
	var b strings.Builder
	if s.hour != nil {
		b.WriteString("hour=" + s.hour.String())
	} else {
		fmt.Fprintf(&b, "from=%q to=%q", s.from.Format(time.DateTime), s.to.Format(time.DateTime))
	}
	for _, k := range filterParams {
		if v := strings.TrimSpace(s.query.Get(k)); v != "" {
			fmt.Fprintf(&b, " %s=%q", k, v)
		}
	}
	return b.String()
}

// maxScans is how many searches and exports may read log files at once;
// further ones wait for a free slot.
const maxScans = 4

// scanStats counts the files of a scan: read, skipped thanks to the address
// index, and hours without any file. files lists the first two.
type scanStats struct {
	read, skipped, missing int
	files                  []scanFile
}

// scanFile is a file a scan read, with the number of records in it that
// matched, or skipped because its address index shows that none can match.
type scanFile struct {
	hour    hourQuery
	path    string
	skipped bool
	matched int
}

// scan calls fn for every matching record, file by file. Hours without a
// file are skipped and counted, except hours that have not started yet and
// the hour after the window, which is only read for late records; for a
// date/hour request a missing file is fs.ErrNotExist. Archives whose
// address index shows that no record can match are not opened. It stops
// with the context's error when the client goes away, also in the middle of
// a file.
func (s *server) scan(ctx context.Context, req *search, fn func(rec *viewer.FlowRecord, row []string) bool) (st scanStats, err error) {
	select {
	case s.scans <- struct{}{}:
		defer func() { <-s.scans }()
	case <-ctx.Done():
		return st, ctx.Err()
	}
	now := s.Now()
	stopped := false
	prefixes := req.filter.Prefixes()
	for _, q := range req.hours() {
		found := false
		srcs := s.logSources(q)
		for i := 0; i < len(srcs) && !stopped; i++ {
			if err := ctx.Err(); err != nil {
				return st, err
			}
			if len(prefixes) > 0 && isArchive(srcs[i]) {
				if ix, err := index.Load(srcs[i]); err == nil && !ix.ContainsAll(prefixes) {
					found = true
					st.skipped++
					st.files = append(st.files, scanFile{hour: q, path: srcs[i], skipped: true})
					continue
				}
			}
			rc, err := openSource(q, srcs[i])
			if errors.Is(err, fs.ErrNotExist) {
				if !isArchive(srcs[i]) {
					// Archived since logSources: read the new archive.
					srcs = appendNew(srcs, s.archiveParts(q))
				}
				continue
			}
			if err != nil {
				return st, fmt.Errorf("%s: %w", q, err)
			}
			found = true
			st.read++
			st.files = append(st.files, scanFile{hour: q, path: srcs[i]})
			cur := &st.files[len(st.files)-1]
			err = viewer.Scan(ctxReader{ctx, rc}, &req.filter, func(rec *viewer.FlowRecord, row []string) bool {
				cur.matched++
				if !fn(rec, row) {
					stopped = true
					return false
				}
				return true
			})
			rc.Close()
			if err != nil {
				return st, fmt.Errorf("%s: %w", q, err)
			}
		}
		if stopped {
			break
		}
		if !found {
			if req.hour != nil {
				return scanStats{missing: 1}, fs.ErrNotExist
			}
			if start := q.start(time.Local); !start.After(req.to) && !start.After(now) {
				st.missing++
			}
		}
	}
	return st, nil
}

// appendNew appends the elements of add that are not in list yet.
func appendNew(list, add []string) []string {
	for _, a := range add {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}

// ctxReader fails reads once the context is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// countingWriter counts the bytes that reached the client.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	req, err := parseSearch(qs)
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
	s.audit.record(r, webauth.User(r), "query", req.describe())

	started := time.Now()
	run := func(page int) (*viewer.Page, scanStats, error) {
		p := &viewer.Page{Offset: (page - 1) * pageSize, Limit: pageSize, Records: []viewer.FlowRecord{}}
		st, err := s.scan(r.Context(), req, func(rec *viewer.FlowRecord, _ []string) bool { return p.Add(rec) })
		return p, st, err
	}
	p, st, err := run(page)
	totalPages := max(1, (p.Total+pageSize-1)/pageSize)
	if err == nil && page > totalPages {
		page = totalPages
		p, st, err = run(page)
	}
	if errors.Is(err, fs.ErrNotExist) {
		writeError(w, http.StatusNotFound, "Bu saat için log dosyası bulunamadı")
		return
	}
	if r.Context().Err() != nil {
		return // the client went away
	}
	if err != nil {
		log.Printf("Web query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Log dosyası okunamadı")
		return
	}
	writeJSON(w, map[string]any{
		"records":       p.Records,
		"total":         p.Total,
		"page":          page,
		"page_size":     pageSize,
		"total_pages":   totalPages,
		"from":          req.from.Format(time.DateTime),
		"to":            req.to.Format(time.DateTime),
		"files_read":    st.read,
		"files_skipped": st.skipped,
		"files_missing": st.missing,
		"elapsed_ms":    time.Since(started).Milliseconds(),
	})
}

// handleExport streams every matching record as CSV in the log format.
func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	req, err := parseSearch(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.hour != nil && len(s.logSources(*req.hour)) == 0 {
		writeError(w, http.StatusNotFound, "Bu saat için log dosyası bulunamadı")
		return
	}
	name := fmt.Sprintf("netio_%s_%s_%s.csv", s.cfg.SystemID, req.from.Format("20060102-150405"), req.to.Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))

	sent := &countingWriter{w: w}
	cw, err := viewer.NewCSVWriter(sent)
	var writeErr error
	if err == nil {
		_, err = s.scan(r.Context(), req, func(_ *viewer.FlowRecord, row []string) bool {
			writeErr = cw.Write(row)
			return writeErr == nil
		})
	}
	if err == nil {
		err = writeErr
	}
	if err == nil {
		err = cw.Flush()
	}
	detail := req.describe() + " rows=" + strconv.Itoa(cw.Count())
	switch {
	case err == nil:
		s.audit.record(r, webauth.User(r), "export", detail)
	case r.Context().Err() != nil:
		s.audit.record(r, webauth.User(r), "export", detail+" (istemci ayrıldı)")
	default:
		log.Printf("Web export failed after %d rows: %v", cw.Count(), err)
		s.audit.record(r, webauth.User(r), "export", detail+" (hata)")
		if sent.n == 0 {
			// Nothing has reached the client yet: report the error.
			w.Header().Del("Content-Disposition")
			writeError(w, http.StatusInternalServerError, "Log dosyası okunamadı")
			return
		}
		// Part of the file is sent. Abort the connection so the download
		// fails instead of ending in a file that looks complete.
		panic(http.ErrAbortHandler)
	}
}
