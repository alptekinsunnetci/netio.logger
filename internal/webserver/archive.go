// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"archive/zip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
	_ "github.com/alptekinsunnetci/netio.logger/internal/zipcompat" // legacy zstd archives
)

// Hour states shown on the archive page.
const (
	hourArchived = "archived" // signed and in its ZIP archive
	hourSigned   = "signed"   // signed, waiting to be archived
	hourPending  = "pending"  // closed, waiting for its timestamp
	hourActive   = "active"   // being written
	hourMissing  = "missing"  // no file: no traffic, or deleted by retention
	hourFuture   = "future"
)

type hourInfo struct {
	Hour     int       `json:"hour"`
	Status   string    `json:"status"`
	Records  *int64    `json:"records,omitempty"`
	Size     int64     `json:"size,omitempty"`
	TSA      string    `json:"tsa,omitempty"` // "rfc3161" or "zamane"
	HourHash string    `json:"hour_hash,omitempty"`
	ClosedAt time.Time `json:"closed_at,omitzero"`
	Archive  string    `json:"archive,omitempty"`
	// Archives counts the hour's ZIP archives: usually 1 when the status is
	// archived and 0 otherwise. More appear when records of an archived hour
	// are written again, e.g. after the clock was set back.
	Archives int `json:"archives,omitempty"`
}

// handleArchiveDay lists the 24 hours of a day with their state.
func (s *server) handleArchiveDay(w http.ResponseWriter, r *http.Request) {
	day, err := parseDate(r.URL.Query().Get("date"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.Now()
	hours := make([]hourInfo, 24)
	var records int64
	counts := map[string]int{}
	for h := range 24 {
		q := hourQuery{day.Year(), int(day.Month()), day.Day(), h}
		info := s.hourInfo(q, now)
		if info.Records != nil {
			records += *info.Records
		}
		counts[info.Status]++
		hours[h] = info
	}
	writeJSON(w, map[string]any{
		"date":    day.Format(time.DateOnly),
		"hours":   hours,
		"records": records,
		"counts":  counts,
	})
}

func (s *server) hourInfo(q hourQuery, now time.Time) hourInfo {
	info := hourInfo{Hour: q.hour}
	logPath := q.logPath(s.cfg.LogDir)
	st, logErr := os.Stat(logPath)
	parts := s.archiveParts(q)
	info.Archives = len(parts)
	if len(parts) > 0 {
		info.Archive = filepath.Base(parts[0])
	}
	if logErr == nil {
		info.Size = st.Size()
		if s.Writer != nil && s.Writer.InUse(logPath) {
			info.Status = hourActive
			return info
		}
		info.Status = hourPending
		if m, err := chain.ReadMeta(logPath + ".meta"); err == nil {
			info.setMeta(m)
		}
		for ext, tsa := range map[string]string{".tsr": "rfc3161", ".zd": "zamane"} {
			if _, err := os.Stat(logPath + ext); err == nil {
				info.Status, info.TSA = hourSigned, tsa
			}
		}
		return info
	}

	if len(parts) > 0 {
		info.Status = hourArchived
		for i, path := range parts {
			if st, err := os.Stat(path); err == nil {
				info.Size += st.Size()
			}
			if i == 0 {
				s.readArchive(path, q.logName(), &info)
				continue
			}
			var extra hourInfo // records of the later archives add up
			s.readArchive(path, q.logName(), &extra)
			if info.Records != nil && extra.Records != nil {
				*info.Records += *extra.Records
			}
		}
		return info
	}
	if q.start(time.Local).After(now) {
		info.Status = hourFuture
	} else {
		info.Status = hourMissing
	}
	return info
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (h *hourInfo) setMeta(m *chain.Meta) {
	n := m.Records
	h.Records = &n
	h.HourHash = m.HourHash
	if m.Timestamp > 0 {
		h.ClosedAt = time.Unix(m.Timestamp, 0)
	}
}

// readArchive fills in the record count, hash and timestamp type from the
// archive's .meta and timestamp entries.
func (s *server) readArchive(path, logName string, info *hourInfo) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		log.Printf("Archive page: cannot open %s: %v", path, err)
		return
	}
	defer zr.Close()
	for _, f := range zr.File {
		switch f.Name {
		case logName + ".tsr":
			info.TSA = "rfc3161"
		case logName + ".zd":
			info.TSA = "zamane"
		case logName + ".meta":
			rc, err := f.Open()
			if err != nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(rc, 64<<10))
			rc.Close()
			if err != nil {
				continue
			}
			if m, err := chain.ParseMeta(data); err == nil {
				info.setMeta(m)
			}
		}
	}
}

// handleArchiveDays lists the days of a month that have archives or log
// files, for the calendar.
func (s *server) handleArchiveDays(w http.ResponseWriter, r *http.Request) {
	month, err := time.ParseInLocation("2006-01", r.URL.Query().Get("month"), time.Local)
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz ay (YYYY-AA)")
		return
	}
	type dayInfo struct {
		Day      int `json:"day"`
		Archives int `json:"archives"`
		Logs     int `json:"logs"`
	}
	days := map[int]*dayInfo{}
	count := func(root, suffix string, add func(d *dayInfo)) {
		dir := filepath.Join(root, month.Format("2006"), month.Format("01"))
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			d, err := strconv.Atoi(e.Name())
			if err != nil || !e.IsDir() || d < 1 || d > 31 {
				continue
			}
			files, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				if strings.HasSuffix(f.Name(), suffix) && !strings.HasPrefix(f.Name(), ".") {
					if days[d] == nil {
						days[d] = &dayInfo{Day: d}
					}
					add(days[d])
				}
			}
		}
	}
	count(s.cfg.ArchiveDir, ".zip", func(d *dayInfo) { d.Archives++ })
	count(s.cfg.LogDir, ".log", func(d *dayInfo) { d.Logs++ })
	out := make([]dayInfo, 0, len(days))
	for d := 1; d <= 31; d++ {
		if days[d] != nil {
			out = append(out, *days[d])
		}
	}
	writeJSON(w, map[string]any{"month": month.Format("2006-01"), "days": out})
}

type verifyCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type verifyReport struct {
	File   string        `json:"file"`
	Source string        `json:"source"`
	OK     bool          `json:"ok"`
	Checks []verifyCheck `json:"checks"`
}

// handleVerify checks the hash chain and timestamp of one hour: every
// archive of the hour and its file in the log directory, unless that file is
// still being written.
func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Date string `json:"date"`
		Hour int    `json:"hour"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	q, err := parseHour(body.Date, strconv.Itoa(body.Hour))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	paths := s.archiveParts(q)
	if logPath := q.logPath(s.cfg.LogDir); fileExists(logPath) {
		if s.Writer != nil && s.Writer.InUse(logPath) {
			if len(paths) == 0 {
				writeError(w, http.StatusConflict, "Bu saatin dosyası hâlâ yazılıyor; saat kapandıktan sonra doğrulanabilir")
				return
			}
		} else {
			paths = append(paths, logPath)
		}
	}
	if len(paths) == 0 {
		writeError(w, http.StatusNotFound, "Bu saat için dosya yok")
		return
	}
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = filepath.Base(p)
	}
	name := strings.Join(names, ", ")
	select {
	case s.verify <- struct{}{}:
		defer func() { <-s.verify }()
	default:
		writeError(w, http.StatusTooManyRequests, "Başka bir doğrulama sürüyor, birazdan tekrar deneyin")
		return
	}

	started := time.Now()
	reports, err := verify.Paths(paths)
	if err != nil {
		log.Printf("Web verify of %s failed: %v", name, err)
		writeError(w, http.StatusInternalServerError, "Doğrulama yapılamadı: "+err.Error())
		return
	}
	out := make([]verifyReport, 0, len(reports))
	ok := len(reports) > 0
	for i := range reports {
		rep := verifyReport{File: reports[i].File, Source: filepath.Base(reports[i].Source), OK: !reports[i].Failed()}
		for _, c := range reports[i].Checks {
			rep.Checks = append(rep.Checks, verifyCheck{Name: c.Name, Status: c.Status.String(), Detail: c.Detail})
		}
		ok = ok && rep.OK
		out = append(out, rep)
	}
	s.audit.record(r, webauth.User(r), "verify", fmt.Sprintf("%s ok=%t", name, ok))
	writeJSON(w, map[string]any{
		"ok":         ok,
		"path":       name,
		"reports":    out,
		"elapsed_ms": time.Since(started).Milliseconds(),
	})
}
