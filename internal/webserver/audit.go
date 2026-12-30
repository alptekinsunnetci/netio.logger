// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"encoding/csv"
	"fmt"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// auditor records what web UI users do: in the hash-chained audit log (see
// package audit) and in the application log (journald on systemd).
type auditor struct {
	log *audit.Log
}

func (a *auditor) record(r *http.Request, user, action, detail string) {
	ip := remoteIP(r)
	// The user name comes from failed logins too, so it is attacker
	// controlled: keep both free-text fields short and printable.
	user, detail = clip(user, maxAuditUser), clip(detail, maxAuditDetail)
	log.Printf("Web audit: action=%s user=%q ip=%s %s", action, user, ip, detail)
	a.log.Record(user, webauth.Role(r), ip, action, detail)
}

const (
	maxAuditUser   = 64
	maxAuditDetail = 512
)

// clip shortens s to at most n runes. Line breaks become spaces and other
// control characters '?', so a value cannot forge or split log lines.
func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n-1]) + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// auditQuery parses the filters of /api/audit and /api/audit/export. The
// window is given in days (from, to: YYYY-MM-DD) and defaults to the last
// seven days.
func (s *server) auditQuery(r *http.Request) (audit.Query, error) {
	q := r.URL.Query()
	now := s.Now()
	aq := audit.Query{
		From: now.AddDate(0, 0, -6), To: now,
		User: strings.TrimSpace(q.Get("user")), Action: strings.TrimSpace(q.Get("action")),
		Text: strings.TrimSpace(q.Get("q")),
	}
	var err error
	if v := q.Get("from"); v != "" {
		if aq.From, err = time.ParseInLocation(time.DateOnly, v, time.Local); err != nil {
			return aq, fmt.Errorf("geçersiz başlangıç günü: %s", v)
		}
	}
	if v := q.Get("to"); v != "" {
		if aq.To, err = time.ParseInLocation(time.DateOnly, v, time.Local); err != nil {
			return aq, fmt.Errorf("geçersiz bitiş günü: %s", v)
		}
	}
	if aq.To.Before(aq.From) {
		return aq, fmt.Errorf("bitiş günü başlangıçtan önce olamaz")
	}
	if aq.To.Sub(aq.From) > 400*24*time.Hour {
		return aq, fmt.Errorf("en fazla 400 günlük kayıt aranabilir")
	}
	return aq, nil
}

// handleAudit lists audit events. With only "limit" it returns the latest
// events (the status page); otherwise it searches the log.
func (s *server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if len(q) == 1 && q.Get("limit") != "" || len(q) == 0 {
		n := 100
		if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 {
			n = min(v, 500)
		}
		writeJSON(w, map[string]any{"events": s.audit.log.Recent(n)})
		return
	}
	aq, err := s.auditQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	size := 100
	if v, err := strconv.Atoi(q.Get("page_size")); err == nil && v > 0 && v <= 500 {
		size = v
	}
	page := 1
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v > 0 {
		page = v
	}
	aq.Offset, aq.Limit = (page-1)*size, size
	events, total, err := s.audit.log.Search(aq)
	if err != nil {
		log.Printf("Audit search failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Denetim kaydı okunamadı")
		return
	}
	if events == nil {
		events = []audit.Event{}
	}
	writeJSON(w, map[string]any{
		"events": events, "total": total, "page": page, "page_size": size,
		"total_pages": max(1, (total+size-1)/size),
		"from":        aq.From.Format(time.DateOnly), "to": aq.To.Format(time.DateOnly),
		"persistent": s.audit.log.Dir() != "",
	})
}

func (s *server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	aq, err := s.auditQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	aq.Limit = 1 << 30
	events, _, err := s.audit.log.Search(aq)
	if err != nil {
		log.Printf("Audit export failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Denetim kaydı okunamadı")
		return
	}
	s.audit.record(r, webauth.User(r), "audit_export", fmt.Sprintf("from=%s to=%s rows=%d", aq.From.Format(time.DateOnly), aq.To.Format(time.DateOnly), len(events)))
	name := fmt.Sprintf("netio_%s_denetim_%s_%s.csv", s.cfg.SystemID, aq.From.Format("20060102"), aq.To.Format("20060102"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	cw := csv.NewWriter(w)
	cw.Write([]string{"seq", "time", "user", "role", "ip", "action", "detail", "prev", "hash"})
	for i := len(events) - 1; i >= 0; i-- { // oldest first, as in the log
		e := &events[i]
		cw.Write([]string{strconv.FormatUint(e.Seq, 10), e.Time, csvSafe(e.User), e.Role, e.IP, e.Action, csvSafe(e.Detail), e.Prev, e.Hash})
	}
	cw.Flush()
}

// csvSafe keeps spreadsheet programs from running a cell as a formula: user
// names and details can come from anyone who tries to log in.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	dir := s.audit.log.Dir()
	if dir == "" {
		writeError(w, http.StatusConflict, "Denetim kaydı yalnızca bellekte tutuluyor; doğrulanacak dosya yok")
		return
	}
	res, err := audit.Verify(dir)
	if err != nil {
		log.Printf("Audit verify failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Denetim kaydı okunamadı")
		return
	}
	s.audit.record(r, webauth.User(r), "audit_verify", fmt.Sprintf("ok=%t events=%d", res.OK, res.Events))
	writeJSON(w, res)
}
