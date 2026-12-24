// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// AuditEvent is one action taken in the web UI.
type AuditEvent struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

// auditLog keeps the most recent events in memory for the status page.
// Every event is also written to the application log, which is the durable
// record (journald on systemd installations).
type auditLog struct {
	mu     sync.Mutex
	events []AuditEvent // ring buffer
	next   int
	full   bool
}

func newAuditLog(size int) *auditLog {
	return &auditLog{events: make([]AuditEvent, size)}
}

func (a *auditLog) record(r *http.Request, user, action, detail string) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	// The user name comes from failed logins too, so it is attacker
	// controlled: keep both free-text fields short and printable.
	user, detail = clip(user, maxAuditUser), clip(detail, maxAuditDetail)
	log.Printf("Web audit: action=%s user=%q ip=%s %s", action, user, ip, detail)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events[a.next] = AuditEvent{Time: time.Now(), User: user, IP: ip, Action: action, Detail: detail}
	a.next = (a.next + 1) % len(a.events)
	if a.next == 0 {
		a.full = true
	}
}

const (
	maxAuditUser   = 64
	maxAuditDetail = 256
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

// recent returns up to n events, newest first.
func (a *auditLog) recent(n int) []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := a.next
	if a.full {
		count = len(a.events)
	}
	// Size the result by what is stored, never by the request.
	out := make([]AuditEvent, 0, count)
	for i := 1; i <= count && i <= n; i++ {
		out = append(out, a.events[(a.next-i+len(a.events))%len(a.events)])
	}
	return out
}

func (s *server) handleAudit(w http.ResponseWriter, r *http.Request) {
	n := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		n = v
	}
	if size := len(s.audit.events); n > size {
		n = size
	}
	writeJSON(w, map[string]any{"events": s.audit.recent(n)})
}
