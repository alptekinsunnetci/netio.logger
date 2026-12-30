// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// handleCredit records a Zamane purchase ("add") or the balance the
// provider shows ("set").
func (s *server) handleCredit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind   string `json:"kind"`
		Amount int64  `json:"amount"`
		Note   string `json:"note"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if s.Credit == nil {
		writeError(w, http.StatusNotFound, "Kredi takibi bu sunucuda kapalı")
		return
	}
	user := webauth.User(r)
	note := clip(strings.TrimSpace(req.Note), 120)
	var err error
	switch req.Kind {
	case "add":
		err = s.Credit.Add(user, req.Amount, note)
	case "set":
		err = s.Credit.Set(user, req.Amount, note)
	default:
		writeError(w, http.StatusBadRequest, "kind add veya set olmalı")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.record(r, user, "credit", fmt.Sprintf("kind=%s amount=%d note=%q", req.Kind, req.Amount, note))
	writeJSON(w, s.Credit.Status())
}

// handleNotifyTest sends a test notification to every channel.
func (s *server) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if !decodeJSON(w, r, &struct{}{}) {
		return
	}
	if s.Notifier == nil {
		writeError(w, http.StatusNotFound, "Bildirimler yapılandırılmamış")
		return
	}
	user := webauth.User(r)
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	err := s.Notifier.Test(ctx, user)
	detail := "ok"
	if err != nil {
		detail = "hata: " + err.Error()
	}
	s.audit.record(r, user, "notify_test", detail)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Test bildirimi gönderilemedi: "+err.Error())
		return
	}
	writeJSON(w, s.Notifier.Status())
}

// handleBackupRun starts a backup now.
func (s *server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if !decodeJSON(w, r, &struct{}{}) {
		return
	}
	if s.Backup == nil {
		writeError(w, http.StatusNotFound, "Yedekleme yapılandırılmamış (BACKUP_TARGET)")
		return
	}
	if !s.Backup.Trigger() {
		writeError(w, http.StatusConflict, "Yedekleme zaten sürüyor")
		return
	}
	s.audit.record(r, webauth.User(r), "backup_run", s.Backup.Status().Target)
	writeJSON(w, map[string]string{"status": "started"})
}
