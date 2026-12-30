// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/users"
)

func init() { users.Iterations = 1000 }

func accountsEnv(t *testing.T) (*env, *users.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := users.Open(filepath.Join(dir, "users.json"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	auditDir := filepath.Join(dir, "audit")
	alog, err := audit.Open(auditDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { alog.Close() })
	e := newEnv(t, "p", func(o *Options) { o.Users = store; o.Audit = alog })
	return e, store, auditDir
}

func as(h http.Handler, method, target, user, pass, body string) *httptest.ResponseRecorder {
	hdr := map[string]string{}
	if body != "" {
		hdr["Content-Type"] = "application/json"
	}
	return do(h, method, target, user, pass, hdr, body)
}

func TestRolesAndUsers(t *testing.T) {
	e, _, auditDir := accountsEnv(t)
	h := e.h

	if c := as(h, "POST", "/api/users", "admin", "p", `{"name":"ayse","role":"operator","password":"short"}`).Code; c != http.StatusBadRequest {
		t.Fatalf("short password: %d", c)
	}
	if c := as(h, "POST", "/api/users", "admin", "p", `{"name":"ayse","role":"operator","password":"operator-pass-1"}`).Code; c != http.StatusOK {
		t.Fatalf("add: %d", c)
	}
	if c := as(h, "POST", "/api/users", "admin", "p", `{"name":"Ayse","role":"admin","password":"operator-pass-1"}`).Code; c != http.StatusConflict {
		t.Fatalf("duplicate: %d", c)
	}

	// The operator searches but cannot administer.
	if c := as(h, "GET", "/api/logs?date=2026/03/06&hour=07", "ayse", "operator-pass-1", "").Code; c != http.StatusOK {
		t.Fatalf("operator search: %d", c)
	}
	for _, req := range [][2]string{
		{"GET", "/api/users"}, {"POST", "/api/users"}, {"GET", "/api/audit"}, {"GET", "/api/audit/export"},
		{"POST", "/api/audit/verify"}, {"GET", "/api/tsa-settings"}, {"POST", "/api/tsa-settings"},
		{"PUT", "/api/users/ayse"}, {"DELETE", "/api/users/ayse"},
		{"GET", "/api/server-settings"}, {"POST", "/api/server-settings"}, {"POST", "/api/restart"},
	} {
		if c := as(h, req[0], req[1], "ayse", "operator-pass-1", "{}").Code; c != http.StatusForbidden {
			t.Errorf("operator %s %s: %d", req[0], req[1], c)
		}
	}
	var sess map[string]any
	json.Unmarshal(as(h, "GET", "/api/session", "ayse", "operator-pass-1", "").Body.Bytes(), &sess)
	if sess["role"] != "operator" || sess["builtin"] != false {
		t.Fatalf("session: %v", sess)
	}

	// Own password change.
	if c := as(h, "POST", "/api/account/password", "ayse", "operator-pass-1", `{"current":"wrong","new":"operator-pass-2"}`).Code; c != http.StatusBadRequest {
		t.Fatalf("wrong current password: %d", c)
	}
	if c := as(h, "POST", "/api/account/password", "ayse", "operator-pass-1", `{"current":"operator-pass-1","new":"operator-pass-2"}`).Code; c != http.StatusOK {
		t.Fatalf("change password: %d", c)
	}
	if c := as(h, "GET", "/api/session", "ayse", "operator-pass-1", "").Code; c != http.StatusUnauthorized {
		t.Fatalf("old password still valid: %d", c)
	}
	if c := as(h, "POST", "/api/account/password", "admin", "p", `{"current":"p","new":"something-long"}`).Code; c != http.StatusBadRequest {
		t.Fatalf("built-in password change: %d", c)
	}

	// Promote, then the admin cannot lock themselves out.
	if c := as(h, "PUT", "/api/users/ayse", "admin", "p", `{"role":"admin"}`).Code; c != http.StatusOK {
		t.Fatalf("promote: %d", c)
	}
	if c := as(h, "GET", "/api/users", "ayse", "operator-pass-2", "").Code; c != http.StatusOK {
		t.Fatalf("promoted user: %d", c)
	}
	if c := as(h, "PUT", "/api/users/ayse", "ayse", "operator-pass-2", `{"disabled":true}`).Code; c != http.StatusBadRequest {
		t.Fatalf("self disable: %d", c)
	}
	if c := as(h, "DELETE", "/api/users/ayse", "ayse", "operator-pass-2", "").Code; c != http.StatusBadRequest {
		t.Fatalf("self delete: %d", c)
	}
	if c := as(h, "PUT", "/api/users/admin", "ayse", "operator-pass-2", `{"disabled":true}`).Code; c != http.StatusBadRequest {
		t.Fatalf("built-in update: %d", c)
	}
	if c := as(h, "DELETE", "/api/users/ayse", "admin", "p", "").Code; c != http.StatusOK {
		t.Fatalf("delete: %d", c)
	}
	if c := as(h, "GET", "/api/session", "ayse", "operator-pass-2", "").Code; c != http.StatusUnauthorized {
		t.Fatalf("deleted user: %d", c)
	}

	// Everything above is in the durable, chained audit log.
	var res audit.Result
	rec := as(h, "POST", "/api/audit/verify", "admin", "p", "{}")
	json.Unmarshal(rec.Body.Bytes(), &res)
	if !res.OK || res.Events < 8 {
		t.Fatalf("verify: %s", rec.Body)
	}
	if r, _ := audit.Verify(auditDir); !r.OK {
		t.Fatalf("chain: %+v", r)
	}
	var list struct {
		Events []audit.Event
		Total  int
	}
	days := "from=" + time.Now().AddDate(0, 0, -1).Format(time.DateOnly) + "&to=" + time.Now().AddDate(0, 0, 1).Format(time.DateOnly)
	json.Unmarshal(as(h, "GET", "/api/audit?"+days+"&action=user_add", "admin", "p", "").Body.Bytes(), &list)
	if list.Total != 1 || list.Events[0].Detail != "name=ayse role=operator" {
		t.Fatalf("search: %+v", list)
	}
	csv := as(h, "GET", "/api/audit/export?"+days+"&user=ayse", "admin", "p", "").Body.String()
	if c := as(h, "GET", "/api/audit?from=2020-01-01&to=2030-01-01", "admin", "p", "").Code; c != http.StatusBadRequest {
		t.Fatalf("10 years of audit log: %d", c)
	}
	if !strings.HasPrefix(csv, "seq,time,user,role,ip,action,detail,prev,hash\n") || !strings.Contains(csv, ",password_change,") {
		t.Fatalf("export:\n%s", csv)
	}
}
