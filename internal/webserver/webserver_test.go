// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alptekinsunnetci/netio.logger/internal/config"
)

func testServer(t *testing.T, pass string) (http.Handler, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir) // tsa_settings.json is relative to the working directory
	cfg := &config.Config{
		LogDir: filepath.Join(dir, "logs"), ArchiveDir: filepath.Join(dir, "archive"),
		SystemID: "sys", WebUser: "admin", WebPass: pass,
	}
	day := filepath.Join(cfg.LogDir, "2026", "03", "06")
	os.MkdirAll(day, 0o755)
	os.WriteFile(filepath.Join(day, "07.log"), []byte(
		"time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets\n"+
			"2026-03-06 07:00:01,10.0.0.1,1000,1.1.1.1,53,UDP,100,1\n"+
			"2026-03-06 07:00:02,10.0.0.2,1001,1.1.1.1,53,UDP,100,1\n"), 0o644)
	return Handler(cfg), cfg
}

func do(h http.Handler, method, target, user, pass string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuth(t *testing.T) {
	h, _ := testServer(t, "s3cret")
	if c := do(h, "GET", "/", "", "", nil, "").Code; c != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", c)
	}
	if c := do(h, "GET", "/", "admin", "wrong", nil, "").Code; c != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", c)
	}
	rec := do(h, "GET", "/", "admin", "s3cret", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("valid credentials: %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("security headers missing")
	}

	empty, _ := testServer(t, "")
	if c := do(empty, "GET", "/", "admin", "", nil, "").Code; c != http.StatusUnauthorized {
		t.Fatalf("empty password must never authenticate: %d", c)
	}
}

func TestLogsAPI(t *testing.T) {
	h, _ := testServer(t, "p")
	rec := do(h, "GET", "/api/logs?date=2026/3/6&hour=7&src_ip=10.0.0.0/24&page=5&page_size=1", "admin", "p", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var resp struct {
		Records    []map[string]any `json:"records"`
		Total      int              `json:"total"`
		Page       int              `json:"page"`
		TotalPages int              `json:"total_pages"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 2 || resp.TotalPages != 2 || resp.Page != 2 || len(resp.Records) != 1 || resp.Records[0]["src_ip"] != "10.0.0.2" {
		t.Fatalf("unexpected response %s", rec.Body)
	}

	for target, want := range map[string]int{
		"/api/logs?date=2026-03-06&hour=07":             http.StatusOK,
		"/api/logs?date=2026/03/06&hour=08":             http.StatusNotFound,
		"/api/logs?date=2026/13/06&hour=07":             http.StatusBadRequest,
		"/api/logs?date=../../etc&hour=07":              http.StatusBadRequest,
		"/api/logs?date=2026/03/06&hour=24":             http.StatusBadRequest,
		"/api/logs?date=2026/03/06&hour=7&src_port=x":   http.StatusBadRequest,
		"/api/download?date=2026/03/06&hour=07":         http.StatusNotFound,
		"/api/download?date=2026/03/06/../../x&hour=07": http.StatusBadRequest,
	} {
		if c := do(h, "GET", target, "admin", "p", nil, "").Code; c != want {
			t.Errorf("%s: %d, want %d", target, c, want)
		}
	}
}

func TestTSASettingsCSRF(t *testing.T) {
	h, _ := testServer(t, "p")
	body := `{"provider":"freetsa"}`
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	cross := map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}
	if c := do(h, "POST", "/api/tsa-settings", "admin", "p", cross, body).Code; c != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d", c)
	}
	form := map[string]string{"Content-Type": "text/plain"}
	if c := do(h, "POST", "/api/tsa-settings", "admin", "p", form, body).Code; c != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST: %d", c)
	}
	if c := do(h, "POST", "/api/tsa-settings", "admin", "p", jsonHdr, `{"provider":"zamane"}`).Code; c != http.StatusBadRequest {
		t.Fatalf("incomplete zamane settings: %d", c)
	}
	if rec := do(h, "POST", "/api/tsa-settings", "admin", "p", jsonHdr, body); rec.Code != http.StatusOK {
		t.Fatalf("valid POST: %d %s", rec.Code, rec.Body)
	}
	if config.LoadTSASettings().Provider != config.ProviderFreeTSA {
		t.Fatal("settings not saved")
	}
}

func TestTSASettingsMasksPassword(t *testing.T) {
	h, _ := testServer(t, "p")
	config.SaveTSASettings(&config.TSASettings{Provider: "zamane", ZamanePass: "topsecret"})
	rec := do(h, "GET", "/api/tsa-settings", "admin", "p", nil, "")
	if strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatal("password leaked")
	}
}
