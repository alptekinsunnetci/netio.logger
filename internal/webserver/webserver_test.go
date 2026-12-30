// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/models"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
)

const header = models.CSVHeader + "\n"

type fakeCollector struct{ st collector.Stats }

func (f *fakeCollector) Stats() collector.Stats { return f.st }

type fakeFinalizer struct{ st worker.FinalizerStatus }

func (f *fakeFinalizer) Status() worker.FinalizerStatus { return f.st }

type fakeWriter struct{ active string }

func (f *fakeWriter) InUse(p string) bool { return filepath.Clean(p) == f.active }
func (f *fakeWriter) Active() string      { return f.active }

type env struct {
	h   http.Handler
	cfg *config.Config
	now time.Time
}

func testServer(t *testing.T, pass string) (http.Handler, *config.Config) {
	e := newEnv(t, pass, nil)
	return e.h, e.cfg
}

func newEnv(t *testing.T, pass string, tweak func(o *Options)) *env {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir) // tsa_settings.json is relative to the working directory
	cfg := &config.Config{
		LogDir: filepath.Join(dir, "logs"), ArchiveDir: filepath.Join(dir, "archive"),
		SystemID: "sys", WebUser: "admin", WebPass: pass, ListenPort: 2055, WebPort: 8080, MetricsPort: 8081,
	}
	writeLog(t, cfg, "2026/03/06/07.log", header+
		"2026-03-06 07:00:01,10.0.0.1,1000,1.1.1.1,53,UDP,100,1,,,,\n"+
		"2026-03-06 07:00:02,10.0.0.2,1001,1.1.1.1,53,UDP,100,1,203.0.113.5,40001,,\n")
	e := &env{cfg: cfg, now: time.Date(2026, 3, 6, 12, 30, 0, 0, time.Local)}
	o := Options{Config: cfg, Version: "v-test", Now: func() time.Time { return e.now }}
	if tweak != nil {
		tweak(&o)
	}
	e.h = Handler(o)
	return e
}

func writeLog(t *testing.T, cfg *config.Config, rel, content string) string {
	t.Helper()
	path := filepath.Join(cfg.LogDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeMeta writes a valid v2 .meta for a log file, as the writer would.
func writeMeta(t *testing.T, path string) {
	t.Helper()
	c, err := chain.ScanFile(path, chain.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	m := &chain.Meta{Version: chain.MetaVersion, Algorithm: chain.Algorithm, SystemID: "sys",
		PrevHash: chain.Hash{}.String(), HourHash: c.Sum().String(), Records: c.Count(), Timestamp: 1772780400}
	if err := chain.WriteMeta(path+".meta", m); err != nil {
		t.Fatal(err)
	}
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

func get(t *testing.T, h http.Handler, target string, out any) *httptest.ResponseRecorder {
	t.Helper()
	rec := do(h, "GET", target, "admin", "p", nil, "")
	if out != nil {
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", target, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("GET %s: %v in %s", target, err, rec.Body)
		}
	}
	return rec
}

var jsonHdr = map[string]string{"Content-Type": "application/json"}

func TestPagesAndAuth(t *testing.T) {
	h, _ := testServer(t, "s3cret")
	rec := do(h, "GET", "/", "", "", nil, "")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("no credentials: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if c := do(h, "GET", "/", "admin", "wrong", nil, "").Code; c != http.StatusSeeOther {
		t.Fatalf("wrong password: %d", c)
	}
	if c := do(h, "GET", "/api/logs", "admin", "wrong", nil, "").Code; c != http.StatusUnauthorized {
		t.Fatalf("api with wrong password: %d", c)
	}
	rec = do(h, "GET", "/", "admin", "s3cret", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>netio.logger") {
		t.Fatalf("valid credentials: %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers missing: %q", csp)
	}

	for path, want := range map[string]int{
		"/login":               http.StatusOK,
		"/assets/css/app.css":  http.StatusOK,
		"/assets/js/main.js":   http.StatusOK,
		"/assets/img/logo.svg": http.StatusOK,
		"/assets/":             http.StatusNotFound,
		"/assets/js/":          http.StatusNotFound,
		"/favicon.ico":         http.StatusMovedPermanently,
		"/api/nope":            http.StatusUnauthorized,
	} {
		if c := do(h, "GET", path, "", "", nil, "").Code; c != want {
			t.Errorf("GET %s without login: %d, want %d", path, c, want)
		}
	}
	// Module scripts are refused unless served with a JavaScript type.
	for path, want := range map[string]string{
		"/assets/js/main.js":   "text/javascript",
		"/assets/css/app.css":  "text/css",
		"/assets/img/logo.svg": "image/svg+xml",
	} {
		if ct := do(h, "GET", path, "", "", nil, "").Header().Get("Content-Type"); !strings.HasPrefix(ct, want) {
			t.Errorf("GET %s: Content-Type %q, want %s", path, ct, want)
		}
	}
	if c := do(h, "GET", "/api/nope", "admin", "s3cret", nil, "").Code; c != http.StatusNotFound {
		t.Errorf("unknown api: %d", c)
	}

	empty, _ := testServer(t, "")
	if c := do(empty, "GET", "/api/session", "admin", "", nil, "").Code; c != http.StatusUnauthorized {
		t.Fatalf("empty password must never authenticate: %d", c)
	}
}

func TestLoginSession(t *testing.T) {
	h, _ := testServer(t, "p")
	rec := do(h, "POST", "/api/login", "", "", jsonHdr, `{"username":"admin","password":"p"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies: %v", cookies)
	}
	req := httptest.NewRequest("GET", "/api/session", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var s struct {
		User, Method, Version string
		SystemID              string `json:"system_id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &s)
	if rec.Code != http.StatusOK || s.User != "admin" || s.Method != "session" || s.SystemID != "sys" || s.Version != "v-test" {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
}

type logsResponse struct {
	Records      []map[string]any `json:"records"`
	Total        int              `json:"total"`
	Page         int              `json:"page"`
	TotalPages   int              `json:"total_pages"`
	FilesRead    int              `json:"files_read"`
	FilesMissing int              `json:"files_missing"`
	FilesSkipped int              `json:"files_skipped"`
	From, To     string
}

func TestLogsByHour(t *testing.T) {
	h, _ := testServer(t, "p")
	var resp logsResponse
	get(t, h, "/api/logs?date=2026/3/6&hour=7&src_ip=10.0.0.0/24&page=5&page_size=1", &resp)
	if resp.Total != 2 || resp.TotalPages != 2 || resp.Page != 2 || len(resp.Records) != 1 || resp.Records[0]["src_ip"] != "10.0.0.2" {
		t.Fatalf("unexpected response %+v", resp)
	}
	for target, want := range map[string]int{
		"/api/logs?date=2026-03-06&hour=07":           http.StatusOK,
		"/api/logs?date=2026/03/06&hour=08":           http.StatusNotFound,
		"/api/logs?date=2026/13/06&hour=07":           http.StatusBadRequest,
		"/api/logs?date=../../etc&hour=07":            http.StatusBadRequest,
		"/api/logs?date=2026/03/06&hour=24":           http.StatusBadRequest,
		"/api/logs?date=2026/03/06&hour=7&src_port=x": http.StatusBadRequest,
		"/api/logs":                                     http.StatusBadRequest,
		"/api/download?date=2026/03/06&hour=07":         http.StatusNotFound,
		"/api/download?date=2026/03/06/../../x&hour=07": http.StatusBadRequest,
	} {
		if c := get(t, h, target, nil).Code; c != want {
			t.Errorf("%s: %d, want %d", target, c, want)
		}
	}
	rec := get(t, h, "/api/logs?date=2026/03/06&hour=7&proto=xyz", nil)
	if !strings.Contains(rec.Body.String(), `"error":"geçersiz protokol`) {
		t.Fatalf("error body: %s", rec.Body)
	}
}

func TestLogsByRange(t *testing.T) {
	h, cfg := testServer(t, "p")
	// A record of 07:59:59 written just after 08:00 is in the 08 file.
	writeLog(t, cfg, "2026/03/06/08.log", header+
		"2026-03-06 07:59:59,10.0.0.9,2000,198.51.100.7,443,TCP,10,1,203.0.113.5,40009,,\n"+
		"2026-03-06 08:00:00,10.0.0.9,2001,198.51.100.7,443,TCP,10,1,203.0.113.5,40010,,\n")

	var resp logsResponse
	get(t, h, "/api/logs?from=2026-03-06T07:00:00&to=2026-03-06T07:59:59", &resp)
	if resp.Total != 3 || resp.FilesRead != 2 || resp.From != "2026-03-06 07:00:00" || resp.To != "2026-03-06 07:59:59" {
		t.Fatalf("hour as range: %+v", resp)
	}
	get(t, h, "/api/logs?from=2026-03-06T07:00:02&to=2026-03-06T08:00:00&ip=203.0.113.5", &resp)
	if resp.Total != 3 {
		t.Fatalf("NAT address on any side: %+v", resp)
	}
	get(t, h, "/api/logs?from=2026-03-06T07:00&to=2026-03-06T07:00:01", &resp)
	if resp.Total != 1 || resp.FilesRead != 1 {
		t.Fatalf("narrow window: %+v", resp)
	}
	get(t, h, "/api/logs?from=2026-03-06T00:00:00&to=2026-03-06T23:59:59&proto=tcp", &resp)
	// It is 12:30: hours 00-12 without 07 and 08 are missing. Later hours and
	// the next day's first hour, read only for late records, do not count.
	if resp.Total != 2 || resp.FilesRead != 2 || resp.FilesMissing != 11 {
		t.Fatalf("whole day: %+v", resp)
	}
	for _, bad := range []string{
		"from=2026-03-06T08:00:00&to=2026-03-06T07:00:00",
		"from=2026-03-05T07:00:00&to=2026-03-06T07:00:01",
		"from=2026-03-06&to=2026-03-06T07:00:00",
		"from=2026-03-06T07:00:00",
	} {
		if c := get(t, h, "/api/logs?"+bad, nil).Code; c != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, c)
		}
	}
}

func TestExport(t *testing.T) {
	h, cfg := testServer(t, "p")
	writeLog(t, cfg, "2026/03/06/08.log",
		"time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets\n"+ // older format
			"2026-03-06 08:00:00,10.0.0.9,2001,198.51.100.7,443,TCP,10,1\n")
	rec := get(t, h, "/api/export?from=2026-03-06T07:00:00&to=2026-03-06T08:30:00&port=53", nil)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("export: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "netio_sys_20260306-070000_20260306-083000.csv") {
		t.Fatalf("file name: %q", cd)
	}
	want := header +
		"2026-03-06 07:00:01,10.0.0.1,1000,1.1.1.1,53,UDP,100,1,,,,,,,,,\n" +
		"2026-03-06 07:00:02,10.0.0.2,1001,1.1.1.1,53,UDP,100,1,203.0.113.5,40001,,,,,,,\n"
	if rec.Body.String() != want {
		t.Fatalf("csv:\n%s", rec.Body)
	}
	rec = get(t, h, "/api/export?from=2026-03-06T08:00:00&to=2026-03-06T08:00:00", nil)
	if !strings.HasSuffix(rec.Body.String(), "2026-03-06 08:00:00,10.0.0.9,2001,198.51.100.7,443,TCP,10,1,,,,,,,,,\n") {
		t.Fatalf("legacy line not padded:\n%s", rec.Body)
	}
	if c := get(t, h, "/api/export?date=2026/03/06&hour=09", nil).Code; c != http.StatusNotFound {
		t.Fatalf("missing hour: %d", c)
	}
}

// writeBadArchive archives an hour whose log fails its CRC check, so reading
// it returns an error after all of its content.
func writeBadArchive(t *testing.T, cfg *config.Config, hour int, content string) {
	t.Helper()
	path := worker.ArchivePath(cfg.ArchiveDir, cfg.SystemID, 2026, 3, 6, hour)
	os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	n := uint64(len(content))
	w, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("%02d.log", hour), Method: zip.Store,
		CRC32: 1, CompressedSize64: n, UncompressedSize64: n})
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(content))
	zw.Close()
	f.Close()
}

func TestExportReadError(t *testing.T) {
	h, cfg := testServer(t, "p")
	writeBadArchive(t, cfg, 9, header+"2026-03-06 09:00:01,10.0.0.1,1000,192.0.2.1,53,UDP,100,1,,,,\n")
	// Nothing was sent yet: a proper error instead of a short file.
	rec := get(t, h, "/api/export?from=2026-03-06T09:00:00&to=2026-03-06T09:30:00", nil)
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Disposition") != "" {
		t.Fatalf("export of a damaged file: %d %q %s", rec.Code, rec.Header().Get("Content-Disposition"), rec.Body)
	}

	// Part of the file was sent: the connection is aborted.
	var big strings.Builder
	big.WriteString(header)
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&big, "2026-03-06 10:%02d:%02d,10.0.0.1,%d,192.0.2.1,53,UDP,100,1,,,,\n", i/60%60, i%60, 1000+i)
	}
	writeBadArchive(t, cfg, 10, big.String())
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Fatalf("partial export: recovered %v, want http.ErrAbortHandler", p)
		}
	}()
	get(t, h, "/api/export?from=2026-03-06T10:00:00&to=2026-03-06T10:59:59", nil)
	t.Fatal("partial export finished normally")
}

func TestCrossSiteAPI(t *testing.T) {
	h, _ := testServer(t, "p")
	for site, want := range map[string]int{
		"":            http.StatusOK,
		"none":        http.StatusOK,
		"same-origin": http.StatusOK,
		"same-site":   http.StatusForbidden,
		"cross-site":  http.StatusForbidden,
	} {
		hdr := map[string]string{}
		if site != "" {
			hdr["Sec-Fetch-Site"] = site
		}
		if rec := do(h, "GET", "/api/export?date=2026/03/06&hour=07", "admin", "p", hdr, ""); rec.Code != want {
			t.Errorf("Sec-Fetch-Site %q: %d, want %d", site, rec.Code, want)
		}
	}
	// Pages are not affected: a link from another site still opens the UI.
	if rec := do(h, "GET", "/login", "", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, ""); rec.Code != http.StatusOK {
		t.Fatalf("login page from another site: %d", rec.Code)
	}
}

func TestScanStopsWhenClientLeaves(t *testing.T) {
	h, _ := testServer(t, "p")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("GET", "/api/logs?from=2026-03-06T07:00:00&to=2026-03-06T08:00:00", nil).WithContext(ctx)
	req.SetBasicAuth("admin", "p")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "records") {
		t.Fatalf("search ran for a client that left: %d %s", rec.Code, rec.Body)
	}
}

func writeArchive(t *testing.T, cfg *config.Config, hour int, files map[string]string) string {
	t.Helper()
	path := worker.ArchivePath(cfg.ArchiveDir, cfg.SystemID, 2026, 3, 6, hour)
	os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, _ := zw.Create(name)
		w.Write([]byte(content))
	}
	zw.Close()
	f.Close()
	return path
}

func TestArchivePage(t *testing.T) {
	var active string
	e := newEnv(t, "p", func(o *Options) {
		active = filepath.Join(o.Config.LogDir, "2026", "03", "06", "12.log")
		o.Writer = &fakeWriter{active: active}
	})
	writeMeta(t, filepath.Join(e.cfg.LogDir, "2026", "03", "06", "07.log"))
	signed := writeLog(t, e.cfg, "2026/03/06/08.log", header)
	os.WriteFile(signed+".tsr", []byte("x"), 0o644)
	writeArchive(t, e.cfg, 9, map[string]string{
		"09.log":      header,
		"09.log.meta": `{"version":2,"algorithm":"sha256-chain-v2","system_id":"sys","hour_hash":"abc","records":42,"timestamp":1772784000}`,
		"09.log.zd":   "token",
	})
	writeLog(t, e.cfg, "2026/03/06/12.log", header)

	var resp struct {
		Date    string
		Records int64
		Counts  map[string]int
		Hours   []hourInfo
	}
	get(t, e.h, "/api/archive?date=2026-03-06", &resp)
	if len(resp.Hours) != 24 || resp.Date != "2026-03-06" {
		t.Fatalf("%+v", resp)
	}
	h := resp.Hours
	if h[7].Status != hourPending || h[7].Records == nil || *h[7].Records != 2 || h[7].HourHash == "" {
		t.Errorf("pending hour: %+v", h[7])
	}
	if h[8].Status != hourSigned || h[8].TSA != "rfc3161" {
		t.Errorf("signed hour: %+v", h[8])
	}
	if h[9].Status != hourArchived || h[9].TSA != "zamane" || *h[9].Records != 42 || h[9].Archive != "sys_2026030609.zip" {
		t.Errorf("archived hour: %+v", h[9])
	}
	if h[12].Status != hourActive || h[11].Status != hourMissing || h[13].Status != hourFuture {
		t.Errorf("active/missing/future: %s %s %s", h[12].Status, h[11].Status, h[13].Status)
	}
	if resp.Records != 44 || resp.Counts[hourFuture] != 11 {
		t.Errorf("summary: %d records, counts %v", resp.Records, resp.Counts)
	}

	var days struct {
		Month string
		Days  []struct{ Day, Archives, Logs int }
	}
	get(t, e.h, "/api/archive/days?month=2026-03", &days)
	if len(days.Days) != 1 || days.Days[0].Day != 6 || days.Days[0].Archives != 1 || days.Days[0].Logs != 3 {
		t.Fatalf("days: %+v", days)
	}
	if c := get(t, e.h, "/api/archive?date=x", nil).Code; c != http.StatusBadRequest {
		t.Fatalf("bad date: %d", c)
	}
}

func TestVerify(t *testing.T) {
	e := newEnv(t, "p", func(o *Options) {
		o.Writer = &fakeWriter{active: filepath.Join(o.Config.LogDir, "2026", "03", "06", "12.log")}
	})
	path := filepath.Join(e.cfg.LogDir, "2026", "03", "06", "07.log")
	writeMeta(t, path)
	verifyHour := func(hour string) (int, map[string]any) {
		rec := do(e.h, "POST", "/api/verify", "admin", "p", jsonHdr, `{"date":"2026-03-06","hour":`+hour+`}`)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := verifyHour("7")
	if code != http.StatusOK || out["ok"] != true || out["path"] != "07.log" {
		t.Fatalf("valid file: %d %v", code, out)
	}

	os.WriteFile(path, []byte(header+"2026-03-06 07:00:01,10.0.0.1,1000,1.1.1.1,53,UDP,999,1,,,,\n"), 0o644)
	if code, out = verifyHour("7"); code != http.StatusOK || out["ok"] != false {
		t.Fatalf("tampered file: %d %v", code, out)
	}
	writeLog(t, e.cfg, "2026/03/06/12.log", header)
	if code, _ = verifyHour("12"); code != http.StatusConflict {
		t.Fatalf("file being written: %d", code)
	}
	if code, _ = verifyHour("13"); code != http.StatusNotFound {
		t.Fatalf("missing hour: %d", code)
	}
	cross := map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}
	if c := do(e.h, "POST", "/api/verify", "admin", "p", cross, `{"date":"2026-03-06","hour":7}`).Code; c != http.StatusForbidden {
		t.Fatalf("cross-site verify: %d", c)
	}
}

// An hour written again after it was archived gets a second archive, _2.
// Search, the archive page, download and verification all see it.
func TestExtraArchive(t *testing.T) {
	h, cfg := testServer(t, "p")
	base := writeArchive(t, cfg, 9, map[string]string{"09.log": header +
		"2026-03-06 09:10:00,10.0.0.1,1000,192.0.2.1,53,UDP,100,1,,,,\n"})
	second := strings.TrimSuffix(base, ".zip") + "_2.zip"
	os.Rename(writeArchive(t, cfg, 10, map[string]string{"09.log": header +
		"2026-03-06 09:20:00,10.0.0.2,1001,192.0.2.1,53,UDP,100,1,,,,\n"}), second)

	var resp logsResponse
	get(t, h, "/api/logs?from=2026-03-06T09:00:00&to=2026-03-06T09:59:59", &resp)
	if resp.Total != 2 || resp.FilesRead != 2 {
		t.Fatalf("search over both archives: %+v", resp)
	}
	get(t, h, "/api/logs?date=2026/03/06&hour=09", &resp)
	if resp.Total != 2 {
		t.Fatalf("hour search over both archives: %+v", resp)
	}

	var day struct {
		Hours []hourInfo `json:"hours"`
	}
	get(t, h, "/api/archive?date=2026-03-06", &day)
	if x := day.Hours[9]; x.Status != hourArchived || x.Archives != 2 || x.Archive != filepath.Base(base) {
		t.Fatalf("archive page: %+v", x)
	}

	rec := get(t, h, "/api/download?date=2026/03/06&hour=09&part=2", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), filepath.Base(second)) {
		t.Fatalf("download of the second archive: %d %q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
	for _, part := range []string{"3", "0", "x"} {
		if c := get(t, h, "/api/download?date=2026/03/06&hour=09&part="+part, nil).Code; c == http.StatusOK {
			t.Fatalf("part=%s: %d", part, c)
		}
	}

	rec = do(h, "POST", "/api/verify", "admin", "p", jsonHdr, `{"date":"2026-03-06","hour":9}`)
	var v struct {
		Path    string           `json:"path"`
		Reports []map[string]any `json:"reports"`
	}
	json.Unmarshal(rec.Body.Bytes(), &v)
	if rec.Code != http.StatusOK || v.Path != filepath.Base(base)+", "+filepath.Base(second) || len(v.Reports) != 2 {
		t.Fatalf("verify both archives: %d %s", rec.Code, rec.Body)
	}
}

func TestStatus(t *testing.T) {
	var now time.Time
	e := newEnv(t, "p", func(o *Options) {
		now = o.Now()
		o.Started = now.Add(-time.Hour)
		o.Collector = &fakeCollector{collector.Stats{
			Port: 2055, Packets: 10, Flows: 0,
			History: make([]collector.Sample, 10),
			Exporters: []collector.ExporterStats{
				{Addr: "192.0.2.1", Allowed: true, LastSeen: now, Flows: 100},
				{Addr: "198.51.100.9", Allowed: false, LastSeen: now.Add(-time.Minute)},
			},
		}}
		o.Finalizer = &fakeFinalizer{worker.FinalizerStatus{LastTimestampErr: "connection refused", LastFailure: now}}
	})
	e.cfg.RetentionDays = 100
	var st struct {
		Version   string
		Warnings  []Warning
		Storage   storageStatus
		Config    map[string]any
		Collector *collector.Stats
	}
	rec := get(t, e.h, "/api/status", &st)
	if strings.Contains(rec.Body.String(), `"p"`) || strings.Contains(strings.ToLower(rec.Body.String()), "web_pass") {
		t.Fatal("status must not expose the password")
	}
	if st.Version != "v-test" || st.Storage.PendingFiles != 1 || st.Storage.OldestPending != "2026/03/06/07.log" ||
		st.Collector == nil || len(st.Collector.Exporters) != 2 || st.Config["system_id"] != "sys" {
		t.Fatalf("status: %s", rec.Body)
	}
	var msgs []string
	for _, w := range st.Warnings {
		msgs = append(msgs, w.Level+": "+w.Message)
	}
	all := strings.Join(msgs, "\n")
	for _, want := range []string{
		"error: Zaman damgası alınamıyor: connection refused",
		"198.51.100.9 adresinden gelen paketler izin listesinde",
		"Son 10 dakikada hiç akış kaydedilmedi",
		"warn: Saklama süresi 100 gün",
		"info: Web arayüzü HTTPS olmadan",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing warning %q in:\n%s", want, all)
		}
	}
	if !strings.HasPrefix(msgs[0], "error:") {
		t.Errorf("errors must come first:\n%s", all)
	}
}

func TestStatusZamaneCredit(t *testing.T) {
	e := newEnv(t, "p", func(o *Options) {
		o.Finalizer = &fakeFinalizer{worker.FinalizerStatus{
			LastTimestampErr: "zamane rejected the request: PKI status 2: 12345 musterisinin kredisi yetersiz!",
			LastFailure:      o.Now(),
		}}
	})
	var st struct{ Warnings []Warning }
	get(t, e.h, "/api/status", &st)
	if len(st.Warnings) == 0 || st.Warnings[0].Level != "error" ||
		!strings.HasPrefix(st.Warnings[0].Message, "Zamane zaman damgası kredisi tükendi (") ||
		!strings.Contains(st.Warnings[0].Message, "kredisi yetersiz!") ||
		!strings.Contains(st.Warnings[0].Message, "Kamu SM hesabınıza kredi yükleyin") {
		t.Fatalf("warnings: %+v", st.Warnings)
	}
}

func TestStatusZamaneRejected(t *testing.T) {
	e := newEnv(t, "p", func(o *Options) {
		o.Finalizer = &fakeFinalizer{worker.FinalizerStatus{
			LastTimestampErr: "zamane rejected the request: PKI status 2 (no reason given)",
			LastFailure:      o.Now(),
		}}
	})
	var st struct{ Warnings []Warning }
	get(t, e.h, "/api/status", &st)
	if len(st.Warnings) == 0 || st.Warnings[0].Key != "tsa" || st.Warnings[0].Level != "error" ||
		!strings.HasPrefix(st.Warnings[0].Message, "Zamane zaman damgası isteğini reddetti (zamane rejected the request: PKI status 2 (no reason given))") ||
		!strings.Contains(st.Warnings[0].Message, "journalctl -u netio-logger") {
		t.Fatalf("warnings: %+v", st.Warnings)
	}
}

func TestAuditLog(t *testing.T) {
	h, _ := testServer(t, "p")
	get(t, h, "/api/logs?date=2026/03/06&hour=07&ip=10.0.0.1", nil)
	do(h, "POST", "/api/login", "", "", jsonHdr, `{"username":"admin","password":"bad"}`)
	var resp struct{ Events []audit.Event }
	get(t, h, "/api/audit", &resp)
	if len(resp.Events) != 2 || resp.Events[0].Action != "login_failed" || resp.Events[1].Action != "query" ||
		resp.Events[1].User != "admin" || resp.Events[1].Role != "admin" || !strings.Contains(resp.Events[1].Detail, `ip="10.0.0.1"`) {
		t.Fatalf("audit: %+v", resp.Events)
	}

	// A user name from a failed login is attacker controlled.
	a := &auditor{log: audit.Memory()}
	r := httptest.NewRequest("GET", "/", nil)
	a.record(r, "evil\nWeb audit: action=login user=\"admin\"\r\x1b[2J"+strings.Repeat("x", 100), "login_failed", "")
	if u := a.log.Recent(1)[0].User; strings.ContainsAny(u, "\n\r\x1b") || utf8.RuneCountInString(u) != maxAuditUser || !strings.HasSuffix(u, "…") {
		t.Fatalf("user not clipped: %q", u)
	}
	// limit is capped at the buffer size.
	get(t, h, "/api/audit?limit=999999999", &resp)
	if len(resp.Events) > 500 {
		t.Fatalf("limit not capped: %d", len(resp.Events))
	}
}

func TestTSASettingsCSRF(t *testing.T) {
	h, _ := testServer(t, "p")
	body := `{"provider":"freetsa"}`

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

// The stored Zamane password is only kept for the target it was entered for.
func TestTSASettingsPasswordTarget(t *testing.T) {
	h, _ := testServer(t, "p")
	jar, _ := filepath.Abs("client.jar")
	os.WriteFile(jar, []byte("x"), 0o644)
	config.SaveTSASettings(&config.TSASettings{Provider: "zamane", ZamaneJarPath: jar, ZamaneUser: "u",
		ZamanePass: "topsecret", ZamaneServer: "http://zd.kamusm.gov.tr"})
	save := func(server, user, pass, provider string) int {
		body, _ := json.Marshal(config.TSASettings{Provider: provider, ZamaneJarPath: jar, ZamaneUser: user,
			ZamanePass: pass, ZamaneServer: server, ZamanePort: "80"})
		return do(h, "POST", "/api/tsa-settings", "admin", "p", jsonHdr, string(body)).Code
	}
	// Unchanged target, port "" stored and "80" sent: kept.
	if c := save("http://zd.kamusm.gov.tr", "u", "", "zamane"); c != http.StatusOK || config.LoadTSASettings().ZamanePass != "topsecret" {
		t.Fatalf("unchanged target: %d %q", c, config.LoadTSASettings().ZamanePass)
	}
	for name, c := range map[string]int{
		"new server": save("http://203.0.113.9", "u", "", "zamane"),
		"new user":   save("http://zd.kamusm.gov.tr", "other", maskedPassword, "zamane"),
	} {
		if c != http.StatusBadRequest {
			t.Errorf("%s with the stored password: %d", name, c)
		}
	}
	if got := config.LoadTSASettings(); got.ZamanePass != "topsecret" || got.ZamaneServer != "http://zd.kamusm.gov.tr" {
		t.Fatalf("refused change was saved: %+v", got)
	}
	// Moving away to FreeTSA with a new target drops the password.
	if c := save("http://203.0.113.9", "u", maskedPassword, "freetsa"); c != http.StatusOK || config.LoadTSASettings().ZamanePass != "" {
		t.Fatalf("FreeTSA with a new Zamane target: %d %q", c, config.LoadTSASettings().ZamanePass)
	}
	// A newly entered password is accepted for a new target.
	if c := save("http://203.0.113.9", "u", "fresh", "zamane"); c != http.StatusOK || config.LoadTSASettings().ZamanePass != "fresh" {
		t.Fatalf("new password: %d", c)
	}
}

// The JAR is run with Java, so its path cannot be set from the web UI.
func TestTSASettingsJarPathServerOnly(t *testing.T) {
	h, _ := testServer(t, "p")
	post := func(jar string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(config.TSASettings{Provider: "zamane", ZamaneJarPath: jar, ZamaneUser: "u",
			ZamanePass: "pw", ZamaneServer: "http://zd.kamusm.gov.tr"})
		return do(h, "POST", "/api/tsa-settings", "admin", "p", jsonHdr, string(body))
	}
	other, _ := filepath.Abs("other.jar")
	os.WriteFile(other, []byte("x"), 0o644)
	// No JAR configured on the server yet: Zamane cannot be chosen.
	if rec := post(""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reconfigure") {
		t.Fatalf("no JAR configured: %d %s", rec.Code, rec.Body)
	}
	if rec := post(other); rec.Code != http.StatusBadRequest || config.LoadTSASettings().ZamaneJarPath != "" {
		t.Fatalf("JAR path from the web: %d %s", rec.Code, rec.Body)
	}

	jar, _ := filepath.Abs("client.jar")
	os.WriteFile(jar, []byte("x"), 0o644)
	config.SaveTSASettings(&config.TSASettings{Provider: "freetsa", ZamaneJarPath: jar})
	if rec := post(other); rec.Code != http.StatusBadRequest || config.LoadTSASettings().ZamaneJarPath != jar {
		t.Fatalf("other JAR path: %d %s", rec.Code, rec.Body)
	}
	// The stored path is used when the request repeats it or leaves it out.
	for _, sent := range []string{jar, ""} {
		if rec := post(sent); rec.Code != http.StatusOK {
			t.Fatalf("stored JAR path (sent %q): %d %s", sent, rec.Code, rec.Body)
		}
		if got := config.LoadTSASettings(); got.Provider != "zamane" || got.ZamaneJarPath != jar {
			t.Fatalf("saved: %+v", got)
		}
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
