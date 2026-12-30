// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package webserver serves the web UI and its JSON API.
package webserver

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/backup"
	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/credit"
	"github.com/alptekinsunnetci/netio.logger/internal/dhcp"
	"github.com/alptekinsunnetci/netio.logger/internal/notify"
	"github.com/alptekinsunnetci/netio.logger/internal/users"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
)

//go:embed all:static
var staticFiles embed.FS

const maskedPassword = "********"

// Options configures the web UI. Collector, Finalizer and Writer may be nil
// (in tests); the status page then omits their sections.
type Options struct {
	Config    *config.Config
	Version   string
	Started   time.Time
	Collector interface{ Stats() collector.Stats }
	Finalizer interface {
		Status() worker.FinalizerStatus
	}
	Writer interface {
		InUse(path string) bool
		Active() string
	}
	// Users holds the accounts besides the built-in administrator; nil
	// allows only that one.
	Users *users.Store
	// Audit is the durable audit log; nil keeps events in memory only.
	Audit *audit.Log
	// Credit counts Zamane stamps against the purchased credit.
	Credit *credit.Tracker
	// Notifier sends alerts; the status page shows its channels.
	Notifier interface {
		Status() notify.Status
		Test(ctx context.Context, user string) error
	}
	// Verifier re-verifies the archives in the background.
	Verifier interface{ Status() verify.RunStatus }
	// Backup copies the archives and the audit log to BACKUP_TARGET.
	Backup interface {
		Status() backup.Status
		Trigger() bool
	}
	// DHCP is the syslog receiver of DHCP logs; nil when SYSLOG_PORT is 0.
	DHCP interface{ Stats() dhcp.Stats }
	// Restart stops the service so that its service manager starts it
	// again with the saved settings; nil when nothing would start it.
	Restart func(user string)
	Now     func() time.Time
}

type server struct {
	Options
	cfg    *config.Config
	static fs.FS
	auth   *webauth.Auth
	audit  *auditor
	verify chan struct{} // one verification at a time
	scans  chan struct{} // limits concurrent searches and exports

	storageMu   sync.Mutex // guards storage
	storage     archiveTotals
	storageScan sync.Mutex // held while the archive directory is walked
}

// Server is the web UI.
type Server struct {
	s *server
	h http.Handler
}

func (srv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { srv.h.ServeHTTP(w, r) }

// Warnings returns the problems the status page shows now, for
// notifications.
func (srv *Server) Warnings() []Warning { return srv.s.currentWarnings() }

// Handler returns the web UI handler. Everything except the login page and
// the static assets requires authentication.
func Handler(o Options) http.Handler { return New(o) }

// New returns the web UI.
func New(o Options) *Server {
	staticSub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Started.IsZero() {
		o.Started = o.Now()
	}
	if o.Audit == nil {
		o.Audit = audit.Memory()
	}
	s := &server{
		Options: o,
		cfg:     o.Config,
		static:  staticSub,
		audit:   &auditor{log: o.Audit},
		verify:  make(chan struct{}, 1),
		scans:   make(chan struct{}, maxScans),
	}
	var store webauth.UserStore
	if o.Users != nil {
		store = o.Users
	}
	s.auth = webauth.New(webauth.Options{
		User:   o.Config.WebUser,
		Pass:   o.Config.WebPass,
		Users:  store,
		Secure: o.Config.TLSEnabled(),
		Public: isPublic,
		Audit:  s.audit.record,
		Now:    o.Now,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+webauth.LoginPath, s.auth.Login)
	mux.HandleFunc("POST /api/logout", s.auth.Logout)
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("GET /api/logs", s.handleLogs)
	mux.HandleFunc("GET /api/export", s.handleExport)
	mux.HandleFunc("GET /api/nat-lookup", s.handleNatLookup)
	mux.HandleFunc("GET /api/evidence", s.handleEvidence)
	mux.HandleFunc("GET /api/dhcp", s.handleDHCP)
	mux.HandleFunc("GET /api/dhcp/export", s.handleDHCPExport)
	mux.HandleFunc("GET /api/dhcp/at", s.handleDHCPAt)
	mux.HandleFunc("GET /api/dhcp/sources", s.handleDHCPSources)
	mux.HandleFunc("GET /api/download", s.handleDownload)
	mux.HandleFunc("GET /api/archive", s.handleArchiveDay)
	mux.HandleFunc("GET /api/archive/days", s.handleArchiveDays)
	mux.HandleFunc("POST /api/verify", s.handleVerify)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/account/password", s.handleChangePassword)

	// Administrators only.
	mux.HandleFunc("GET /api/audit", adminOnly(s.handleAudit))
	mux.HandleFunc("GET /api/audit/export", adminOnly(s.handleAuditExport))
	mux.HandleFunc("POST /api/audit/verify", adminOnly(s.handleAuditVerify))
	mux.HandleFunc("GET /api/users", adminOnly(s.handleListUsers))
	mux.HandleFunc("POST /api/users", adminOnly(s.handleAddUser))
	mux.HandleFunc("PUT /api/users/{name}", adminOnly(s.handleUpdateUser))
	mux.HandleFunc("DELETE /api/users/{name}", adminOnly(s.handleDeleteUser))
	mux.HandleFunc("GET /api/tsa-settings", adminOnly(s.handleGetTSA))
	mux.HandleFunc("POST /api/tsa-settings", adminOnly(s.handleSaveTSA))
	mux.HandleFunc("POST /api/credit", adminOnly(s.handleCredit))
	mux.HandleFunc("POST /api/notify/test", adminOnly(s.handleNotifyTest))
	mux.HandleFunc("POST /api/backup/run", adminOnly(s.handleBackupRun))
	mux.HandleFunc("GET /api/server-settings", adminOnly(s.handleGetServerSettings))
	mux.HandleFunc("POST /api/server-settings", adminOnly(s.handleSaveServerSettings))
	mux.HandleFunc("POST /api/restart", adminOnly(s.handleRestart))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "Bilinmeyen API adresi")
	})

	assets := http.FileServerFS(staticSub)
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") { // no directory listings
			http.NotFound(w, r)
			return
		}
		// Set the type here: on Windows the registry can map .js to
		// text/plain, and module scripts are refused with nosniff.
		if ct, ok := assetTypes[filepath.Ext(r.URL.Path)]; ok {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Cache-Control", "no-cache")
		assets.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/assets/img/logo.svg", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /login", s.page("login.html"))
	mux.HandleFunc("GET /{$}", s.page("index.html"))
	return &Server{s: s, h: securityHeaders(crossSiteGuard(s.auth.Wrap(mux)))}
}

// crossSiteGuard refuses API requests that the browser marks as started by
// another site. The session cookie is SameSite=Lax, which browsers still
// send when another site links to a GET URL, so without this a link on
// another page could start an export or a search in the user's name.
// Requests without Sec-Fetch-Site (curl, scripts) and those the user typed
// or bookmarked ("none") are allowed.
func crossSiteGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			switch r.Header.Get("Sec-Fetch-Site") {
			case "cross-site", "same-site":
				writeError(w, http.StatusForbidden, "Geçersiz istek kaynağı")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

var assetTypes = map[string]string{
	".css": "text/css; charset=utf-8",
	".js":  "text/javascript; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
}

func isPublic(path string) bool {
	return path == "/login" || path == "/favicon.ico" || strings.HasPrefix(path, "/assets/")
}

func (s *server) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, s.static, name)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "+
			"connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleSession(w http.ResponseWriter, r *http.Request) {
	info := s.auth.Info(r)
	writeJSON(w, map[string]any{
		"user":        info.User,
		"role":        info.Role,
		"builtin":     info.Builtin,
		"method":      info.Method,
		"expires_at":  info.ExpiresAt,
		"system_id":   s.cfg.SystemID,
		"version":     s.Version,
		"server_time": s.Now().Format(time.RFC3339),
		"started":     s.Started.Format(time.RFC3339Nano), // tells a restarted service apart
		"dhcp":        s.DHCP != nil,
	})
}

// hourQuery is one hourly file.
type hourQuery struct {
	year, month, day, hour int
}

func hourOfTime(t time.Time) hourQuery {
	return hourQuery{t.Year(), int(t.Month()), t.Day(), t.Hour()}
}

func (q hourQuery) start(loc *time.Location) time.Time {
	return time.Date(q.year, time.Month(q.month), q.day, q.hour, 0, 0, 0, loc)
}

func (q hourQuery) String() string {
	return fmt.Sprintf("%04d-%02d-%02d %02d:00", q.year, q.month, q.day, q.hour)
}

// parseHour validates date=YYYY/MM/DD (or YYYY-MM-DD) and hour=0..23.
func parseHour(date, hour string) (hourQuery, error) {
	t, err := parseDate(date)
	if err != nil {
		return hourQuery{}, err
	}
	h, err := strconv.Atoi(hour)
	if err != nil || h < 0 || h > 23 {
		return hourQuery{}, errors.New("geçersiz saat")
	}
	return hourQuery{t.Year(), int(t.Month()), t.Day(), h}, nil
}

func parseDate(date string) (time.Time, error) {
	t, err := time.ParseInLocation("2006/1/2", strings.ReplaceAll(strings.TrimSpace(date), "-", "/"), time.Local)
	if err != nil {
		return time.Time{}, errors.New("geçersiz tarih")
	}
	return t, nil
}

func (q hourQuery) dayDir(root string) string {
	return filepath.Join(root, fmt.Sprintf("%04d", q.year), fmt.Sprintf("%02d", q.month), fmt.Sprintf("%02d", q.day))
}

func (q hourQuery) logPath(logDir string) string { return filepath.Join(q.dayDir(logDir), q.logName()) }
func (q hourQuery) logName() string              { return fmt.Sprintf("%02d.log", q.hour) }

func (q hourQuery) archivePath(cfg *config.Config) string {
	return worker.ArchivePath(cfg.ArchiveDir, cfg.SystemID, q.year, q.month, q.day, q.hour)
}

// maxArchiveParts bounds the search for an hour's extra archives.
const maxArchiveParts = 100

// archiveParts returns the hour's archives, oldest first. An hour normally
// has one. When records of an hour that is already archived are written
// again, for example after the clock was set back, the archiver puts them in
// NAME_2.zip, NAME_3.zip and so on.
func (s *server) archiveParts(q hourQuery) []string { return archivePartsOf(q.archivePath(s.cfg)) }

// archivePartsOf returns the archive base and its further parts that exist.
func archivePartsOf(base string) []string {
	var out []string
	for i := 1; i <= maxArchiveParts; i++ {
		path := base
		if i > 1 {
			path = strings.TrimSuffix(base, ".zip") + "_" + strconv.Itoa(i) + ".zip"
		}
		if _, err := os.Stat(path); err != nil {
			break
		}
		out = append(out, path)
	}
	return out
}

// logSources returns the files that hold the hour's records: its archives,
// then its file in the log directory if it has one. The log file is looked
// at first: it is removed only after its archive is written, so a file that
// is archived meanwhile is found in one place or the other.
func (s *server) logSources(q hourQuery) []string {
	logPath := q.logPath(s.cfg.LogDir)
	_, err := os.Stat(logPath)
	out := s.archiveParts(q)
	if err == nil {
		out = append(out, logPath)
	}
	return out
}

// openSource opens the hour's log in one of the files logSources returned.
func openSource(q hourQuery, path string) (io.ReadCloser, error) {
	if isArchive(path) {
		return viewer.OpenFromZip(path, q.logName())
	}
	return os.Open(path)
}

func isArchive(path string) bool { return strings.HasSuffix(path, ".zip") }

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	q, err := parseHour(r.URL.Query().Get("date"), r.URL.Query().Get("hour"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	part := 1
	if v := r.URL.Query().Get("part"); v != "" {
		if part, err = strconv.Atoi(v); err != nil || part < 1 || part > maxArchiveParts {
			writeError(w, http.StatusBadRequest, "geçersiz arşiv parçası")
			return
		}
	}
	parts := s.archiveParts(q)
	if part > len(parts) {
		msg := "Bu saat için imzalı arşiv henüz oluşmadı (saat kapandıktan ve zaman damgası alındıktan sonra oluşur)"
		if part > 1 {
			msg = "Bu saatin " + strconv.Itoa(part) + ". arşivi yok"
		}
		writeError(w, http.StatusNotFound, msg)
		return
	}
	path := parts[part-1]
	if r.Method != http.MethodHead {
		s.audit.record(r, webauth.User(r), "download", filepath.Base(path))
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(path)}))
	http.ServeFile(w, r, path)
}

func (s *server) handleGetTSA(w http.ResponseWriter, r *http.Request) {
	settings := *config.LoadTSASettings()
	if settings.ZamanePass != "" {
		settings.ZamanePass = maskedPassword
	}
	writeJSON(w, settings)
}

// setupHint tells where server-side settings are changed.
const setupHint = "sunucuda sudo /usr/local/sbin/netio-logger-setup reconfigure veya netio.logger tsa-config -jar komutunu kullanın"

func (s *server) handleSaveTSA(w http.ResponseWriter, r *http.Request) {
	var req config.TSASettings
	if !decodeJSON(w, r, &req) {
		return
	}
	old := config.LoadTSASettings()
	// The JAR path never comes from the request. The next timestamp runs
	// that file with Java, so a web session must not be able to point it at
	// another .jar on the server. It is set on the server itself.
	if req.ZamaneJarPath != "" && req.ZamaneJarPath != old.ZamaneJarPath {
		writeError(w, http.StatusBadRequest, "Zamane JAR yolu web arayüzünden değiştirilemez; "+setupHint)
		return
	}
	if req.Provider == config.ProviderZamane && old.ZamaneJarPath == "" {
		writeError(w, http.StatusBadRequest, "Zamane için önce JAR yolu ayarlanmalı; "+setupHint)
		return
	}
	settings := config.TSASettings{
		Provider:      req.Provider,
		ZamaneJarPath: old.ZamaneJarPath,
		ZamaneUser:    req.ZamaneUser,
		ZamanePass:    req.ZamanePass,
		ZamaneServer:  req.ZamaneServer,
		ZamanePort:    req.ZamanePort,
	}
	if settings.ZamanePass == maskedPassword || (settings.ZamanePass == "" && settings.Provider == config.ProviderZamane) {
		// Keep the stored password only for the server and user it was
		// entered for. Otherwise whoever holds a session could send it to a
		// server of their choice by changing those fields.
		switch {
		case zamaneTarget(old) == zamaneTarget(&settings):
			settings.ZamanePass = old.ZamanePass
		case settings.Provider == config.ProviderZamane && old.ZamanePass != "":
			writeError(w, http.StatusBadRequest, "Sunucu adresi, port veya kullanıcı adı değiştiği için Zamane şifresini yeniden girin")
			return
		default:
			settings.ZamanePass = ""
		}
	}
	if err := settings.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.SaveTSASettings(&settings); err != nil {
		log.Printf("Saving TSA settings failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Ayarlar kaydedilemedi")
		return
	}
	s.audit.record(r, webauth.User(r), "settings", "tsa provider="+settings.Provider)
	writeJSON(w, map[string]string{"status": "ok"})
}

// zamaneTarget is where the Zamane password is used: the client run and the
// account and server it signs in to. The JAR path is part of it for
// settings changed on the server.
func zamaneTarget(s *config.TSASettings) [4]string {
	port := s.ZamanePort
	if port == "" {
		port = "80" // the default the client uses
	}
	return [4]string{s.ZamaneJarPath, s.ZamaneUser, s.ZamaneServer, port}
}

// decodeJSON reads a same-origin JSON request body into v. On failure it
// writes the error response and returns false.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !webauth.SameOrigin(r) {
		writeError(w, http.StatusForbidden, "Geçersiz istek kaynağı")
		return false
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type application/json olmalı")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "Geçersiz veri")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("Writing JSON response failed: %v", err)
	}
}

// writeError sends {"error": msg}. The web UI shows msg as it is.
func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
