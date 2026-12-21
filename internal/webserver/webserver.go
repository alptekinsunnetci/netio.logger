// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package webserver serves the log viewer UI and its JSON API.
package webserver

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
)

//go:embed all:static
var staticFiles embed.FS

const maskedPassword = "********"

// Handler returns the web UI handler, protected by Basic authentication.
func Handler(cfg *config.Config) http.Handler {
	staticSub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	s := &server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/logs", s.handleLogs)
	mux.HandleFunc("GET /api/download", s.handleDownload)
	mux.HandleFunc("GET /api/tsa-settings", s.handleGetTSA)
	mux.HandleFunc("POST /api/tsa-settings", s.handleSaveTSA)
	mux.Handle("GET /", http.FileServer(http.FS(staticSub)))
	return securityHeaders(webauth.BasicAuth(mux, cfg.WebUser, cfg.WebPass))
}

type server struct {
	cfg *config.Config
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// hourQuery is the date and hour selected in the UI.
type hourQuery struct {
	year, month, day, hour int
}

// parseHour validates date=YYYY/MM/DD (or YYYY-MM-DD) and hour=0..23.
func parseHour(date, hour string) (hourQuery, error) {
	t, err := time.Parse("2006/1/2", strings.ReplaceAll(date, "-", "/"))
	if err != nil {
		return hourQuery{}, errors.New("geçersiz tarih")
	}
	h, err := strconv.Atoi(hour)
	if err != nil || h < 0 || h > 23 {
		return hourQuery{}, errors.New("geçersiz saat")
	}
	return hourQuery{t.Year(), int(t.Month()), t.Day(), h}, nil
}

func (q hourQuery) logPath(logDir string) string {
	return filepath.Join(logDir, fmt.Sprintf("%04d", q.year), fmt.Sprintf("%02d", q.month),
		fmt.Sprintf("%02d", q.day), q.logName())
}

func (q hourQuery) logName() string { return fmt.Sprintf("%02d.log", q.hour) }

func (q hourQuery) archivePath(cfg *config.Config) string {
	return worker.ArchivePath(cfg.ArchiveDir, cfg.SystemID, q.year, q.month, q.day, q.hour)
}

// openLog opens the hour's log file, from the log directory if it has not
// been archived yet, otherwise from its ZIP archive.
func (s *server) openLog(q hourQuery) (io.ReadCloser, error) {
	f, err := os.Open(q.logPath(s.cfg.LogDir))
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	rc, err := viewer.OpenFromZip(q.archivePath(s.cfg), q.logName())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	return rc, err
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	q, err := parseHour(qs.Get("date"), qs.Get("hour"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	filter, err := viewer.ParseFilter(viewer.Query{
		SrcIP: qs.Get("src_ip"), SrcPort: qs.Get("src_port"),
		DstIP: qs.Get("dst_ip"), DstPort: qs.Get("dst_port"),
		NatIP: qs.Get("nat_ip"), NatPort: qs.Get("nat_port"),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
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

	user, _, _ := r.BasicAuth()
	log.Printf("Web query by %q from %s: %04d-%02d-%02d %02d:00 src=%q:%q dst=%q:%q nat=%q:%q",
		user, r.RemoteAddr, q.year, q.month, q.day, q.hour,
		qs.Get("src_ip"), qs.Get("src_port"), qs.Get("dst_ip"), qs.Get("dst_port"),
		qs.Get("nat_ip"), qs.Get("nat_port"))

	read := func(page int) ([]viewer.FlowRecord, int, error) {
		rc, err := s.openLog(q)
		if err != nil {
			return nil, 0, err
		}
		defer rc.Close()
		return viewer.ReadPage(rc, filter, (page-1)*pageSize, pageSize)
	}
	records, total, err := read(page)
	totalPages := max(1, (total+pageSize-1)/pageSize)
	if err == nil && page > totalPages {
		page = totalPages
		records, total, err = read(page)
	}
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "Bu saat için log dosyası bulunamadı", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("Web query failed: %v", err)
		http.Error(w, "Log dosyası okunamadı", http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"records":     records,
		"total":       total,
		"page":        page,
		"page_size":   pageSize,
		"total_pages": totalPages,
	})
}

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	q, err := parseHour(r.URL.Query().Get("date"), r.URL.Query().Get("hour"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	path := q.archivePath(s.cfg)
	if _, err := os.Stat(path); err != nil {
		http.Error(w, "Bu saat için imzalı arşiv henüz oluşmadı (saat kapandıktan ve zaman damgası alındıktan sonra oluşur)", http.StatusNotFound)
		return
	}
	user, _, _ := r.BasicAuth()
	log.Printf("Archive download by %q from %s: %s", user, r.RemoteAddr, path)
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

func (s *server) handleSaveTSA(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "Geçersiz istek kaynağı", http.StatusForbidden)
		return
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		http.Error(w, "Content-Type application/json olmalı", http.StatusUnsupportedMediaType)
		return
	}
	var settings config.TSASettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&settings); err != nil {
		http.Error(w, "Geçersiz veri", http.StatusBadRequest)
		return
	}
	if settings.ZamanePass == maskedPassword || (settings.ZamanePass == "" && settings.Provider == config.ProviderZamane) {
		settings.ZamanePass = config.LoadTSASettings().ZamanePass
	}
	if err := settings.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := config.SaveTSASettings(&settings); err != nil {
		log.Printf("Saving TSA settings failed: %v", err)
		http.Error(w, "Ayarlar kaydedilemedi", http.StatusInternalServerError)
		return
	}
	user, _, _ := r.BasicAuth()
	log.Printf("TSA settings changed by %q from %s: provider=%s", user, r.RemoteAddr, settings.Provider)
	writeJSON(w, map[string]string{"status": "ok"})
}

// sameOrigin rejects cross-site requests (CSRF). Browsers send Origin on
// POST requests; requests without it (e.g. curl) are allowed.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("Writing JSON response failed: %v", err)
	}
}
