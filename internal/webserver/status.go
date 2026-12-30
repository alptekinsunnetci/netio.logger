// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/sysinfo"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
	"github.com/alptekinsunnetci/netio.logger/internal/writer"
)

const archiveScanInterval = 10 * time.Minute

// Warning is a problem shown at the top of the status page.
type Warning struct {
	Level   string `json:"level"` // error, warn or info
	Message string `json:"message"`
}

// archiveTotals is the size of the archive directory, computed at most every
// archiveScanInterval because it walks every file.
type archiveTotals struct {
	Count     int       `json:"count"`
	Bytes     int64     `json:"bytes"`
	OldestDay string    `json:"oldest_day,omitempty"`
	NewestDay string    `json:"newest_day,omitempty"`
	ScannedAt time.Time `json:"scanned_at"`
}

type storageStatus struct {
	LogDir        string        `json:"log_dir"`
	ArchiveDir    string        `json:"archive_dir"`
	LogDisk       *sysinfo.Disk `json:"log_disk,omitempty"`
	ArchiveDisk   *sysinfo.Disk `json:"archive_disk,omitempty"`
	SameDisk      bool          `json:"same_disk"`
	ActiveFile    string        `json:"active_file,omitempty"`
	ActiveSize    int64         `json:"active_size"`
	PendingFiles  int           `json:"pending_files"`
	OldestPending string        `json:"oldest_pending,omitempty"`
	Archives      archiveTotals `json:"archives"`
	RetentionDays int           `json:"retention_days"`
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	now := s.Now()
	tsa := config.LoadTSASettings()
	st := map[string]any{
		"time":           now.Format(time.RFC3339),
		"version":        s.Version,
		"system_id":      s.cfg.SystemID,
		"started":        s.Started.Format(time.RFC3339),
		"uptime_seconds": int64(now.Sub(s.Started).Seconds()),
		"config":         s.configSummary(),
		"tsa": map[string]string{
			"provider": tsa.Provider,
			"server":   tsa.ZamaneServer,
		},
	}

	var coll *collector.Stats
	if s.Collector != nil {
		cs := s.Collector.Stats()
		coll = &cs
		st["collector"] = cs
	}
	var fin *worker.FinalizerStatus
	if s.Finalizer != nil {
		fst := s.Finalizer.Status()
		fst.LastArchivedFile = filepath.ToSlash(fst.LastArchivedFile)
		fin = &fst
		st["finalizer"] = fst
	}
	storage := s.storageStatus()
	st["storage"] = storage

	web := map[string]any{"tls": s.cfg.TLSEnabled()}
	var certExpiry time.Time
	if s.cfg.TLSEnabled() {
		if t, err := certNotAfter(s.cfg.WebTLSCert); err == nil {
			certExpiry = t
			web["cert_expires"] = t.Format(time.RFC3339)
		}
	}
	st["web"] = web

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	st["runtime"] = map[string]any{
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
		"num_cpu":    runtime.NumCPU(),
		"goroutines": runtime.NumGoroutine(),
		"memory_mb":  m.Sys / 1024 / 1024,
	}
	st["warnings"] = s.warnings(now, coll, fin, &storage, certExpiry)
	writeJSON(w, st)
}

func (s *server) configSummary() map[string]any {
	exporters := []string{}
	if prefixes, err := s.cfg.ExporterPrefixes(); err == nil {
		for _, p := range prefixes {
			exporters = append(exporters, p.String())
		}
	}
	return map[string]any{
		"system_id":         s.cfg.SystemID,
		"listen_port":       s.cfg.ListenPort,
		"worker_count":      s.cfg.WorkerCount,
		"log_ipv6":          s.cfg.LogIPv6,
		"allowed_exporters": exporters,
		"retention_days":    s.cfg.RetentionDays,
		"log_dir":           s.cfg.LogDir,
		"archive_dir":       s.cfg.ArchiveDir,
		"web_port":          s.cfg.WebPort,
		"web_user":          s.cfg.WebUser,
		"web_tls":           s.cfg.TLSEnabled(),
		"metrics_addr":      s.cfg.MetricsAddr(),
	}
}

func (s *server) storageStatus() storageStatus {
	st := storageStatus{LogDir: s.cfg.LogDir, ArchiveDir: s.cfg.ArchiveDir, RetentionDays: s.cfg.RetentionDays}
	if d, err := sysinfo.DiskUsage(s.cfg.LogDir); err == nil {
		st.LogDisk = &d
	}
	if d, err := sysinfo.DiskUsage(s.cfg.ArchiveDir); err == nil {
		st.ArchiveDisk = &d
	}
	st.SameDisk = st.LogDisk != nil && st.ArchiveDisk != nil && *st.LogDisk == *st.ArchiveDisk

	if s.Writer != nil {
		if active := s.Writer.Active(); active != "" {
			st.ActiveFile = relName(s.cfg.LogDir, active)
			if fi, err := os.Stat(active); err == nil {
				st.ActiveSize = fi.Size()
			}
		}
	}
	if files, err := writer.ListLogFiles(s.cfg.LogDir); err == nil {
		for _, f := range files {
			if s.Writer != nil && s.Writer.InUse(f) {
				continue
			}
			if st.PendingFiles == 0 {
				st.OldestPending = relName(s.cfg.LogDir, f)
			}
			st.PendingFiles++
		}
	}
	st.Archives = s.archiveTotals()
	return st
}

// relName returns path relative to root with forward slashes, e.g.
// 2026/12/20/14.log.
func relName(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.Base(path)
	}
	return filepath.ToSlash(rel)
}

// archiveTotals returns the archive totals, walking the archive directory
// when they are older than archiveScanInterval. Only one walk runs at a time
// and it runs without storageMu held: while it runs, other requests get the
// previous totals instead of waiting for a walk over a large archive.
func (s *server) archiveTotals() archiveTotals {
	current := func() (archiveTotals, bool) {
		s.storageMu.Lock()
		defer s.storageMu.Unlock()
		t := s.storage
		return t, !t.ScannedAt.IsZero() && s.Now().Sub(t.ScannedAt) < archiveScanInterval
	}
	t, fresh := current()
	if fresh {
		return t
	}
	if !s.storageScan.TryLock() {
		if !t.ScannedAt.IsZero() {
			return t // a walk is running: serve the previous totals
		}
		s.storageScan.Lock() // no totals yet: wait for the walk
	}
	defer s.storageScan.Unlock()
	if t, fresh = current(); fresh {
		return t // another request finished a walk meanwhile
	}
	t = archiveTotals{ScannedAt: s.Now()}
	var days []string
	seen := map[string]bool{}
	filepath.WalkDir(s.cfg.ArchiveDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".zip") {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			t.Count++
			t.Bytes += fi.Size()
		}
		if day := filepath.ToSlash(filepath.Dir(relName(s.cfg.ArchiveDir, path))); !seen[day] {
			seen[day] = true
			days = append(days, day)
		}
		return nil
	})
	if len(days) > 0 {
		sort.Strings(days)
		t.OldestDay = strings.ReplaceAll(days[0], "/", "-")
		t.NewestDay = strings.ReplaceAll(days[len(days)-1], "/", "-")
	}
	s.storageMu.Lock()
	s.storage = t
	s.storageMu.Unlock()
	return t
}

func certNotAfter(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return time.Time{}, fmt.Errorf("%s: no PEM data", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// warnings lists the problems an operator should act on, most severe first.
func (s *server) warnings(now time.Time, coll *collector.Stats, fin *worker.FinalizerStatus,
	storage *storageStatus, certExpiry time.Time) []Warning {
	var out []Warning
	add := func(level, format string, args ...any) {
		out = append(out, Warning{Level: level, Message: fmt.Sprintf(format, args...)})
	}

	if fin != nil {
		switch err := fin.LastTimestampErr; {
		case strings.Contains(err, "zamane rejected") && strings.Contains(strings.ToLower(err), "kredi"):
			add("error", "Zamane zaman damgası kredisi tükendi (%s). Kamu SM hesabınıza kredi yükleyin; bekleyen dosyalar log dizininde korunur ve kredi yüklendikten sonraki ilk denemede (en geç 15 dakika) sırayla imzalanır.", err)
		case err != "":
			add("error", "Zaman damgası alınamıyor: %s. Dosyalar imzalanana kadar log dizininde bekler ve düzenli olarak yeniden denenir.", err)
		}
		if fin.LastArchiveErr != "" {
			add("error", "Arşivleme başarısız: %s", fin.LastArchiveErr)
		}
	}
	if storage.PendingFiles >= 3 {
		add("warn", "%d saatlik dosya imza veya arşiv bekliyor (en eskisi %s).", storage.PendingFiles, storage.OldestPending)
	}
	if d := storage.ArchiveDisk; d != nil && d.Total > 0 {
		free := float64(d.Free) / float64(d.Total)
		switch {
		case free < 0.02:
			add("error", "Arşiv diskinde yer kalmadı: %s boş.", formatBytes(d.Free))
		case free < 0.10 || d.Free < 5<<30:
			add("warn", "Arşiv diskinde yer azalıyor: %s boş (%%%.0f).", formatBytes(d.Free), free*100)
		}
	}
	if !certExpiry.IsZero() {
		switch left := certExpiry.Sub(now); {
		case left <= 0:
			add("error", "HTTPS sertifikasının süresi %s tarihinde doldu.", certExpiry.Format("02.01.2006"))
		case left < 30*24*time.Hour:
			add("warn", "HTTPS sertifikasının süresi %s tarihinde doluyor.", certExpiry.Format("02.01.2006"))
		}
	}

	if coll != nil {
		uptime := now.Sub(s.Started)
		var rejected []string
		for _, e := range coll.Exporters {
			if !e.Allowed && now.Sub(e.LastSeen) < time.Hour {
				rejected = append(rejected, e.Addr)
			}
			if e.Allowed && e.Flows == 0 && e.Errors > 0 && now.Sub(e.LastErrorAt) < 10*time.Minute {
				add("warn", "%s adresinden gelen paketler çözülemiyor: %s", e.Addr, e.LastError)
			}
		}
		if len(rejected) > 0 {
			sort.Strings(rejected)
			if len(rejected) > 5 {
				rejected = append(rejected[:5], fmt.Sprintf("ve %d adres daha", len(rejected)-5))
			}
			add("warn", "%s adresinden gelen paketler izin listesinde (ALLOWED_EXPORTERS) olmadığı için kaydedilmiyor.", strings.Join(rejected, ", "))
		}
		switch {
		case len(coll.Exporters) == 0 && uptime > 5*time.Minute:
			add("warn", "Henüz hiçbir cihazdan paket gelmedi. Cihazların udp/%d portuna NetFlow veya IPFIX gönderdiğini ve güvenlik duvarını kontrol edin.", coll.Port)
		case uptime > 10*time.Minute && recentFlows(coll.History, 10) == 0 && len(coll.Exporters) > 0:
			add("warn", "Son 10 dakikada hiç akış kaydedilmedi.")
		}
		if coll.QueueFull > 0 {
			add("warn", "%d paket, çözümleme kuyruğu dolu olduğu için atıldı; WORKER_COUNT değerini artırmayı düşünün.", coll.QueueFull)
		}
	}

	if !s.cfg.TLSEnabled() {
		add("info", "Web arayüzü HTTPS olmadan sunuluyor; şifre ve sorgular ağda şifrelenmeden gider.")
	}
	if prefixes, _ := s.cfg.ExporterPrefixes(); len(prefixes) == 0 {
		add("info", "Akışlar her adresten kabul ediliyor; ALLOWED_EXPORTERS ile yalnızca kendi cihazlarınıza izin verin.")
	}
	switch {
	case s.cfg.RetentionDays == 0:
		add("info", "Arşivler süresiz saklanıyor (RETENTION_DAYS=0); disk dolmadan önce bir saklama süresi belirleyin.")
	case s.cfg.RetentionDays < 365:
		add("warn", "Saklama süresi %d gün; 5651 sayılı Kanun kapsamında trafik kayıtları en az 1 yıl saklanmalıdır.", s.cfg.RetentionDays)
	}

	rank := map[string]int{"error": 0, "warn": 1, "info": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}

func recentFlows(h []collector.Sample, n int) uint64 {
	var sum uint64
	for i := max(0, len(h)-n); i < len(h); i++ {
		sum += h[i].Flows
	}
	return sum
}

func formatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return strings.ReplaceAll(fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp]), ".", ",")
}
