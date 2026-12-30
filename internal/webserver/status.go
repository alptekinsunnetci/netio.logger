// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/backup"
	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/credit"
	"github.com/alptekinsunnetci/netio.logger/internal/dhcp"
	"github.com/alptekinsunnetci/netio.logger/internal/notify"
	"github.com/alptekinsunnetci/netio.logger/internal/sysinfo"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
	"github.com/alptekinsunnetci/netio.logger/internal/writer"
)

const archiveScanInterval = 10 * time.Minute

// Warning is a problem shown at the top of the status page. Key names the
// problem and stays the same while it lasts, even when the message changes;
// notifications are sent per key.
type Warning struct {
	Key     string `json:"key"`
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

// snapshot is the state the status page and its warnings are made from.
type snapshot struct {
	now        time.Time
	tsa        *config.TSASettings
	coll       *collector.Stats
	fin        *worker.FinalizerStatus
	storage    storageStatus
	certExpiry time.Time
	credit     *credit.Status
	notify     *notify.Status
	verify     *verify.RunStatus
	backup     *backup.Status
	dhcp       *dhcpStatus
}

// dhcpStatus is the DHCP section of the status page.
type dhcpStatus struct {
	dhcp.Stats
	Pending int `json:"pending_files"`
}

func (s *server) snapshot() *snapshot {
	sn := &snapshot{now: s.Now(), tsa: config.LoadTSASettings(), storage: s.storageStatus()}
	if s.Collector != nil {
		cs := s.Collector.Stats()
		sn.coll = &cs
	}
	if s.Finalizer != nil {
		fst := s.Finalizer.Status()
		fst.LastArchivedFile = filepath.ToSlash(fst.LastArchivedFile)
		sn.fin = &fst
	}
	if s.cfg.TLSEnabled() {
		if t, err := certNotAfter(s.cfg.WebTLSCert); err == nil {
			sn.certExpiry = t
		}
	}
	if s.Credit != nil {
		cs := s.Credit.Status()
		sn.credit = &cs
	}
	if s.Notifier != nil {
		ns := s.Notifier.Status()
		sn.notify = &ns
	}
	if s.Verifier != nil {
		vs := s.Verifier.Status()
		sn.verify = &vs
	}
	if s.Backup != nil {
		bs := s.Backup.Status()
		sn.backup = &bs
	}
	if s.DHCP != nil {
		sn.dhcp = &dhcpStatus{Stats: s.DHCP.Stats(), Pending: s.dhcpPending()}
	}
	return sn
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	sn := s.snapshot()
	now := sn.now
	st := map[string]any{
		"time":           now.Format(time.RFC3339),
		"version":        s.Version,
		"system_id":      s.cfg.SystemID,
		"started":        s.Started.Format(time.RFC3339),
		"uptime_seconds": int64(now.Sub(s.Started).Seconds()),
		"config":         s.configSummary(),
		"tsa": map[string]string{
			"provider": sn.tsa.Provider,
			"server":   sn.tsa.ZamaneServer,
		},
		"storage": sn.storage,
	}
	if sn.coll != nil {
		st["collector"] = *sn.coll
	}
	if sn.fin != nil {
		st["finalizer"] = *sn.fin
	}
	if sn.credit != nil {
		st["credit"] = sn.credit
	}
	if sn.notify != nil {
		st["notify"] = sn.notify
	}
	if sn.verify != nil {
		st["verify"] = sn.verify
	}
	if sn.backup != nil {
		st["backup"] = sn.backup
	}
	if sn.dhcp != nil {
		st["dhcp"] = sn.dhcp
	}
	web := map[string]any{"tls": s.cfg.TLSEnabled()}
	if !sn.certExpiry.IsZero() {
		web["cert_expires"] = sn.certExpiry.Format(time.RFC3339)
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
	st["warnings"] = s.warnings(sn)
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
		"alerts":            s.alertSummary(),
		"verify_hours":      s.cfg.VerifyIntervalHours,
		"verify_full_days":  s.cfg.VerifyFullDays,
		"backup_target":     s.cfg.BackupTarget,
		"backup_minutes":    s.cfg.BackupIntervalMinutes,
		"syslog_port":       s.cfg.SyslogPort,
		"users_file":        s.cfg.UsersFile,
		"audit_dir":         s.cfg.AuditDir,
	}
}

// alertSummary names the notification channels without their secrets.
func (s *server) alertSummary() map[string]any {
	out := map[string]any{
		"email":           strings.Join(s.cfg.AlertRecipients(), ", "),
		"smtp":            "",
		"webhook":         "",
		"telegram":        s.cfg.TelegramToken != "",
		"repeat_hours":    s.cfg.AlertRepeatHours,
		"silence_minutes": s.cfg.ExporterSilenceMinutes,
	}
	if s.cfg.SMTPHost != "" {
		out["smtp"] = fmt.Sprintf("%s:%d (%s)", s.cfg.SMTPHost, s.cfg.SMTPPort, cmp.Or(s.cfg.SMTPTLS, "starttls"))
	}
	if u, err := url.Parse(s.cfg.AlertWebhookURL); err == nil && u.Host != "" {
		out["webhook"] = u.Scheme + "://" + u.Host + "/…" // the path often holds a token
	}
	return out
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

// currentWarnings returns the problems the status page shows now.
func (s *server) currentWarnings() []Warning { return s.warnings(s.snapshot()) }

// warnings lists the problems an operator should act on, most severe first.
func (s *server) warnings(sn *snapshot) []Warning {
	now, coll, fin, storage, certExpiry := sn.now, sn.coll, sn.fin, &sn.storage, sn.certExpiry
	var out []Warning
	add := func(key, level, format string, args ...any) {
		out = append(out, Warning{Key: key, Level: level, Message: fmt.Sprintf(format, args...)})
	}

	if fin != nil {
		switch err := fin.LastTimestampErr; {
		case strings.Contains(err, "zamane rejected") && strings.Contains(strings.ToLower(err), "kredi"):
			add("tsa_credit", "error", "Zamane zaman damgası kredisi tükendi (%s). Kamu SM hesabınıza kredi yükleyin; bekleyen dosyalar log dizininde korunur ve kredi yüklendikten sonraki ilk denemede (en geç 15 dakika) sırayla imzalanır.", err)
		case strings.Contains(err, "zamane rejected"):
			add("tsa", "error", "Zamane zaman damgası isteğini reddetti (%s). Olası nedenler: kredi tükenmiş, müşteri numarası veya şifre hatalı, hesap kapalı ya da süresi dolmuş. Kalan krediyi damga harcamadan sorgulamak için README'deki Zamane sorun giderme bölümüne bakın; istemcinin çıktısı servis günlüğündedir (journalctl -u netio-logger). Dosyalar imzalanana kadar log dizininde bekler ve düzenli olarak yeniden denenir.", err)
		case err != "":
			add("tsa", "error", "Zaman damgası alınamıyor: %s. Dosyalar imzalanana kadar log dizininde bekler ve düzenli olarak yeniden denenir.", err)
		}
		if fin.LastArchiveErr != "" {
			add("archive", "error", "Arşivleme başarısız: %s", fin.LastArchiveErr)
		}
	}
	if storage.PendingFiles >= 3 {
		add("pending", "warn", "%d saatlik dosya imza veya arşiv bekliyor (en eskisi %s).", storage.PendingFiles, storage.OldestPending)
	}
	if d := storage.ArchiveDisk; d != nil && d.Total > 0 {
		free := float64(d.Free) / float64(d.Total)
		switch {
		case free < 0.02:
			add("disk", "error", "Arşiv diskinde yer kalmadı: %s boş.", formatBytes(d.Free))
		case free < 0.10 || d.Free < 5<<30:
			add("disk", "warn", "Arşiv diskinde yer azalıyor: %s boş (%%%.0f).", formatBytes(d.Free), free*100)
		}
	}
	if !certExpiry.IsZero() {
		switch left := certExpiry.Sub(now); {
		case left <= 0:
			add("cert", "error", "HTTPS sertifikasının süresi %s tarihinde doldu.", certExpiry.Format("02.01.2006"))
		case left < 30*24*time.Hour:
			add("cert", "warn", "HTTPS sertifikasının süresi %s tarihinde doluyor.", certExpiry.Format("02.01.2006"))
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
				add("decode:"+e.Addr, "warn", "%s adresinden gelen paketler çözülemiyor: %s", e.Addr, e.LastError)
			}
			if silence := time.Duration(s.cfg.ExporterSilenceMinutes) * time.Minute; silence > 0 && e.Allowed && e.Packets > 0 {
				if quiet := now.Sub(e.LastSeen); quiet >= silence {
					add("silent:"+e.Addr, "warn", "%s cihazından %s süredir paket gelmiyor (son paket %s). Cihazın NetFlow/IPFIX ayarını ve bağlantısını kontrol edin.",
						e.Addr, humanDuration(quiet), e.LastSeen.Format("02.01.2006 15:04"))
				}
			}
		}
		if len(rejected) > 0 {
			sort.Strings(rejected)
			if len(rejected) > 5 {
				rejected = append(rejected[:5], fmt.Sprintf("ve %d adres daha", len(rejected)-5))
			}
			add("rejected", "warn", "%s adresinden gelen paketler izin listesinde (ALLOWED_EXPORTERS) olmadığı için kaydedilmiyor.", strings.Join(rejected, ", "))
		}
		switch {
		case len(coll.Exporters) == 0 && uptime > 5*time.Minute:
			add("no_exporters", "warn", "Henüz hiçbir cihazdan paket gelmedi. Cihazların udp/%d portuna NetFlow veya IPFIX gönderdiğini ve güvenlik duvarını kontrol edin.", coll.Port)
		case uptime > 10*time.Minute && recentFlows(coll.History, 10) == 0 && len(coll.Exporters) > 0:
			add("no_flows", "warn", "Son 10 dakikada hiç akış kaydedilmedi.")
		}
		if coll.QueueFull > 0 {
			add("queue_full", "warn", "%d paket, çözümleme kuyruğu dolu olduğu için atıldı; WORKER_COUNT değerini artırmayı düşünün.", coll.QueueFull)
		}
	}

	s.opsWarnings(sn, add)

	if !s.cfg.TLSEnabled() {
		add("https", "info", "Web arayüzü HTTPS olmadan sunuluyor; şifre ve sorgular ağda şifrelenmeden gider.")
	}
	if prefixes, _ := s.cfg.ExporterPrefixes(); len(prefixes) == 0 {
		add("exporters_any", "info", "Akışlar her adresten kabul ediliyor; ALLOWED_EXPORTERS ile yalnızca kendi cihazlarınıza izin verin.")
	}
	switch {
	case s.cfg.RetentionDays == 0:
		add("retention", "info", "Arşivler süresiz saklanıyor (RETENTION_DAYS=0); disk dolmadan önce bir saklama süresi belirleyin.")
	case s.cfg.RetentionDays < 365:
		add("retention", "warn", "Saklama süresi %d gün; 5651 sayılı Kanun kapsamında trafik kayıtları en az 1 yıl saklanmalıdır.", s.cfg.RetentionDays)
	}

	rank := map[string]int{"error": 0, "warn": 1, "info": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}

// opsWarnings adds the warnings of the Zamane credit, the notifications,
// the background verification and the backups.
func (s *server) opsWarnings(sn *snapshot, add func(key, level, format string, args ...any)) {
	now := sn.now
	if c := sn.credit; c != nil && sn.tsa.Provider == config.ProviderZamane {
		switch {
		case !c.Tracking:
			add("credit_untracked", "info", "Zamane kredisi takip edilmiyor. Durum sayfasındaki Zamane kredisi kartından kalan krediyi girerseniz tükenmeden önce uyarılırsınız.")
		case c.Exhausted:
			add("credit", "warn", "Sayaca göre Zamane kredisi bitti (%d). Kamu SM'den kredi yükleyin ve yüklenen miktarı Durum sayfasından girin; sayaç yanlışsa portaldaki kalan krediyi girin.", c.Balance)
		case c.Low:
			when := ""
			if c.RunsOut != "" {
				when = fmt.Sprintf(", yaklaşık %s tarihinde biter", fmtDay(c.RunsOut))
			}
			add("credit", "warn", "Zamane kredisi azalıyor: tahminen %d damga kaldı (günde ortalama %.0f%s). Kamu SM'den kredi yükleyin ve Durum sayfasından girin.", c.Balance, c.PerDay, when)
		}
		if c.SaveError != "" {
			add("credit_save", "warn", "Zamane kredi sayacı kaydedilemiyor: %s", c.SaveError)
		}
	}
	if n := sn.notify; n != nil {
		for _, ch := range n.Channels {
			if ch.LastError != "" {
				add("notify:"+ch.Name, "warn", "Bildirim gönderilemiyor (%s): %s", ch.Name, ch.LastError)
			}
		}
	}
	if v := sn.verify; v != nil {
		if v.FailedCount > 0 {
			names := make([]string, 0, 3)
			for _, f := range v.Failed[:min(3, len(v.Failed))] {
				names = append(names, f.Archive)
			}
			more := ""
			if v.FailedCount > len(names) {
				more = fmt.Sprintf(" ve %d arşiv daha", v.FailedCount-len(names))
			}
			add("verify", "error", "%d arşiv doğrulamadan geçmedi: %s%s. Dosya değiştirilmiş veya disk bozulmuş olabilir; yedekten geri yükleyin ve Arşiv sayfasından doğrulayın.",
				v.FailedCount, strings.Join(names, ", "), more)
		}
		if v.LastError != "" {
			add("verify_run", "warn", "Arşivlerin periyodik doğrulaması tamamlanamadı: %s", v.LastError)
		}
	}
	if d := sn.dhcp; d != nil {
		silence := max(time.Hour, time.Duration(s.cfg.ExporterSilenceMinutes)*time.Minute)
		for _, src := range d.Sources {
			if quiet := now.Sub(src.LastSeen); quiet >= silence {
				add("dhcp_silent:"+src.Addr, "warn", "%s DHCP sunucusundan %s süredir syslog mesajı gelmiyor (son mesaj %s).",
					src.Addr, humanDuration(quiet), src.LastSeen.Format("02.01.2006 15:04"))
			}
		}
		if len(d.Sources) == 0 && now.Sub(s.Started) > 30*time.Minute {
			add("dhcp_none", "info", "DHCP syslog alıcısı açık (port %d) ama henüz hiçbir DHCP sunucusundan mesaj gelmedi.", d.Port)
		}
		if d.Received > 100 && d.Events == 0 {
			add("dhcp_format", "warn", "DHCP sunucularından %d mesaj geldi ama hiçbirinde kiralama kaydı tanınmadı. DHCP sayfasındaki tanınmayan mesajlara bakın.", d.Received)
		}
		if d.Pending >= 3 {
			add("dhcp_pending", "warn", "%d saatlik DHCP log dosyası imza veya arşiv bekliyor.", d.Pending)
		}
	}
	if b := sn.backup; b != nil {
		interval := time.Duration(b.IntervalSec * float64(time.Second))
		stale := max(3*interval, 6*time.Hour)
		switch {
		case b.LastError != "":
			add("backup", "error", "Yedekleme başarısız (%s): %s", b.Target, b.LastError)
		case !b.LastSuccess.IsZero() && now.Sub(b.LastSuccess) > stale:
			add("backup_stale", "warn", "Son başarılı yedekleme %s önce yapıldı (%s).", humanDuration(now.Sub(b.LastSuccess)), b.Target)
		case b.LastSuccess.IsZero() && now.Sub(s.Started) > stale:
			add("backup_stale", "warn", "Başlangıçtan bu yana başarılı bir yedekleme yapılmadı (%s).", b.Target)
		}
	}
}

// humanDuration formats a duration in Turkish: "3 saat 5 dakika", "2 gün".
func humanDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	days, hours, mins := int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour), int(d%time.Hour/time.Minute)
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d gün", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d saat", hours))
	}
	if mins > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%d dakika", mins))
	}
	if len(parts) == 0 {
		return "1 dakikadan kısa"
	}
	return strings.Join(parts, " ")
}

// fmtDay turns 2026-03-06 into 06.03.2026.
func fmtDay(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return t.Format("02.01.2006")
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
