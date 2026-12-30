// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// netio.logger collects NetFlow v5/v9 and IPFIX flows, writes them to hourly
// files protected by a hash chain and trusted timestamps, and serves a web UI
// to search them, for logging obligations such as Turkish Law No. 5651.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/backup"
	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/credit"
	"github.com/alptekinsunnetci/netio.logger/internal/dhcp"
	"github.com/alptekinsunnetci/netio.logger/internal/index"
	"github.com/alptekinsunnetci/netio.logger/internal/notify"
	"github.com/alptekinsunnetci/netio.logger/internal/tsa"
	"github.com/alptekinsunnetci/netio.logger/internal/users"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
	"github.com/alptekinsunnetci/netio.logger/internal/webserver"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
	"github.com/alptekinsunnetci/netio.logger/internal/writer"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// creditFile counts Zamane stamps, in the working directory next to
// tsa_settings.json.
const creditFile = "tsa_usage.json"

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

// copyright is printed by -version, the usage text and the startup banner.
const copyright = "Copyright 2026 Alptekin Sünnetci. Licensed under the Apache License, Version 2.0.\n" +
	"https://github.com/alptekinsunnetci/netio.logger"

var startTime = time.Now()

// startup tells /health what the service is doing before it is ready.
// Checking the log directory can take minutes after a long timestamp outage
// or a migration from an old release; the setup script keeps waiting for as
// long as this makes progress.
var startup struct {
	ready       atomic.Bool
	phase       atomic.Value // string
	done, total atomic.Int64
}

// startupProgress returns a writer.OnRecover callback for phase.
func startupProgress(phase string) func(done, total int) {
	return func(done, total int) {
		startup.phase.Store(phase)
		startup.done.Store(int64(done))
		startup.total.Store(int64(total))
	}
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "verify":
			os.Exit(runVerify(os.Args[2:]))
		case "tsa-config":
			os.Exit(runTSAConfig(os.Args[2:]))
		case "audit-verify":
			os.Exit(runAuditVerify(os.Args[2:]))
		}
	}

	showVersion := flag.Bool("version", false, "Print the version and exit")
	checkOnly := flag.Bool("check-config", false, "Validate the configuration, the password file, the TLS files and the directories, then exit")

	systemID := flag.String("system-id", "", "System ID used in archive names (env SYSTEM_ID, default netio-01)")
	flag.StringVar(systemID, "system_id", "", "Alias for -system-id")

	port := flag.Int("port", 0, "UDP port for NetFlow/IPFIX (env LISTEN_PORT, default 2055)")

	metricsPort := flag.Int("metrics-port", 0, "Port for /metrics and /health (env METRICS_PORT, default 8081)")
	flag.IntVar(metricsPort, "metrics_port", 0, "Alias for -metrics-port")
	metricsBind := flag.String("metrics-bind", "", "IP address for /metrics and /health, e.g. 127.0.0.1 (env METRICS_BIND, default all interfaces)")

	logDir := flag.String("log-dir", "", "Directory for hourly log files (env LOG_DIR, default ./logs)")
	flag.StringVar(logDir, "log_dir", "", "Alias for -log-dir")

	archiveDir := flag.String("archive-dir", "", "Directory for signed archives (env ARCHIVE_DIR, default ./archive)")
	flag.StringVar(archiveDir, "archive_dir", "", "Alias for -archive-dir")

	workerCount := flag.Int("worker-count", 0, "Number of decoder workers (env WORKER_COUNT, default 1)")
	flag.IntVar(workerCount, "worker_count", 0, "Alias for -worker-count")
	flag.IntVar(workerCount, "work_count", 0, "Alias for -worker-count")

	webPort := flag.Int("web-port", 0, "Web UI port (env WEB_PORT, default 8080)")
	flag.IntVar(webPort, "web_port", 0, "Alias for -web-port")

	webUser := flag.String("web-user", "", "Web UI user name (env WEB_USER, default admin)")
	flag.StringVar(webUser, "web_user", "", "Alias for -web-user")

	webPass := flag.String("web-pass", "", "Web UI password (env WEB_PASS; prefer -web-pass-file, flags are visible in ps)")
	flag.StringVar(webPass, "web_pass", "", "Alias for -web-pass")
	webPassFile := flag.String("web-pass-file", "", "Read the web UI password from this file (env WEB_PASS_FILE)")

	webTLSCert := flag.String("web-tls-cert", "", "Serve the web UI over HTTPS with this PEM certificate (env WEB_TLS_CERT)")
	webTLSKey := flag.String("web-tls-key", "", "PEM private key for -web-tls-cert (env WEB_TLS_KEY)")

	allowed := flag.String("allowed-exporters", "", "Comma separated exporter IPs/CIDRs to accept (env ALLOWED_EXPORTERS, default any)")
	logIPv6 := flag.Bool("log-ipv6", true, "Log IPv6 flows too (env LOG_IPV6, default true)")
	retention := flag.Int("retention-days", 0, "Delete archives older than this many days, 0 keeps them forever (env RETENTION_DAYS, default 0)")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `netio.logger %s
%s

Usage:
  netio.logger [flags]                run the collector
  netio.logger -check-config [flags]  validate the configuration and exit
  netio.logger verify PATH...         verify log files, archives or directories
  netio.logger tsa-config [flags]     show or change the timestamp authority settings
  netio.logger audit-verify [DIR]     verify the hash chain of the web UI audit log

Flags:
`, version, copyright)
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println("netio.logger", version)
		fmt.Println(copyright)
		return
	}

	cfg := config.Load(&config.Config{
		SystemID:         *systemID,
		ListenPort:       *port,
		MetricsPort:      *metricsPort,
		MetricsBind:      *metricsBind,
		LogDir:           *logDir,
		ArchiveDir:       *archiveDir,
		WorkerCount:      *workerCount,
		WebPort:          *webPort,
		WebUser:          *webUser,
		WebPass:          *webPass,
		WebPassFile:      *webPassFile,
		WebTLSCert:       *webTLSCert,
		WebTLSKey:        *webTLSKey,
		AllowedExporters: *allowed,
	})
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "log-ipv6":
			cfg.LogIPv6 = *logIPv6
		case "retention-days":
			cfg.RetentionDays = *retention
		}
	})

	if *checkOnly {
		os.Exit(checkConfig(cfg))
	}

	printBanner()
	log.Printf("Starting netio.logger %s", version)

	if err := cfg.Validate(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	if err := cfg.ResolveWebPass(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	if err := cfg.ResolveSMTPPass(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	exporters, _ := cfg.ExporterPrefixes()
	if cfg.WebPass == "" {
		cfg.WebPass = randomPassword()
		log.Printf("WARNING: no web password is set. Generated a one-time web UI password for user %q: %s", cfg.WebUser, cfg.WebPass)
		log.Printf("WARNING: set WEB_PASS_FILE or WEB_PASS to keep a stable password across restarts")
	}
	log.Printf("System ID: %s, log dir: %s, archive dir: %s", cfg.SystemID, cfg.LogDir, cfg.ArchiveDir)
	log.Printf("TSA provider: %s", config.LoadTSASettings().Provider)
	if cfg.RetentionDays == 0 {
		log.Printf("Retention: archives are kept forever (set RETENTION_DAYS to delete old archives)")
	} else if cfg.RetentionDays < 365 {
		log.Printf("WARNING: RETENTION_DAYS=%d is shorter than one year; regulations under Law No. 5651 require keeping traffic logs for at least one year", cfg.RetentionDays)
	}

	// Monitoring first: /health answers "STARTING" with the progress while
	// the log directory is recovered, so a long recovery is not taken for a
	// hang.
	startup.phase.Store("starting")
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsMux.HandleFunc("/health", healthHandler(cfg))
	metricsSrv := newHTTPServer(cfg.MetricsAddr(), metricsMux)
	go serve("monitoring", metricsSrv)

	// Writer: hourly files + hash chain. Recover before anything else runs.
	logWriter := writer.New(cfg.LogDir, cfg.SystemID)
	logWriter.OnRecover = startupProgress("recovery")
	if err := logWriter.Recover(); err != nil {
		log.Printf("Warning: recovery incomplete: %v", err)
	}

	// Zamane credit: every stamp is counted against the purchased credit.
	credits, err := credit.Open(creditFile, nil)
	if err != nil {
		log.Printf("Warning: Zamane credit counter: %v (starting a new one)", err)
	}

	// Timestamps: every Zamane stamp is counted against the credit.
	stamp := func(ctx context.Context, path string) error {
		settings := config.LoadTSASettings()
		err := tsa.Timestamp(ctx, path, settings)
		if err == nil && settings.Provider == config.ProviderZamane {
			credits.Use(1)
		}
		return err
	}

	// Finalizer: timestamp closed hours, then archive them.
	fin := &worker.Finalizer{
		LogDir:       cfg.LogDir,
		ArchiveDir:   cfg.ArchiveDir,
		SystemID:     cfg.SystemID,
		IndexColumns: index.FlowColumns,
		InUse:        logWriter.InUse,
		List:         func() ([]string, error) { return writer.ListLogFiles(cfg.LogDir) },
		Timestamp:    stamp,
		HasTimestamp: tsa.HasTimestamp,
	}
	logWriter.OnClosed = fin.Enqueue
	logWriter.Start()

	finCtx, stopFin := context.WithCancel(context.Background())
	var finWG sync.WaitGroup
	finWG.Go(func() { fin.Run(finCtx) })

	// Retention: delete archives older than the retention period.
	retCtx, stopRet := context.WithCancel(context.Background())
	defer stopRet()
	go (&worker.Retention{ArchiveDir: cfg.ArchiveDir, Days: cfg.RetentionDays}).Run(retCtx)
	go runIndexer(retCtx, cfg.ArchiveDir, index.FlowColumns)

	// DHCP lease logs received over syslog: a stream of their own, with the
	// same hash chain, timestamps, archives, retention and address index.
	var dhcpRecv *dhcp.Receiver
	var dhcpWriter *writer.Writer[dhcp.Record, *dhcp.Record]
	if cfg.SyslogPort > 0 {
		dhcpLogDir := filepath.Join(cfg.LogDir, webserver.DHCPDir)
		dhcpArchiveDir := filepath.Join(cfg.ArchiveDir, webserver.DHCPDir)
		dhcpWriter = writer.NewWriter[dhcp.Record](dhcpLogDir, cfg.SystemID, dhcp.CSVHeader, 5000)
		dhcpWriter.OnRecover = startupProgress("dhcp recovery")
		if err := dhcpWriter.Recover(); err != nil {
			log.Printf("Warning: DHCP log recovery incomplete: %v", err)
		}
		dhcpFin := &worker.Finalizer{
			LogDir:       dhcpLogDir,
			ArchiveDir:   dhcpArchiveDir,
			SystemID:     webserver.DHCPArchiveID(cfg.SystemID),
			IndexColumns: dhcp.IndexColumns,
			InUse:        dhcpWriter.InUse,
			List:         func() ([]string, error) { return writer.ListLogFiles(dhcpLogDir) },
			Timestamp:    stamp,
			HasTimestamp: tsa.HasTimestamp,
		}
		dhcpWriter.OnClosed = dhcpFin.Enqueue
		dhcpWriter.Start()
		finWG.Go(func() { dhcpFin.Run(finCtx) })
		go (&worker.Retention{ArchiveDir: dhcpArchiveDir, Days: cfg.RetentionDays}).Run(retCtx)
		go runIndexer(retCtx, dhcpArchiveDir, dhcp.IndexColumns)

		allowed, _ := cfg.SyslogPrefixes()
		dhcpRecv = &dhcp.Receiver{Port: cfg.SyslogPort, Allowed: allowed, Handle: dhcpWriter.Write}
		if err := dhcpRecv.Start(); err != nil {
			log.Fatalf("Failed to start the DHCP syslog receiver: %v", err)
		}
	}

	coll := collector.New(collector.Options{
		Port:    cfg.ListenPort,
		Workers: cfg.WorkerCount,
		Allowed: exporters,
		LogIPv6: cfg.LogIPv6,
	}, logWriter.Write)
	if err := coll.Start(); err != nil {
		log.Fatalf("Failed to start collector: %v", err)
	}

	userStore, err := users.Open(cfg.UsersFile, cfg.WebUser)
	if err != nil {
		log.Printf("Warning: cannot open the user store %s, only %q can sign in: %v", cfg.UsersFile, cfg.WebUser, err)
		userStore = nil
	}
	auditLog, err := audit.Open(cfg.AuditDir)
	if err != nil {
		log.Printf("Warning: cannot open the audit log in %s, keeping it in memory only: %v", cfg.AuditDir, err)
		auditLog = audit.Memory()
	}
	defer auditLog.Close()

	webOpts := webserver.Options{
		Config:    cfg,
		Version:   version,
		Started:   startTime,
		Collector: coll,
		Finalizer: fin,
		Writer:    logWriter,
		Users:     userStore,
		Audit:     auditLog,
		Credit:    credits,
	}
	if dhcpRecv != nil {
		webOpts.DHCP = dhcpRecv
	}
	// Under systemd (setup.sh writes Restart=always) the web UI may restart
	// the service to apply the settings changed there: it exits, and systemd
	// starts it again.
	restartReq := make(chan string, 1)
	if os.Getenv("INVOCATION_ID") != "" {
		webOpts.Restart = func(user string) {
			select {
			case restartReq <- user:
			default:
			}
		}
	}
	// Background verification of the archives.
	if cfg.VerifyIntervalHours > 0 {
		v := &verify.Verifier{
			ArchiveDir: cfg.ArchiveDir,
			Interval:   time.Duration(cfg.VerifyIntervalHours) * time.Hour,
			Recheck:    time.Duration(cfg.VerifyFullDays) * 24 * time.Hour,
			Pause:      50 * time.Millisecond,
		}
		go v.Run(retCtx)
		webOpts.Verifier = v
	}
	// Backups of the archives and the audit log.
	if target, remote, err := cfg.Backup(); err == nil && target != "" {
		known, _ := filepath.Abs("backup_known_hosts")
		b := &backup.Backup{
			Target: target, Remote: remote, SSHKey: cfg.BackupSSHKey, KnownHosts: known,
			Sources: []backup.Source{
				{Dir: cfg.ArchiveDir, Name: "archive"},
				{Dir: cfg.AuditDir, Name: "audit", Growing: true},
			},
			Interval: time.Duration(cfg.BackupIntervalMinutes) * time.Minute,
		}
		go b.Run(retCtx)
		webOpts.Backup = b
		log.Printf("Backup: every %d minutes to %s", cfg.BackupIntervalMinutes, target)
	}
	// Notifications of the problems the status page shows.
	monitor := &notify.Monitor{
		SystemID: cfg.SystemID,
		Channels: notify.Channels(cfg),
		Repeat:   time.Duration(cfg.AlertRepeatHours) * time.Hour,
	}
	webOpts.Notifier = monitor
	web := webserver.New(webOpts)
	monitor.Alerts = func() []notify.Alert {
		ws := web.Warnings()
		out := make([]notify.Alert, len(ws))
		for i, w := range ws {
			out[i] = notify.Alert{Key: w.Key, Level: w.Level, Message: w.Message}
		}
		return out
	}
	if len(monitor.Channels) > 0 {
		names := make([]string, len(monitor.Channels))
		for i, c := range monitor.Channels {
			names[i] = c.Name()
		}
		log.Printf("Notifications: %s", strings.Join(names, ", "))
		go monitor.Run(retCtx)
	}
	webSrv := newHTTPServer(fmt.Sprintf(":%d", cfg.WebPort), web)
	if cfg.TLSEnabled() {
		go serveTLS("web UI", webSrv, cfg.WebTLSCert, cfg.WebTLSKey)
	} else {
		go serve("web UI", webSrv)
	}
	startup.ready.Store(true)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	restartBy := ""
	select {
	case <-ctx.Done():
	case restartBy = <-restartReq:
		log.Printf("Restarting at the request of %q in the web UI", restartBy)
	}
	stop()

	// Stop the inputs first, then flush everything that is already in flight.
	log.Println("Shutting down...")
	stopRet()
	coll.Stop()
	logWriter.Stop()
	if dhcpRecv != nil {
		dhcpRecv.Stop()
		dhcpWriter.Stop()
	}
	stopFin()
	finDone := make(chan struct{})
	go func() {
		finWG.Wait()
		close(finDone)
	}()
	select {
	case <-finDone:
	case <-time.After(30 * time.Second):
		log.Println("Warning: finalizer did not stop in time")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	webSrv.Shutdown(shutdownCtx)
	metricsSrv.Shutdown(shutdownCtx)
	log.Println("Shutdown complete")
	if restartBy != "" {
		// A non-zero status, so that Restart=on-failure starts it again
		// too. Deferred calls do not run after os.Exit.
		cancel()
		auditLog.Close()
		os.Exit(exitRestart)
	}
}

// exitRestart is the exit status of a restart requested in the web UI
// (EX_TEMPFAIL).
const exitRestart = 75

// runIndexer builds the address index of the archives that have none, such
// as those written by older versions, newest first; and again every six
// hours in case one could not be written at archive time.
func runIndexer(ctx context.Context, archiveDir string, cols []int) {
	wait := time.Minute // let the service settle after a start
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		n, err := index.BuildMissing(ctx, archiveDir, cols, 20*time.Millisecond)
		if n > 0 {
			log.Printf("Index: built the address index of %d archive(s) in %s", n, archiveDir)
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("Index: %v", err)
		}
		wait = 6 * time.Hour
	}
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:          log.New(tlsNoiseFilter{}, "", log.LstdFlags),
	}
}

// tlsNoiseFilter drops the "TLS handshake error" lines that browsers cause
// when they first see a self-signed certificate.
type tlsNoiseFilter struct{}

func (tlsNoiseFilter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		return len(p), nil
	}
	return log.Writer().Write(p)
}

func serve(name string, srv *http.Server) {
	log.Printf("Starting %s on http://%s", name, srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("%s server error: %v", name, err)
	}
}

func serveTLS(name string, srv *http.Server, certFile, keyFile string) {
	log.Printf("Starting %s on https://%s", name, srv.Addr)
	if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("%s server error: %v", name, err)
	}
}

func healthHandler(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !startup.ready.Load() {
			phase, _ := startup.phase.Load().(string)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(map[string]any{
				"status":  "STARTING",
				"version": version,
				"phase":   phase,
				"done":    startup.done.Load(),
				"total":   startup.total.Load(),
				"uptime":  time.Since(startTime).Round(time.Second).String(),
			})
			return
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":  "UP",
			"version": version,
			"time":    time.Now().Format(time.RFC3339),
			"uptime":  time.Since(startTime).Round(time.Second).String(),
			"system": map[string]any{
				"goroutines":      runtime.NumGoroutine(),
				"memory_alloc_mb": m.Alloc / 1024 / 1024,
				"memory_sys_mb":   m.Sys / 1024 / 1024,
				"num_cpu":         runtime.NumCPU(),
			},
			"config": map[string]any{
				"system_id":      cfg.SystemID,
				"listen_port":    cfg.ListenPort,
				"worker_count":   cfg.WorkerCount,
				"log_ipv6":       cfg.LogIPv6,
				"retention_days": cfg.RetentionDays,
				"web_tls":        cfg.TLSEnabled(),
				"tsa_provider":   config.LoadTSASettings().Provider,
			},
		})
	}
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: netio.logger verify PATH...")
		fmt.Fprintln(fs.Output(), "\nPATH is an hourly .log file (with its .meta/.tsr next to it), an archive .zip,")
		fmt.Fprintln(fs.Output(), "or a directory that is searched for both. Exit status is 1 if any check fails.")
	}
	fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	reports, err := verify.Paths(fs.Args())
	verify.Print(os.Stdout, reports)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	failed := 0
	for i := range reports {
		if reports[i].Failed() {
			failed++
		}
	}
	fmt.Printf("\n%d file(s) checked, %d failed\n", len(reports), failed)
	if failed > 0 {
		return 1
	}
	return 0
}

func runAuditVerify(args []string) int {
	dir := "audit"
	if len(args) > 0 {
		dir = args[0]
	} else if v := os.Getenv("AUDIT_DIR"); v != "" {
		dir = v
	}
	r, err := audit.Verify(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	fmt.Printf("%s: %d file(s), %d event(s)", dir, r.Files, r.Events)
	if r.First != "" {
		fmt.Printf(", %s .. %s", r.First, r.Last)
	}
	fmt.Println()
	if !r.OK {
		fmt.Println("FAIL ", r.Error)
		return 1
	}
	fmt.Println("OK    the hash chain is intact")
	return 0
}

// checkConfig validates everything the service needs before it starts, so
// that an installer can catch mistakes before restarting the service.
func checkConfig(cfg *config.Config) int {
	failed := false
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "FAIL  "+format+"\n", args...)
		failed = true
	}
	warn := func(format string, args ...any) { fmt.Fprintf(os.Stderr, "WARN  "+format+"\n", args...) }
	ok := func(format string, args ...any) { fmt.Printf("OK    "+format+"\n", args...) }

	if err := cfg.Validate(); err != nil {
		fail("%v", err)
		return 1
	}
	ok("settings: system id %s, udp/%d, web %d, metrics %s", cfg.SystemID, cfg.ListenPort, cfg.WebPort, cfg.MetricsAddr())

	if err := cfg.ResolveWebPass(); err != nil {
		fail("%v", err)
	} else if cfg.WebPass == "" {
		warn("no web password set: a random one is generated at every start")
	} else {
		ok("web user %q has a password", cfg.WebUser)
	}

	if cfg.TLSEnabled() {
		pair, err := tls.LoadX509KeyPair(cfg.WebTLSCert, cfg.WebTLSKey)
		if err != nil {
			fail("TLS certificate/key: %v", err)
		} else if cert, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			switch left := time.Until(cert.NotAfter); {
			case left <= 0:
				fail("TLS certificate expired on %s", cert.NotAfter.Format("2006-01-02"))
			case left < 30*24*time.Hour:
				warn("TLS certificate expires on %s", cert.NotAfter.Format("2006-01-02"))
			default:
				ok("TLS certificate valid until %s", cert.NotAfter.Format("2006-01-02"))
			}
		}
	}

	for _, dir := range []string{cfg.LogDir, cfg.ArchiveDir, cfg.AuditDir} {
		if err := checkWritable(dir); err != nil {
			fail("directory %s is not writable: %v", dir, err)
		} else {
			ok("directory %s is writable", dir)
		}
	}

	exporters, _ := cfg.ExporterPrefixes()
	if len(exporters) == 0 {
		warn("flows are accepted from any exporter (set ALLOWED_EXPORTERS)")
	} else {
		ok("accepting flows from %v", exporters)
	}

	switch {
	case cfg.RetentionDays == 0:
		warn("archives are kept forever (RETENTION_DAYS=0)")
	case cfg.RetentionDays < 365:
		warn("RETENTION_DAYS=%d is shorter than one year", cfg.RetentionDays)
	default:
		ok("archives older than %d days are deleted", cfg.RetentionDays)
	}

	tsaSettings := config.LoadTSASettings()
	if tsaSettings.Provider == config.ProviderZamane {
		if err := tsaSettings.Validate(); err != nil {
			fail("Zamane settings: %v", err)
		} else if _, err := exec.LookPath("java"); err != nil {
			fail("Zamane needs Java, but java is not in PATH")
		} else {
			ok("TSA provider: Zamane (%s)", tsaSettings.ZamaneServer)
		}
	} else {
		ok("TSA provider: FreeTSA")
	}

	// Notifications.
	if err := cfg.ResolveSMTPPass(); err != nil {
		fail("%v", err)
	}
	if channels := notify.Channels(cfg); len(channels) == 0 {
		warn("no notification channel: problems are only shown in the web UI (set ALERT_EMAIL_TO, ALERT_WEBHOOK_URL or ALERT_TELEGRAM_*)")
	} else {
		names := make([]string, len(channels))
		for i, c := range channels {
			names[i] = c.Name()
		}
		ok("notifications: %s (send a test from the status page)", strings.Join(names, ", "))
	}

	// Verification and backups.
	if cfg.VerifyIntervalHours > 0 {
		ok("archives are verified every %d hours, each one again every %d days", cfg.VerifyIntervalHours, cfg.VerifyFullDays)
	} else {
		warn("background verification of the archives is off (VERIFY_INTERVAL_HOURS=0)")
	}
	switch target, remote, err := cfg.Backup(); {
	case err != nil:
		fail("backup: %v", err)
	case target == "":
		warn("no backup target: the archives exist on one disk only (set BACKUP_TARGET)")
	case remote:
		if _, err := exec.LookPath("rsync"); err != nil {
			fail("backup to %s needs rsync, which is not in PATH", target)
		} else if cfg.BackupSSHKey != "" {
			if _, err := os.Stat(cfg.BackupSSHKey); err != nil {
				fail("backup SSH key: %v", err)
			} else {
				ok("backup every %d minutes to %s (rsync over SSH)", cfg.BackupIntervalMinutes, target)
			}
		} else {
			ok("backup every %d minutes to %s (rsync over SSH, default key)", cfg.BackupIntervalMinutes, target)
		}
	default:
		// Not created here: a missing directory may be a disk that is not
		// mounted, and the backup must not fill the system disk instead.
		if fi, err := os.Stat(target); err != nil || !fi.IsDir() {
			fail("backup directory %s does not exist (is the disk mounted?)", target)
		} else if err := checkWritable(target); err != nil {
			fail("backup directory %s is not writable: %v", target, err)
		} else {
			ok("backup every %d minutes to %s", cfg.BackupIntervalMinutes, target)
		}
	}

	// DHCP logs.
	if cfg.SyslogPort > 0 {
		allowed, _ := cfg.SyslogPrefixes()
		if len(allowed) == 0 {
			warn("DHCP syslog on udp/tcp %d is accepted from any address (set SYSLOG_ALLOWED)", cfg.SyslogPort)
		} else {
			ok("DHCP syslog on udp/tcp %d from %v", cfg.SyslogPort, allowed)
		}
	}

	if failed {
		return 1
	}
	return 0
}

func checkWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".netio-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// runTSAConfig shows or changes tsa_settings.json from the command line, for
// installers and for servers without access to the web UI.
func runTSAConfig(args []string) int {
	fs := flag.NewFlagSet("tsa-config", flag.ExitOnError)
	file := fs.String("file", "tsa_settings.json", "Settings file (the service reads it from its working directory)")
	provider := fs.String("provider", "", "freetsa or zamane; omit to show the current settings")
	jar := fs.String("jar", "", "Zamane: path of the Kamu SM client JAR")
	user := fs.String("user", "", "Zamane: customer number / user name")
	server := fs.String("server", "http://zd.kamusm.gov.tr", "Zamane: server URL")
	port := fs.String("port", "80", "Zamane: server port")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: netio.logger tsa-config [-file F] [-provider freetsa|zamane] [Zamane flags]")
		fmt.Fprintln(fs.Output(), "\nThe Zamane password is read from the ZAMANE_PASS environment variable, or from the")
		fmt.Fprint(fs.Output(), "first line of standard input. If it is empty, the stored password is kept.\n\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	current := &config.TSASettings{Provider: config.ProviderFreeTSA}
	if data, err := os.ReadFile(*file); err == nil {
		if err := json.Unmarshal(data, current); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", *file, err)
			return 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	if *provider == "" {
		shown := *current
		if shown.ZamanePass != "" {
			shown.ZamanePass = "********"
		}
		out, _ := json.MarshalIndent(shown, "", "  ")
		fmt.Println(string(out))
		return 0
	}

	settings := &config.TSASettings{Provider: *provider}
	if *provider == config.ProviderZamane {
		pass, ok := os.LookupEnv("ZAMANE_PASS")
		if !ok {
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && line == "" && !errors.Is(err, io.EOF) {
				fmt.Fprintln(os.Stderr, "error: reading the password:", err)
				return 1
			}
			pass = strings.TrimRight(line, "\r\n")
		}
		if pass == "" {
			pass = current.ZamanePass
		}
		settings.ZamaneJarPath = *jar
		settings.ZamaneUser = *user
		settings.ZamanePass = pass
		settings.ZamaneServer = *server
		settings.ZamanePort = *port
	}
	if err := settings.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := config.SaveTSASettingsTo(*file, settings); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("TSA provider set to %s in %s\n", settings.Provider, *file)
	return 0
}

func randomPassword() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("Cannot generate password: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func printBanner() {
	const banner = `
 ██████   █████ ██████████ ███████████  ███
░██████ ░░███ ░░███░░░░░█░█░░░███░░░█ ░░░
░███░███ ░███  ░███  █ ░ ░   ░███  ░  ████   ██████
░███░░███░███  ░██████       ░███    ░░███  ███░░███
░███ ░░██████  ░███░░█       ░███     ░███ ░███ ░███
░███  ░░█████  ░███ ░   █    ░███     ░███ ░███ ░███
 █████  ░░█████ ██████████    █████    █████░░██████
░░░░░    ░░░░░ ░░░░░░░░░░    ░░░░░    ░░░░░  ░░░░░░

             ████
           ░░███
            ░███   ██████   █████  ███████  ██████  ████████
            ░███  ███░░███ ███░░███ ███░░███ ███░░███░░███░░███
            ░███ ░███ ░███░███ ░███░███ ░███░███████  ░███ ░░░
            ░███ ░███ ░███░███ ░███░███ ░███░███░░░   ░███
            █████░░██████ ░░███████░░███████░░██████  █████
           ░░░░░  ░░░░░░   ░░░░░███ ░░░░░███ ░░░░░░  ░░░░░
                            ███ ░███ ███ ░███
                           ░░██████ ░░██████
                            ░░░░░░   ░░░░░░
`
	fmt.Fprint(os.Stderr, banner+"\n"+copyright+"\n\n")
}
