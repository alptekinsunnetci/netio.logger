// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package config loads the runtime configuration from environment variables
// and command line flags, and the TSA settings edited from the web UI.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// TSA providers.
const (
	ProviderFreeTSA = "freetsa"
	ProviderZamane  = "zamane"
)

// TSASettings selects the timestamp authority. It is edited from the web UI
// and stored in tsa_settings.json in the working directory.
type TSASettings struct {
	Provider      string `json:"provider"`
	ZamaneJarPath string `json:"zamane_jar_path"`
	ZamaneUser    string `json:"zamane_user"`
	ZamanePass    string `json:"zamane_pass"`
	ZamaneServer  string `json:"zamane_server"`
	ZamanePort    string `json:"zamane_port"`
}

const tsaSettingsFile = "tsa_settings.json"

// LoadTSASettings returns the stored TSA settings, or FreeTSA by default.
func LoadTSASettings() *TSASettings {
	settings := &TSASettings{Provider: ProviderFreeTSA}
	data, err := os.ReadFile(tsaSettingsFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("Warning: cannot read %s, using FreeTSA: %v", tsaSettingsFile, err)
		}
		return settings
	}
	if err := json.Unmarshal(data, settings); err != nil {
		log.Printf("Warning: invalid %s, using FreeTSA: %v", tsaSettingsFile, err)
		return &TSASettings{Provider: ProviderFreeTSA}
	}
	if settings.Provider == "" {
		settings.Provider = ProviderFreeTSA
	}
	return settings
}

// Validate checks the settings before they are saved.
func (s *TSASettings) Validate() error {
	switch s.Provider {
	case ProviderFreeTSA:
		return nil
	case ProviderZamane:
	default:
		return fmt.Errorf("geçersiz sağlayıcı: %q", s.Provider)
	}
	if s.ZamaneJarPath == "" || s.ZamaneUser == "" || s.ZamanePass == "" || s.ZamaneServer == "" {
		return errors.New("zamane için JAR yolu, kullanıcı adı, şifre ve sunucu zorunludur")
	}
	if !strings.EqualFold(filepath.Ext(s.ZamaneJarPath), ".jar") {
		return errors.New("JAR dosya yolu .jar ile bitmelidir")
	}
	if st, err := os.Stat(s.ZamaneJarPath); err != nil || st.IsDir() {
		return fmt.Errorf("JAR dosyası bulunamadı: %s", s.ZamaneJarPath)
	}
	u, err := url.Parse(s.ZamaneServer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("sunucu URL'si http:// veya https:// ile başlamalıdır")
	}
	if s.ZamanePort != "" {
		if p, err := strconv.Atoi(s.ZamanePort); err != nil || p < 1 || p > 65535 {
			return errors.New("geçersiz port")
		}
	}
	return nil
}

// SaveTSASettings stores the settings in the working directory, where
// LoadTSASettings reads them.
func SaveTSASettings(s *TSASettings) error {
	return SaveTSASettingsTo(tsaSettingsFile, s)
}

// SaveTSASettingsTo stores the settings atomically with owner-only
// permissions.
func SaveTSASettingsTo(path string, s *TSASettings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tsa_settings-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Config is the runtime configuration.
type Config struct {
	ListenPort       int
	MetricsPort      int
	MetricsBind      string // address for /metrics and /health; empty = all interfaces
	LogDir           string
	ArchiveDir       string
	SystemID         string
	WorkerCount      int
	WebPort          int
	WebUser          string
	WebPass          string
	WebPassFile      string // read the web password from this file if WebPass is empty
	WebTLSCert       string // serve the web UI over HTTPS with this certificate...
	WebTLSKey        string // ...and key (PEM files)
	AllowedExporters string // comma separated IPs or CIDR prefixes; empty = any
	LogIPv6          bool   // log IPv6 flows (IPv4 flows are always logged)
	RetentionDays    int    // delete archives older than this many days; 0 = keep forever

	// Web UI accounts besides WEB_USER, and the audit log; relative paths
	// are in the working directory.
	UsersFile string
	AuditDir  string

	// Alerts: e-mail, webhook and Telegram. Empty settings disable a channel.
	AlertEmailTo           string // comma separated addresses
	SMTPHost               string
	SMTPPort               int
	SMTPUser               string
	SMTPPass               string
	SMTPPassFile           string
	SMTPFrom               string
	SMTPTLS                string // starttls, tls or none
	AlertWebhookURL        string
	TelegramToken          string
	TelegramChat           string
	AlertRepeatHours       int // repeat an unresolved alert this often; 0 = once
	ExporterSilenceMinutes int // warn when a known exporter is silent this long; 0 = off

	// Automatic verification of the archives and backup copies.
	VerifyIntervalHours   int    // verify new archives this often; 0 = off
	VerifyFullDays        int    // verify every archive again this often; 0 = off
	BackupTarget          string // a directory or user@host:/path (rsync over SSH); empty = off
	BackupSSHKey          string // private key for an SSH target
	BackupIntervalMinutes int

	// Syslog receiver for DHCP lease logs.
	SyslogPort    int    // UDP and TCP; 0 = off
	SyslogAllowed string // comma separated IPs or CIDR prefixes; empty = any
}

// Load builds the configuration from environment variables and the settings
// changed in the web UI (PanelFile and PanelSMTPPassFile in the working
// directory), which take precedence; non-empty string and non-zero integer
// fields of overrides (command line flags) take precedence over both.
// LogIPv6 and RetentionDays are not taken from overrides, because their zero
// values are meaningful; the caller sets them when the flag was given.
func Load(overrides *Config) *Config {
	p, err := ReadPanel("")
	if err != nil {
		log.Printf("Warning: reading the settings changed in the web UI: %v", err)
	}
	return LoadWith(overrides, p)
}

// LoadWith is Load with the given web UI settings instead of the files; a
// nil panel uses the environment only.
func LoadWith(overrides *Config, p *Panel) *Config {
	lookup := os.LookupEnv
	if p != nil && len(p.Values) > 0 {
		lookup = func(key string) (string, bool) {
			if v, ok := p.Values[key]; ok {
				return v, true
			}
			return os.LookupEnv(key)
		}
	}
	getEnv := func(key, fallback string) string { return getEnvFrom(lookup, key, fallback) }
	getEnvInt := func(key string, fallback int) int { return getEnvIntFrom(lookup, key, fallback) }
	getEnvBool := func(key string, fallback bool) bool { return getEnvBoolFrom(lookup, key, fallback) }
	cfg := &Config{
		ListenPort:       getEnvInt("LISTEN_PORT", 2055),
		MetricsPort:      getEnvInt("METRICS_PORT", 8081),
		MetricsBind:      getEnv("METRICS_BIND", ""),
		LogDir:           getEnv("LOG_DIR", "./logs"),
		ArchiveDir:       getEnv("ARCHIVE_DIR", "./archive"),
		SystemID:         getEnv("SYSTEM_ID", "netio-01"),
		WorkerCount:      getEnvInt("WORKER_COUNT", getEnvInt("WORK_COUNT", 1)),
		WebPort:          getEnvInt("WEB_PORT", 8080),
		WebUser:          getEnv("WEB_USER", "admin"),
		WebPass:          getEnv("WEB_PASS", ""),
		WebPassFile:      getEnv("WEB_PASS_FILE", ""),
		WebTLSCert:       getEnv("WEB_TLS_CERT", ""),
		WebTLSKey:        getEnv("WEB_TLS_KEY", ""),
		AllowedExporters: getEnv("ALLOWED_EXPORTERS", ""),
		LogIPv6:          getEnvBool("LOG_IPV6", true),
		RetentionDays:    getEnvInt("RETENTION_DAYS", 0),

		UsersFile: getEnv("USERS_FILE", "users.json"),
		AuditDir:  getEnv("AUDIT_DIR", "audit"),

		AlertEmailTo:           getEnv("ALERT_EMAIL_TO", ""),
		SMTPHost:               getEnv("SMTP_HOST", ""),
		SMTPPort:               getEnvInt("SMTP_PORT", 587),
		SMTPUser:               getEnv("SMTP_USER", ""),
		SMTPPass:               getEnv("SMTP_PASS", ""),
		SMTPPassFile:           getEnv("SMTP_PASS_FILE", ""),
		SMTPFrom:               getEnv("SMTP_FROM", ""),
		SMTPTLS:                strings.ToLower(getEnv("SMTP_TLS", "starttls")),
		AlertWebhookURL:        getEnv("ALERT_WEBHOOK_URL", ""),
		TelegramToken:          getEnv("ALERT_TELEGRAM_TOKEN", ""),
		TelegramChat:           getEnv("ALERT_TELEGRAM_CHAT", ""),
		AlertRepeatHours:       getEnvInt("ALERT_REPEAT_HOURS", 24),
		ExporterSilenceMinutes: getEnvInt("EXPORTER_SILENCE_MINUTES", 15),

		VerifyIntervalHours:   getEnvInt("VERIFY_INTERVAL_HOURS", 24),
		VerifyFullDays:        getEnvInt("VERIFY_FULL_DAYS", 30),
		BackupTarget:          getEnv("BACKUP_TARGET", ""),
		BackupSSHKey:          getEnv("BACKUP_SSH_KEY", ""),
		BackupIntervalMinutes: getEnvInt("BACKUP_INTERVAL_MINUTES", 60),

		SyslogPort:    getEnvInt("SYSLOG_PORT", 0),
		SyslogAllowed: getEnv("SYSLOG_ALLOWED", ""),
	}
	if p != nil && p.SMTPPass != nil {
		cfg.SMTPPass, cfg.SMTPPassFile = *p.SMTPPass, ""
	}

	if o := overrides; o != nil {
		setInt := func(dst *int, v int) {
			if v != 0 {
				*dst = v
			}
		}
		setStr := func(dst *string, v string) {
			if v != "" {
				*dst = v
			}
		}
		setInt(&cfg.ListenPort, o.ListenPort)
		setInt(&cfg.MetricsPort, o.MetricsPort)
		setStr(&cfg.MetricsBind, o.MetricsBind)
		setStr(&cfg.LogDir, o.LogDir)
		setStr(&cfg.ArchiveDir, o.ArchiveDir)
		setStr(&cfg.SystemID, o.SystemID)
		setInt(&cfg.WorkerCount, o.WorkerCount)
		setInt(&cfg.WebPort, o.WebPort)
		setStr(&cfg.WebUser, o.WebUser)
		setStr(&cfg.WebPass, o.WebPass)
		setStr(&cfg.WebPassFile, o.WebPassFile)
		setStr(&cfg.WebTLSCert, o.WebTLSCert)
		setStr(&cfg.WebTLSKey, o.WebTLSKey)
		setStr(&cfg.AllowedExporters, o.AllowedExporters)
	}
	return cfg
}

// systemIDRe restricts the system ID to characters that are safe in file names.
var systemIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Validate checks the configuration.
func (c *Config) Validate() error {
	if !systemIDRe.MatchString(c.SystemID) || strings.Trim(c.SystemID, ".") == "" {
		return fmt.Errorf("invalid system id %q: use 1-64 characters from A-Z a-z 0-9 . _ -", c.SystemID)
	}
	for name, port := range map[string]int{"listen": c.ListenPort, "metrics": c.MetricsPort, "web": c.WebPort} {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid %s port %d", name, port)
		}
	}
	if c.WorkerCount < 1 || c.WorkerCount > 1024 {
		return fmt.Errorf("invalid worker count %d (1-1024)", c.WorkerCount)
	}
	if c.LogDir == "" || c.ArchiveDir == "" {
		return errors.New("log and archive directories must be set")
	}
	if c.WebUser == "" || strings.ContainsAny(c.WebUser, ":\r\n") {
		return fmt.Errorf("invalid web user %q: must not be empty or contain ':'", c.WebUser)
	}
	if c.MetricsBind != "" {
		if _, err := netip.ParseAddr(c.MetricsBind); err != nil {
			return fmt.Errorf("invalid metrics bind address %q: use an IP address such as 127.0.0.1", c.MetricsBind)
		}
	}
	if (c.WebTLSCert == "") != (c.WebTLSKey == "") {
		return errors.New("WEB_TLS_CERT and WEB_TLS_KEY must be set together")
	}
	if c.RetentionDays < 0 || c.RetentionDays > 36500 {
		return fmt.Errorf("invalid retention %d days (0 = keep forever, at most 36500)", c.RetentionDays)
	}
	if _, err := c.ExporterPrefixes(); err != nil {
		return err
	}
	if _, err := ParsePrefixes(c.SyslogAllowed, "syslog source"); err != nil {
		return err
	}
	if c.SyslogPort < 0 || c.SyslogPort > 65535 {
		return fmt.Errorf("invalid syslog port %d (0 = off)", c.SyslogPort)
	}
	if c.SyslogPort != 0 && (c.SyslogPort == c.WebPort || c.SyslogPort == c.MetricsPort) {
		return fmt.Errorf("syslog port %d is already used by the web or metrics server", c.SyslogPort)
	}
	if c.SyslogPort != 0 && c.SyslogPort == c.ListenPort {
		return fmt.Errorf("syslog port %d is already used for NetFlow/IPFIX", c.SyslogPort)
	}
	return c.validateAlerts()
}

// smtpTLSModes are the accepted SMTP_TLS values.
var smtpTLSModes = map[string]bool{"starttls": true, "tls": true, "none": true}

func (c *Config) validateAlerts() error {
	if c.AlertEmailTo != "" {
		if c.SMTPHost == "" || c.SMTPFrom == "" {
			return errors.New("ALERT_EMAIL_TO needs SMTP_HOST and SMTP_FROM")
		}
		for _, a := range c.AlertRecipients() {
			if !strings.Contains(a, "@") {
				return fmt.Errorf("invalid alert e-mail address %q", a)
			}
		}
	}
	if c.SMTPTLS != "" && !smtpTLSModes[c.SMTPTLS] {
		return fmt.Errorf("invalid SMTP_TLS %q: use starttls, tls or none", c.SMTPTLS)
	}
	if c.AlertEmailTo != "" && (c.SMTPPort < 1 || c.SMTPPort > 65535) {
		return fmt.Errorf("invalid SMTP port %d", c.SMTPPort)
	}
	if c.AlertWebhookURL != "" {
		u, err := url.Parse(c.AlertWebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("ALERT_WEBHOOK_URL must be an http:// or https:// URL")
		}
	}
	if (c.TelegramToken == "") != (c.TelegramChat == "") {
		return errors.New("ALERT_TELEGRAM_TOKEN and ALERT_TELEGRAM_CHAT must be set together")
	}
	if c.TelegramToken != "" && !telegramTokenRe.MatchString(c.TelegramToken) {
		return errors.New("ALERT_TELEGRAM_TOKEN does not look like a bot token (123456:ABC...)")
	}
	for name, v := range map[string]int{
		"ALERT_REPEAT_HOURS": c.AlertRepeatHours, "EXPORTER_SILENCE_MINUTES": c.ExporterSilenceMinutes,
		"VERIFY_INTERVAL_HOURS": c.VerifyIntervalHours, "VERIFY_FULL_DAYS": c.VerifyFullDays,
	} {
		if v < 0 {
			return fmt.Errorf("%s must not be negative", name)
		}
	}
	if c.BackupTarget != "" {
		if c.BackupIntervalMinutes < 5 {
			return errors.New("BACKUP_INTERVAL_MINUTES must be at least 5")
		}
		if _, _, err := c.Backup(); err != nil {
			return err
		}
	}
	return nil
}

var (
	telegramTokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)
	// sshTargetRe is user@host:/absolute/path; host may be [IPv6].
	sshTargetRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}@(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253}):(/[A-Za-z0-9._/-]*)$`)
)

// Backup returns the backup target: a local directory (remote false) or an
// SSH destination user@host:/path for rsync.
func (c *Config) Backup() (target string, remote bool, err error) {
	t := strings.TrimSpace(c.BackupTarget)
	switch {
	case t == "":
		return "", false, nil
	case sshTargetRe.MatchString(t):
		return t, true, nil
	case strings.Contains(t, "@") || strings.Contains(t, ":") && !filepath.IsAbs(t):
		return "", false, fmt.Errorf("invalid BACKUP_TARGET %q: use an absolute directory or user@host:/path", t)
	case !filepath.IsAbs(t):
		return "", false, fmt.Errorf("BACKUP_TARGET %q must be an absolute directory", t)
	}
	return filepath.Clean(t), false, nil
}

// AlertRecipients returns the addresses of ALERT_EMAIL_TO.
func (c *Config) AlertRecipients() []string {
	var out []string
	for _, a := range strings.Split(c.AlertEmailTo, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// ResolveSMTPPass reads the SMTP password from SMTPPassFile when SMTPPass is
// not set.
func (c *Config) ResolveSMTPPass() error {
	if c.SMTPPass != "" || c.SMTPPassFile == "" {
		return nil
	}
	data, err := os.ReadFile(c.SMTPPassFile)
	if err != nil {
		return fmt.Errorf("cannot read SMTP password file: %w", err)
	}
	c.SMTPPass = strings.TrimRight(string(data), "\r\n")
	return nil
}

// TLSEnabled reports whether the web UI is served over HTTPS.
func (c *Config) TLSEnabled() bool { return c.WebTLSCert != "" && c.WebTLSKey != "" }

// MetricsAddr is the listen address of the monitoring server.
func (c *Config) MetricsAddr() string {
	return net.JoinHostPort(c.MetricsBind, strconv.Itoa(c.MetricsPort))
}

// ResolveWebPass reads the web password from WebPassFile when WebPass is not
// set. A trailing line break is removed.
func (c *Config) ResolveWebPass() error {
	if c.WebPass != "" || c.WebPassFile == "" {
		return nil
	}
	f, err := os.Open(c.WebPassFile)
	if err != nil {
		return fmt.Errorf("cannot read web password file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return fmt.Errorf("cannot read web password file: %w", err)
	}
	if len(data) > 4096 {
		return fmt.Errorf("web password file %s is too large", c.WebPassFile)
	}
	pass := strings.TrimRight(string(data), "\r\n")
	if pass == "" {
		return fmt.Errorf("web password file %s is empty", c.WebPassFile)
	}
	c.WebPass = pass
	return nil
}

// ExporterPrefixes parses AllowedExporters. An empty result allows any exporter.
func (c *Config) ExporterPrefixes() ([]netip.Prefix, error) {
	return ParsePrefixes(c.AllowedExporters, "allowed exporter")
}

// SyslogPrefixes parses SyslogAllowed. An empty result allows any source.
func (c *Config) SyslogPrefixes() ([]netip.Prefix, error) {
	return ParsePrefixes(c.SyslogAllowed, "syslog source")
}

// ParsePrefixes parses a comma separated list of addresses and prefixes.
func ParsePrefixes(list, what string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid %s %q: %w", what, item, err)
			}
			prefixes = append(prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid %s %q: %w", what, item, err)
		}
		a = a.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return prefixes, nil
}

func getEnvFrom(lookup func(string) (string, bool), key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}

func getEnvBoolFrom(lookup func(string) (string, bool), key string, fallback bool) bool {
	if value, ok := lookup(key); ok {
		if val, err := ParseBool(value); err == nil {
			return val
		}
		log.Printf("Warning: ignoring invalid %s=%q", key, value)
	}
	return fallback
}

// ParseBool accepts true/false, yes/no, on/off and 1/0 (any case).
func ParseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on", "evet":
		return true, nil
	case "0", "false", "no", "off", "hayir", "hayır":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", s)
}

func getEnvIntFrom(lookup func(string) (string, bool), key string, fallback int) int {
	if value, ok := lookup(key); ok {
		if val, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			return val
		}
		log.Printf("Warning: ignoring invalid %s=%q", key, value)
	}
	return fallback
}
