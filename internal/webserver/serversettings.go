// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// The settings of config.env the web UI may change (config.PanelKeys). They
// are saved in the panel files of the working directory and applied when the
// service restarts.

// settingLabels name the settings in error messages.
var settingLabels = map[string]string{
	"ALLOWED_EXPORTERS":        "İzin verilen cihazlar",
	"LOG_IPV6":                 "IPv6 akışları",
	"WORKER_COUNT":             "Çözümleyici iş parçacığı sayısı",
	"RETENTION_DAYS":           "Saklama süresi",
	"EXPORTER_SILENCE_MINUTES": "Susan cihaz uyarısı",
	"ALERT_REPEAT_HOURS":       "Uyarı tekrarı",
	"ALERT_EMAIL_TO":           "E-posta alıcıları",
	"SMTP_HOST":                "SMTP sunucusu",
	"SMTP_PORT":                "SMTP portu",
	"SMTP_TLS":                 "SMTP bağlantı güvenliği",
	"SMTP_FROM":                "Gönderen adresi",
	"SMTP_USER":                "SMTP kullanıcı adı",
	"ALERT_WEBHOOK_URL":        "Webhook adresi",
	"ALERT_TELEGRAM_TOKEN":     "Telegram bot token",
	"ALERT_TELEGRAM_CHAT":      "Telegram sohbet kimliği",
	"VERIFY_INTERVAL_HOURS":    "Doğrulama aralığı",
	"VERIFY_FULL_DAYS":         "Yeniden doğrulama süresi",
	"BACKUP_INTERVAL_MINUTES":  "Yedekleme aralığı",
	"SYSLOG_ALLOWED":           "İzin verilen DHCP sunucuları",
}

// intSettings are the numeric settings and their ranges, as setup.sh
// accepts them.
var intSettings = map[string][2]int{
	"WORKER_COUNT":             {1, 1024},
	"RETENTION_DAYS":           {0, 36500},
	"EXPORTER_SILENCE_MINUTES": {0, 10080},
	"ALERT_REPEAT_HOURS":       {0, 8760},
	"SMTP_PORT":                {1, 65535},
	"VERIFY_INTERVAL_HOURS":    {0, 8760},
	"VERIFY_FULL_DAYS":         {0, 36500},
	"BACKUP_INTERVAL_MINUTES":  {5, 10080},
}

// The checks of setup.sh (valid_email, valid_host, valid_opt_user,
// valid_tg_token, valid_tg_chat), so that "reconfigure" accepts what the web
// UI saved.
var (
	settingEmailRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	settingHostRe  = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	settingUserRe  = regexp.MustCompile(`^[A-Za-z0-9._@+-]{0,128}$`)
	settingTokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)
	settingChatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,64})$`)
)

// secretSettings are shown masked and kept when the mask comes back.
var secretSettings = map[string]bool{"ALERT_TELEGRAM_TOKEN": true, "ALERT_WEBHOOK_URL": true}

// splitSetting splits a list on commas and white space.
func splitSetting(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// normalizeSetting brings value to the form config.env uses.
func normalizeSetting(key, value string) string {
	value = strings.TrimSpace(value)
	switch key {
	case "ALLOWED_EXPORTERS", "ALERT_EMAIL_TO", "SYSLOG_ALLOWED":
		return strings.Join(splitSetting(value), ",")
	case "LOG_IPV6":
		if b, err := config.ParseBool(value); err == nil {
			return strconv.FormatBool(b)
		}
	case "SMTP_TLS":
		return strings.ToLower(value)
	}
	if _, ok := intSettings[key]; ok {
		if n, err := strconv.Atoi(value); err == nil {
			return strconv.Itoa(n)
		}
	}
	return value
}

// checkSetting checks a normalized value.
func checkSetting(key, value string) error {
	label := settingLabels[key]
	if r, ok := intSettings[key]; ok {
		if n, err := strconv.Atoi(value); err != nil || n < r[0] || n > r[1] {
			return fmt.Errorf("%s %d ile %d arasında bir sayı olmalı", label, r[0], r[1])
		}
		return nil
	}
	bad := func(item string) error { return fmt.Errorf("%s geçersiz: %q", label, item) }
	switch key {
	case "ALLOWED_EXPORTERS", "SYSLOG_ALLOWED":
		for _, item := range splitSetting(value) {
			if _, err := config.ParsePrefixes(item, ""); err != nil || strings.Contains(item, "%") {
				return fmt.Errorf("%s: %q bir IP adresi veya CIDR değil (örn. 192.168.1.1 veya 10.0.0.0/24)", label, item)
			}
		}
	case "LOG_IPV6":
		if value != "true" && value != "false" {
			return bad(value)
		}
	case "ALERT_EMAIL_TO":
		for _, a := range splitSetting(value) {
			if !settingEmailRe.MatchString(a) {
				return bad(a)
			}
		}
	case "SMTP_FROM":
		if value != "" && !settingEmailRe.MatchString(value) {
			return bad(value)
		}
	case "SMTP_HOST":
		if _, err := netip.ParseAddr(value); value != "" && !settingHostRe.MatchString(value) && err != nil {
			return bad(value)
		}
	case "SMTP_TLS":
		if value != "starttls" && value != "tls" && value != "none" {
			return fmt.Errorf("%s starttls, tls veya none olmalı", label)
		}
	case "SMTP_USER":
		if !settingUserRe.MatchString(value) {
			return fmt.Errorf("%s yalnızca harf, rakam ve . _ @ + - içerebilir (en çok 128 karakter)", label)
		}
	case "ALERT_WEBHOOK_URL":
		if config.CheckPanelValue(key, value) != nil {
			return fmt.Errorf("%s http:// veya https:// ile başlamalı; boşluk, tırnak, $, \\ ve # içeremez", label)
		}
	case "ALERT_TELEGRAM_TOKEN":
		if value != "" && !settingTokenRe.MatchString(value) {
			return fmt.Errorf("%s BotFather'ın verdiği biçimde olmalı (123456789:AAF...)", label)
		}
	case "ALERT_TELEGRAM_CHAT":
		if value != "" && !settingChatRe.MatchString(value) {
			return fmt.Errorf("%s sayısal bir kimlik (grup için -100...) veya @kanaladi olmalı", label)
		}
	}
	if config.CheckPanelValue(key, value) != nil {
		return fmt.Errorf("%s desteklenmeyen karakter içeriyor", label)
	}
	return nil
}

// maskWebhook shows only the scheme and host of a webhook: the path often
// holds a token.
func maskWebhook(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return maskedPassword
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// maskSetting hides the secret part of a value.
func maskSetting(key, value string) string {
	switch {
	case value == "":
		return ""
	case key == "ALERT_TELEGRAM_TOKEN":
		return maskedPassword
	case key == "ALERT_WEBHOOK_URL":
		return maskWebhook(value)
	}
	return value
}

// savedSettings returns the panel files and the configuration the service
// starts with at its next start.
func savedSettings() (*config.Panel, *config.Config, error) {
	p, err := config.ReadPanel("")
	if err != nil {
		return nil, nil, err
	}
	return p, loadSettings(p), nil
}

// loadSettings is the configuration with the panel p (nil: config.env only),
// with the SMTP password read.
func loadSettings(p *config.Panel) *config.Config {
	cfg := config.LoadWith(nil, p)
	if cfg.ResolveSMTPPass() != nil {
		cfg.SMTPPass = "" // the service would not start; nothing to keep
	}
	return cfg
}

// settingSource tells where the value of key comes from.
func settingSource(p *config.Panel, key string) string {
	if _, ok := p.Values[key]; ok {
		return "panel"
	}
	if _, ok := os.LookupEnv(key); ok {
		return "config"
	}
	if _, ok := os.LookupEnv("WORK_COUNT"); ok && key == "WORKER_COUNT" {
		return "config"
	}
	return "default"
}

type settingInfo struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Source  string `json:"source"`  // panel, config or default
	Pending bool   `json:"pending"` // saved, not yet in use
	Secret  bool   `json:"secret,omitempty"`
}

type serverSettings struct {
	Settings []settingInfo `json:"settings"`
	SMTPPass struct {
		Set     bool   `json:"set"`
		Source  string `json:"source"`
		Pending bool   `json:"pending"`
	} `json:"smtp_pass"`
	// Pending is true when a saved change waits for a restart.
	Pending bool `json:"pending"`
	// Restart is true when the web UI can restart the service.
	Restart bool `json:"restart"`
	// Backup and Syslog tell whether BACKUP_INTERVAL_MINUTES and
	// SYSLOG_ALLOWED are in use (their targets are set on the server).
	Backup bool `json:"backup"`
	Syslog bool `json:"syslog"`
}

func (s *server) serverSettings() (*serverSettings, error) {
	p, saved, err := savedSettings()
	if err != nil {
		return nil, err
	}
	out := &serverSettings{
		Restart: s.Restart != nil,
		Backup:  s.cfg.BackupTarget != "",
		Syslog:  s.cfg.SyslogPort > 0,
	}
	for _, k := range config.PanelKeys {
		v := saved.PanelValue(k)
		info := settingInfo{
			Key:     k,
			Value:   maskSetting(k, v),
			Source:  settingSource(p, k),
			Pending: v != s.cfg.PanelValue(k),
			Secret:  secretSettings[k],
		}
		out.Settings = append(out.Settings, info)
		out.Pending = out.Pending || info.Pending
	}
	out.SMTPPass.Set = saved.SMTPPass != ""
	out.SMTPPass.Pending = saved.SMTPPass != s.cfg.SMTPPass
	out.Pending = out.Pending || out.SMTPPass.Pending
	switch {
	case p.SMTPPass != nil:
		out.SMTPPass.Source = "panel"
	case os.Getenv("SMTP_PASS") != "" || os.Getenv("SMTP_PASS_FILE") != "":
		out.SMTPPass.Source = "config"
	default:
		out.SMTPPass.Source = "default"
	}
	return out, nil
}

func (s *server) handleGetServerSettings(w http.ResponseWriter, r *http.Request) {
	out, err := s.serverSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Ayarlar okunamadı: "+err.Error())
		return
	}
	writeJSON(w, out)
}

type serverSettingsRequest struct {
	// Values are the settings to change; the others keep their value.
	Values map[string]string `json:"values"`
	// SMTPPass is a new SMTP password; empty or masked keeps the current one.
	SMTPPass string `json:"smtp_pass"`
	// Reset drops every change made in the web UI: config.env applies again.
	Reset bool `json:"reset"`
	// ConfirmRetention confirms a shorter retention period, which deletes
	// archives.
	ConfirmRetention bool `json:"confirm_retention"`
}

// smtpTarget is where the SMTP password is sent.
func smtpTarget(get func(string) string) string {
	return strings.Join([]string{get("SMTP_HOST"), get("SMTP_PORT"), get("SMTP_TLS"), get("SMTP_USER")}, "\x00")
}

func (s *server) handleSaveServerSettings(w http.ResponseWriter, r *http.Request) {
	var req serverSettingsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	old, saved, err := savedSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Ayarlar okunamadı: "+err.Error())
		return
	}
	base := loadSettings(nil) // config.env and the defaults
	next := &config.Panel{Values: map[string]string{}}
	if !req.Reset {
		values := map[string]string{}
		for _, k := range config.PanelKeys {
			values[k] = normalizeSetting(k, saved.PanelValue(k))
		}
		for k, v := range req.Values {
			if !config.IsPanelKey(k) {
				writeError(w, http.StatusBadRequest, k+" web arayüzünden değiştirilemez; "+setupHint)
				return
			}
			v = normalizeSetting(k, v)
			if secretSettings[k] && values[k] != "" && v == maskSetting(k, values[k]) {
				continue // the masked value came back: keep the secret
			}
			if err := checkSetting(k, v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			values[k] = v
		}
		if values["ALERT_EMAIL_TO"] != "" && (values["SMTP_HOST"] == "" || values["SMTP_FROM"] == "") {
			writeError(w, http.StatusBadRequest, "E-posta bildirimi için SMTP sunucusu ve gönderen adresi gerekir")
			return
		}
		if (values["ALERT_TELEGRAM_TOKEN"] == "") != (values["ALERT_TELEGRAM_CHAT"] == "") {
			writeError(w, http.StatusBadRequest, "Telegram için bot token ve sohbet kimliği birlikte girilmeli")
			return
		}
		for _, k := range config.PanelKeys {
			if values[k] != normalizeSetting(k, base.PanelValue(k)) {
				next.Values[k] = values[k]
			}
		}

		// The stored SMTP password is kept only for the server, port,
		// security and user it was entered for. Otherwise whoever holds a
		// session could send it to a server of their choice.
		newPass := req.SMTPPass != "" && req.SMTPPass != maskedPassword
		switch {
		case values["SMTP_USER"] == "":
			// No authentication: no password is needed.
		case newPass:
			if strings.ContainsAny(req.SMTPPass, "\r\n") {
				writeError(w, http.StatusBadRequest, "SMTP şifresi tek satır olmalı")
				return
			}
			if req.SMTPPass != base.SMTPPass || smtpTarget(func(k string) string { return values[k] }) != smtpTarget(base.PanelValue) {
				next.SMTPPass = &req.SMTPPass
			}
		case saved.SMTPPass != "" && smtpTarget(func(k string) string { return values[k] }) != smtpTarget(saved.PanelValue):
			writeError(w, http.StatusBadRequest, "SMTP sunucusu, portu, bağlantı güvenliği veya kullanıcı adı değiştiği için SMTP şifresini yeniden girin")
			return
		case saved.SMTPPass == "" && values["ALERT_EMAIL_TO"] != "":
			writeError(w, http.StatusBadRequest, "SMTP kullanıcı adı için şifre girin")
			return
		default:
			next.SMTPPass = old.SMTPPass
		}
	}

	cand := loadSettings(next)
	if err := cand.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "Geçersiz ayar: "+err.Error())
		return
	}
	if _, err := cand.ExporterPrefixes(); err != nil {
		writeError(w, http.StatusBadRequest, "Geçersiz ayar: "+err.Error())
		return
	}
	if _, err := cand.SyslogPrefixes(); err != nil {
		writeError(w, http.StatusBadRequest, "Geçersiz ayar: "+err.Error())
		return
	}
	if n := cand.RetentionDays; n != 0 && (saved.RetentionDays == 0 || n < saved.RetentionDays) && !req.ConfirmRetention {
		writeError(w, http.StatusConflict, fmt.Sprintf("Saklama süresi %d güne iniyor: servis yeniden başladığında bundan eski imzalı arşivler kalıcı olarak silinir. Onaylayıp yeniden kaydedin.", n))
		return
	}

	var changes []string
	for _, k := range config.PanelKeys {
		before, after := saved.PanelValue(k), cand.PanelValue(k)
		switch {
		case before == after:
		case secretSettings[k]:
			changes = append(changes, k+" değişti")
		default:
			changes = append(changes, fmt.Sprintf("%s: %q → %q", k, before, after))
		}
	}
	if saved.SMTPPass != cand.SMTPPass {
		changes = append(changes, "SMTP_PASS değişti")
	}
	user := webauth.User(r)
	if err := next.Save("", user); err != nil {
		writeError(w, http.StatusInternalServerError, "Ayarlar kaydedilemedi: "+err.Error())
		return
	}
	if len(changes) > 0 || req.Reset {
		detail := strings.Join(changes, "; ")
		if req.Reset {
			detail = strings.TrimSuffix("config.env değerlerine dönüldü; "+detail, "; ")
		}
		s.audit.record(r, user, "server_settings", detail)
	}
	out, err := s.serverSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Ayarlar okunamadı: "+err.Error())
		return
	}
	writeJSON(w, out)
}

func (s *server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if !decodeJSON(w, r, &struct{}{}) {
		return
	}
	if s.Restart == nil {
		writeError(w, http.StatusConflict, "Servis web arayüzünden yeniden başlatılamıyor (systemd altında çalışmıyor); sunucuda yeniden başlatın")
		return
	}
	user := webauth.User(r)
	s.audit.record(r, user, "restart", "")
	writeJSON(w, map[string]string{"status": "restarting"})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// Let the response reach the browser first.
	go func() {
		time.Sleep(500 * time.Millisecond)
		s.Restart(user)
	}()
}
