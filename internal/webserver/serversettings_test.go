// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/audit"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
)

// settingsEnv starts the web UI with env as config.env and the running
// configuration loaded from it.
func settingsEnv(t *testing.T, env map[string]string, restart func(string)) *env {
	t.Helper()
	for _, k := range append(config.PanelKeys, "SMTP_PASS", "SMTP_PASS_FILE", "WORK_COUNT") {
		t.Setenv(k, "") // restored after the test
		os.Unsetenv(k)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	return newEnv(t, "p", func(o *Options) {
		c := config.LoadWith(nil, nil)
		if err := c.ResolveSMTPPass(); err != nil {
			t.Fatal(err)
		}
		c.LogDir, c.ArchiveDir, c.SystemID = o.Config.LogDir, o.Config.ArchiveDir, o.Config.SystemID
		c.WebUser, c.WebPass = o.Config.WebUser, o.Config.WebPass
		*o.Config = *c
		o.Restart = restart
	})
}

func getSettings(t *testing.T, h http.Handler) (serverSettings, map[string]settingInfo) {
	t.Helper()
	var st serverSettings
	get(t, h, "/api/server-settings", &st)
	byKey := map[string]settingInfo{}
	for _, s := range st.Settings {
		byKey[s.Key] = s
	}
	return st, byKey
}

func postSettings(h http.Handler, body string) (int, string) {
	rec := do(h, "POST", "/api/server-settings", "admin", "p", jsonHdr, body)
	return rec.Code, rec.Body.String()
}

func TestServerSettings(t *testing.T) {
	restarted := make(chan string, 1)
	e := settingsEnv(t, map[string]string{
		"RETENTION_DAYS":    "730",
		"ALERT_WEBHOOK_URL": "https://hooks.example.com/services/T000/B000/secret-path",
	}, func(user string) { restarted <- user })
	h := e.h

	st, s := getSettings(t, h)
	if st.Pending || !st.Restart || st.Backup || st.Syslog {
		t.Fatalf("initial state: %+v", st)
	}
	if w := s["ALERT_WEBHOOK_URL"]; w.Value != "https://hooks.example.com/…" || !w.Secret || w.Source != "config" {
		t.Fatalf("webhook not masked: %+v", w)
	}
	if r := s["RETENTION_DAYS"]; r.Value != "730" || r.Source != "config" {
		t.Fatalf("retention: %+v", r)
	}
	if w := s["WORKER_COUNT"]; w.Value != "1" || w.Source != "default" {
		t.Fatalf("worker count: %+v", w)
	}
	if len(st.Settings) != len(config.PanelKeys) {
		t.Fatalf("%d settings, want %d", len(st.Settings), len(config.PanelKeys))
	}

	// Lists are normalized; the masked webhook keeps the stored one.
	code, body := postSettings(h, `{"values":{"ALLOWED_EXPORTERS":" 192.0.2.1, 198.51.100.0/24 ","WORKER_COUNT":"04",
		"ALERT_WEBHOOK_URL":"https://hooks.example.com/…","LOG_IPV6":"false"}}`)
	if code != http.StatusOK {
		t.Fatalf("save: %d %s", code, body)
	}
	data, err := os.ReadFile(config.PanelFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ALLOWED_EXPORTERS=192.0.2.1,198.51.100.0/24\n", "WORKER_COUNT=4\n", "LOG_IPV6=false\n", "(admin, "} {
		if !strings.Contains(string(data), want) {
			t.Errorf("panel file lacks %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "WEBHOOK") || strings.Contains(string(data), "RETENTION") {
		t.Errorf("unchanged settings stored:\n%s", data)
	}
	if fi, err := os.Stat(config.PanelFile); err != nil || fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("panel file mode: %v %v", fi.Mode(), err)
	}
	st, s = getSettings(t, h)
	if !st.Pending || !s["WORKER_COUNT"].Pending || s["WORKER_COUNT"].Source != "panel" || s["RETENTION_DAYS"].Pending {
		t.Fatalf("after save: %+v", st)
	}
	if got := config.Load(nil); got.WorkerCount != 4 || got.AllowedExporters != "192.0.2.1,198.51.100.0/24" || got.LogIPv6 ||
		got.AlertWebhookURL != "https://hooks.example.com/services/T000/B000/secret-path" {
		t.Fatalf("next start: %+v", got)
	}
	var resp struct{ Events []audit.Event }
	get(t, h, "/api/audit", &resp)
	if len(resp.Events) == 0 || resp.Events[0].Action != "server_settings" ||
		!strings.Contains(resp.Events[0].Detail, `WORKER_COUNT: "1" → "4"`) || strings.Contains(resp.Events[0].Detail, "WEBHOOK") {
		t.Fatalf("audit: %+v", resp.Events)
	}

	// Rejected: settings only the server changes, and invalid values.
	for _, bad := range []string{
		`{"values":{"LOG_DIR":"/tmp"}}`,
		`{"values":{"SYSTEM_ID":"x"}}`,
		`{"values":{"ALLOWED_EXPORTERS":"not-an-address"}}`,
		`{"values":{"ALLOWED_EXPORTERS":"192.0.2.1/33"}}`,
		`{"values":{"WORKER_COUNT":"0"}}`,
		`{"values":{"WORKER_COUNT":"many"}}`,
		`{"values":{"BACKUP_INTERVAL_MINUTES":"1"}}`,
		`{"values":{"ALERT_WEBHOOK_URL":"ftp://example.com/x"}}`,
		`{"values":{"ALERT_WEBHOOK_URL":"https://example.com/a b"}}`,
		`{"values":{"ALERT_EMAIL_TO":"noc@example.com"}}`,
		`{"values":{"ALERT_TELEGRAM_TOKEN":"123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ"}}`,
		`{"values":{"ALERT_TELEGRAM_CHAT":"not a chat"}}`,
		`{"values":{"SMTP_TLS":"ssl"}}`,
		`{"values":{"LOG_IPV6":"maybe"}}`,
		`{"values":{"SMTP_HOST":"smtp.example.com\nX=1"}}`,
	} {
		if code, body := postSettings(h, bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}

	// A shorter retention deletes archives: it must be confirmed.
	if code, body := postSettings(h, `{"values":{"RETENTION_DAYS":"400"}}`); code != http.StatusConflict || !strings.Contains(body, "400 güne") {
		t.Fatalf("shorter retention unconfirmed: %d %s", code, body)
	}
	if code, body := postSettings(h, `{"values":{"RETENTION_DAYS":"400"},"confirm_retention":true}`); code != http.StatusOK {
		t.Fatalf("shorter retention confirmed: %d %s", code, body)
	}
	if code, body := postSettings(h, `{"values":{"RETENTION_DAYS":"0"}}`); code != http.StatusOK {
		t.Fatalf("keep forever: %d %s", code, body)
	}

	// A new webhook replaces the stored one; clearing works too.
	if code, body := postSettings(h, `{"values":{"ALERT_WEBHOOK_URL":"https://chat.example.org/hooks/abc?x=1"}}`); code != http.StatusOK {
		t.Fatalf("new webhook: %d %s", code, body)
	}
	if got := config.Load(nil).AlertWebhookURL; got != "https://chat.example.org/hooks/abc?x=1" {
		t.Fatalf("webhook: %q", got)
	}

	// Reset: config.env applies again. Its 730 days are shorter than
	// "forever", so this too needs the confirmation.
	if code, _ := postSettings(h, `{"reset":true}`); code != http.StatusConflict {
		t.Fatalf("reset unconfirmed: %d", code)
	}
	if code, body := postSettings(h, `{"reset":true,"confirm_retention":true}`); code != http.StatusOK {
		t.Fatalf("reset: %d %s", code, body)
	}
	if _, err := os.Stat(config.PanelFile); !os.IsNotExist(err) {
		t.Fatalf("panel file after reset: %v", err)
	}
	if st, _ := getSettings(t, h); st.Pending {
		t.Fatalf("pending after reset: %+v", st)
	}

	// Restart.
	if c := do(h, "POST", "/api/restart", "admin", "p", nil, "{}").Code; c != http.StatusUnsupportedMediaType {
		t.Fatalf("restart without JSON: %d", c)
	}
	if rec := do(h, "POST", "/api/restart", "admin", "p", jsonHdr, "{}"); rec.Code != http.StatusOK {
		t.Fatalf("restart: %d %s", rec.Code, rec.Body)
	}
	select {
	case user := <-restarted:
		if user != "admin" {
			t.Fatalf("restarted by %q", user)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no restart")
	}
}

func TestServerSettingsSecrets(t *testing.T) {
	e := settingsEnv(t, map[string]string{
		"ALERT_EMAIL_TO": "noc@example.com", "SMTP_HOST": "smtp.example.com", "SMTP_FROM": "netio@example.com",
		"SMTP_USER": "netio", "SMTP_PASS": "old-secret",
		"ALERT_TELEGRAM_TOKEN": "123456789:AAFabcdefghijklmnopqrstuvwxyz012", "ALERT_TELEGRAM_CHAT": "-100123",
	}, nil)
	h := e.h
	st, s := getSettings(t, h)
	if st.Restart || !st.SMTPPass.Set || st.SMTPPass.Source != "config" || s["ALERT_TELEGRAM_TOKEN"].Value != maskedPassword {
		t.Fatalf("initial: %+v", st)
	}
	if strings.Contains(get(t, h, "/api/server-settings", nil).Body.String(), "old-secret") {
		t.Fatal("SMTP password in the response")
	}

	// The stored password is not sent to another server, port, security or user.
	for _, body := range []string{
		`{"values":{"SMTP_HOST":"smtp.example.net"}}`,
		`{"values":{"SMTP_HOST":"smtp.example.net"},"smtp_pass":"********"}`,
		`{"values":{"SMTP_PORT":"25"}}`,
		`{"values":{"SMTP_TLS":"none"}}`,
		`{"values":{"SMTP_USER":"other"}}`,
	} {
		if code, resp := postSettings(h, body); code != http.StatusBadRequest || !strings.Contains(resp, "yeniden girin") {
			t.Errorf("%s: %d %s", body, code, resp)
		}
	}
	// Unrelated changes keep it; so does the masked Telegram token.
	if code, resp := postSettings(h, `{"values":{"ALERT_REPEAT_HOURS":"6","ALERT_TELEGRAM_TOKEN":"********","ALERT_TELEGRAM_CHAT":"@netio_alerts"},"smtp_pass":"********"}`); code != http.StatusOK {
		t.Fatalf("unrelated change: %d %s", code, resp)
	}
	if _, err := os.Stat(config.PanelSMTPPassFile); !os.IsNotExist(err) {
		t.Fatalf("password file written without a new password: %v", err)
	}
	c := config.Load(nil)
	if c.ResolveSMTPPass() != nil || c.SMTPPass != "old-secret" || c.TelegramToken != "123456789:AAFabcdefghijklmnopqrstuvwxyz012" ||
		c.TelegramChat != "@netio_alerts" || c.AlertRepeatHours != 6 {
		t.Fatalf("next start: %+v", c)
	}

	// With a new password the server may change.
	if code, resp := postSettings(h, `{"values":{"SMTP_HOST":"smtp.example.net","SMTP_PORT":"465","SMTP_TLS":"tls"},"smtp_pass":"new-secret"}`); code != http.StatusOK {
		t.Fatalf("new server: %d %s", code, resp)
	}
	if data, err := os.ReadFile(config.PanelSMTPPassFile); err != nil || string(data) != "new-secret\n" {
		t.Fatalf("password file: %q %v", data, err)
	}
	st, _ = getSettings(t, h)
	if st.SMTPPass.Source != "panel" || !st.SMTPPass.Pending || !st.Pending {
		t.Fatalf("after new password: %+v", st.SMTPPass)
	}
	var resp struct{ Events []audit.Event }
	get(t, h, "/api/audit", &resp)
	if d := resp.Events[0].Detail; !strings.Contains(d, "SMTP_PASS değişti") || strings.Contains(d, "secret") {
		t.Fatalf("audit: %q", d)
	}
	// Now it is kept for that server.
	if code, resp := postSettings(h, `{"values":{"ALERT_REPEAT_HOURS":"12"}}`); code != http.StatusOK {
		t.Fatalf("keep new password: %d %s", code, resp)
	}
	if c := config.Load(nil); c.SMTPPass != "new-secret" || c.SMTPHost != "smtp.example.net" {
		t.Fatalf("next start: %+v", c)
	}
	// Multi-line passwords cannot be stored.
	if code, _ := postSettings(h, `{"smtp_pass":"a\nb"}`); code != http.StatusBadRequest {
		t.Fatalf("multi-line password: %d", code)
	}
	// Without authentication no password is kept.
	if code, resp := postSettings(h, `{"values":{"SMTP_USER":""}}`); code != http.StatusOK {
		t.Fatalf("no auth: %d %s", code, resp)
	}
	if _, err := os.Stat(config.PanelSMTPPassFile); !os.IsNotExist(err) {
		t.Fatalf("password file kept: %v", err)
	}
	// Turning authentication on again needs the password.
	if code, resp := postSettings(h, `{"values":{"SMTP_USER":"netio"}}`); code != http.StatusBadRequest {
		t.Fatalf("auth without password: %d %s", code, resp)
	}

	// Not under systemd: no restart.
	if rec := do(h, "POST", "/api/restart", "admin", "p", jsonHdr, "{}"); rec.Code != http.StatusConflict {
		t.Fatalf("restart: %d %s", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(do(h, "GET", "/api/server-settings", "admin", "p", nil, "").Body.Bytes(), &out); err != nil || out["restart"] != false {
		t.Fatalf("restart flag: %v %v", out, err)
	}
}
