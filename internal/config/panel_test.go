// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPanelRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p, err := ReadPanel(dir)
	if err != nil || len(p.Values) != 0 || p.SMTPPass != nil {
		t.Fatalf("empty dir: %+v, %v", p, err)
	}

	pass := "s3cret pass"
	p = &Panel{Values: map[string]string{
		"SYSLOG_ALLOWED": "192.0.2.10", "RETENTION_DAYS": "730", "ALLOWED_EXPORTERS": "192.0.2.1,198.51.100.0/24",
	}, SMTPPass: &pass}
	if err := p.Save(dir, "admin"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, PanelFile))
	text := string(data)
	// Comment header, then the keys in display order.
	if !strings.HasPrefix(text, "# netio.logger: settings changed in the web UI (admin, ") ||
		!strings.HasSuffix(text, "ALLOWED_EXPORTERS=192.0.2.1,198.51.100.0/24\nRETENTION_DAYS=730\nSYSLOG_ALLOWED=192.0.2.10\n") {
		t.Fatalf("file:\n%s", text)
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{PanelFile, PanelSMTPPassFile} {
			if st, _ := os.Stat(filepath.Join(dir, f)); st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", f, st.Mode().Perm())
			}
		}
	}

	got, err := ReadPanel(dir)
	if err != nil || len(got.Values) != 3 || got.Values["RETENTION_DAYS"] != "730" || got.SMTPPass == nil || *got.SMTPPass != pass {
		t.Fatalf("read back: %+v, %v", got, err)
	}

	// Nothing left to store: both files go.
	if err := (&Panel{Values: map[string]string{}}).Save(dir, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{PanelFile, PanelSMTPPassFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s still exists: %v", f, err)
		}
	}
}

func TestPanelSkipsBadLines(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, PanelFile), []byte("# comment\n\nRETENTION_DAYS=400\nLOG_DIR=/tmp\n"+
		"ALERT_EMAIL_TO=a b@example.com\nno equals sign\nALERT_WEBHOOK_URL=https://hooks.example.com/x?a=1&b=2\n"), 0o600)
	p, err := ReadPanel(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"RETENTION_DAYS": "400", "ALERT_WEBHOOK_URL": "https://hooks.example.com/x?a=1&b=2"}
	if len(p.Values) != len(want) {
		t.Fatalf("values = %v", p.Values)
	}
	for k, v := range want {
		if p.Values[k] != v {
			t.Errorf("%s = %q, want %q", k, p.Values[k], v)
		}
	}
}

func TestCheckPanelValue(t *testing.T) {
	for _, c := range []struct {
		key, value string
		ok         bool
	}{
		{"ALLOWED_EXPORTERS", "192.0.2.1,2001:db8::/32", true},
		{"ALERT_EMAIL_TO", "noc@example.com,ops+alerts@example.com", true},
		{"ALERT_EMAIL_TO", "noc@example.com, ops@example.com", false}, // blank
		{"SMTP_HOST", "mail.example.com", true},
		{"SMTP_HOST", "$(id)", false},
		{"ALERT_WEBHOOK_URL", "", true},
		{"ALERT_WEBHOOK_URL", "https://hooks.example.com/services/T0/B0/x", true},
		{"ALERT_WEBHOOK_URL", "ftp://example.com/", false},
		{"ALERT_WEBHOOK_URL", "https://example.com/#frag", false},
		{"LOG_DIR", "/tmp", false},          // server-only
		{"BACKUP_TARGET", "a@b:/c", false},  // server-only
		{"ZAMANE_JAR", "/tmp/x.jar", false}, // not a setting at all
	} {
		if err := CheckPanelValue(c.key, c.value); (err == nil) != c.ok {
			t.Errorf("CheckPanelValue(%s, %q) = %v, want ok=%v", c.key, c.value, err, c.ok)
		}
	}
}

func TestLoadWithPanel(t *testing.T) {
	t.Setenv("RETENTION_DAYS", "10")
	t.Setenv("ALERT_REPEAT_HOURS", "6")
	t.Setenv("SMTP_PASS_FILE", "/etc/netio-logger/smtp_pass")

	base := LoadWith(nil, nil)
	if base.RetentionDays != 10 || base.AlertRepeatHours != 6 || base.LogIPv6 != true {
		t.Fatalf("base: %+v", base)
	}

	empty := ""
	cfg := LoadWith(nil, &Panel{Values: map[string]string{"RETENTION_DAYS": "730", "LOG_IPV6": "false"}, SMTPPass: &empty})
	if cfg.RetentionDays != 730 || cfg.LogIPv6 || cfg.AlertRepeatHours != 6 {
		t.Errorf("panel does not take precedence: %+v", cfg)
	}
	// A password set (or cleared) in the web UI replaces the file.
	if cfg.SMTPPass != "" || cfg.SMTPPassFile != "" {
		t.Errorf("SMTP password: %q, file %q", cfg.SMTPPass, cfg.SMTPPassFile)
	}
	for _, k := range PanelKeys {
		if base.PanelValue(k) == "" && k != "ALLOWED_EXPORTERS" && !strings.HasPrefix(k, "ALERT_") &&
			!strings.HasPrefix(k, "SMTP_") && k != "SYSLOG_ALLOWED" {
			t.Errorf("PanelValue(%s) is empty", k)
		}
	}
	if base.PanelValue("SMTP_TLS") != "starttls" || base.PanelValue("LOG_IPV6") != "true" {
		t.Errorf("defaults: %q %q", base.PanelValue("SMTP_TLS"), base.PanelValue("LOG_IPV6"))
	}
}
