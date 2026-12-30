// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The web UI can change some of the settings of config.env. The service
// cannot write that file (it belongs to root, in /etc), so the web UI keeps
// them in PanelFile, in the working directory next to tsa_settings.json.
// Values there take precedence over the environment. When setup.sh rewrites
// config.env (reconfigure) it moves them there and removes the panel files.
const (
	PanelFile = "panel_settings.env"
	// PanelSMTPPassFile holds the SMTP password entered in the web UI. When
	// it exists, even empty, it replaces SMTP_PASS and SMTP_PASS_FILE.
	PanelSMTPPassFile = "panel_smtp_pass"
)

// PanelKeys are the settings the web UI may change, in display order.
// Directories, ports, TLS files, the backup target and key, the web user and
// the system ID are left out on purpose: like the Zamane JAR path they are
// only set on the server, because changing them from a web session would let
// whoever holds one write files or copy the archives elsewhere.
var PanelKeys = []string{
	"ALLOWED_EXPORTERS", "LOG_IPV6", "WORKER_COUNT", "RETENTION_DAYS",
	"EXPORTER_SILENCE_MINUTES", "ALERT_REPEAT_HOURS",
	"ALERT_EMAIL_TO", "SMTP_HOST", "SMTP_PORT", "SMTP_TLS", "SMTP_FROM", "SMTP_USER",
	"ALERT_WEBHOOK_URL", "ALERT_TELEGRAM_TOKEN", "ALERT_TELEGRAM_CHAT",
	"VERIFY_INTERVAL_HOURS", "VERIFY_FULL_DAYS", "BACKUP_INTERVAL_MINUTES",
	"SYSLOG_ALLOWED",
}

// IsPanelKey reports whether the web UI may change key.
func IsPanelKey(key string) bool { return slices.Contains(PanelKeys, key) }

// The characters setup.sh accepts in config.env, so that a value can be
// moved there as it is (setup.sh: write_conf and valid_webhook).
var (
	panelValueRe   = regexp.MustCompile(`^[A-Za-z0-9._,:/@+-]*$`)
	panelWebhookRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?@&+,;=%-]*)?$`)
)

// CheckPanelValue reports whether value may be stored for key.
func CheckPanelValue(key, value string) error {
	if !IsPanelKey(key) {
		return fmt.Errorf("%s cannot be changed from the web UI", key)
	}
	if key == "ALERT_WEBHOOK_URL" {
		if value == "" || panelWebhookRe.MatchString(value) {
			return nil
		}
		return fmt.Errorf("%s must be an http:// or https:// URL without spaces, quotes, $, \\ or #", key)
	}
	if !panelValueRe.MatchString(value) {
		return fmt.Errorf("%s may only contain A-Z a-z 0-9 . _ , : / @ + -", key)
	}
	return nil
}

// Panel is what the web UI changed.
type Panel struct {
	Values   map[string]string // PanelKeys only
	SMTPPass *string           // nil: not set in the web UI
}

// ReadPanel reads the panel files from dir ("" is the working directory).
// Missing files are no error; lines that are not valid are skipped with a
// warning, so a damaged file never keeps the service from starting.
func ReadPanel(dir string) (*Panel, error) {
	p := &Panel{Values: map[string]string{}}
	f, err := os.Open(filepath.Join(dir, PanelFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return p, err
	default:
		defer f.Close()
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				log.Printf("Warning: %s:%d: ignoring a line without '='", PanelFile, n)
				continue
			}
			if err := CheckPanelValue(key, value); err != nil {
				log.Printf("Warning: %s:%d: ignoring %v", PanelFile, n, err)
				continue
			}
			p.Values[key] = value
		}
		if err := sc.Err(); err != nil {
			return p, err
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, PanelSMTPPassFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return p, err
	default:
		pass := strings.TrimRight(string(data), "\r\n")
		p.SMTPPass = &pass
	}
	return p, nil
}

// Save writes the panel files to dir atomically, readable by the service
// user only. A panel without values or password removes the files.
func (p *Panel) Save(dir, user string) error {
	keys := make([]string, 0, len(p.Values))
	for k, v := range p.Values {
		if err := CheckPanelValue(k, v); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return slices.Index(PanelKeys, a) - slices.Index(PanelKeys, b) })
	path := filepath.Join(dir, PanelFile)
	if len(keys) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "# netio.logger: settings changed in the web UI (%s, %s).\n", user, time.Now().Format("2006-01-02 15:04"))
		b.WriteString("# They take precedence over config.env. \"netio-logger-setup reconfigure\"\n")
		b.WriteString("# moves them into config.env and removes this file. Do not edit by hand.\n")
		for _, k := range keys {
			b.WriteString(k + "=" + p.Values[k] + "\n")
		}
		if err := writePrivate(path, []byte(b.String())); err != nil {
			return err
		}
	}
	passPath := filepath.Join(dir, PanelSMTPPassFile)
	if p.SMTPPass == nil {
		if err := os.Remove(passPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if strings.ContainsAny(*p.SMTPPass, "\r\n") {
		return errors.New("the SMTP password must be a single line")
	}
	return writePrivate(passPath, []byte(*p.SMTPPass+"\n"))
}

// writePrivate replaces path atomically with data, mode 0600.
func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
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

// PanelValue returns the value of a panel key in c, as config.env writes it.
func (c *Config) PanelValue(key string) string {
	itoa := strconv.Itoa
	switch key {
	case "ALLOWED_EXPORTERS":
		return c.AllowedExporters
	case "LOG_IPV6":
		return strconv.FormatBool(c.LogIPv6)
	case "WORKER_COUNT":
		return itoa(c.WorkerCount)
	case "RETENTION_DAYS":
		return itoa(c.RetentionDays)
	case "EXPORTER_SILENCE_MINUTES":
		return itoa(c.ExporterSilenceMinutes)
	case "ALERT_REPEAT_HOURS":
		return itoa(c.AlertRepeatHours)
	case "ALERT_EMAIL_TO":
		return c.AlertEmailTo
	case "SMTP_HOST":
		return c.SMTPHost
	case "SMTP_PORT":
		return itoa(c.SMTPPort)
	case "SMTP_TLS":
		return c.SMTPTLS
	case "SMTP_FROM":
		return c.SMTPFrom
	case "SMTP_USER":
		return c.SMTPUser
	case "ALERT_WEBHOOK_URL":
		return c.AlertWebhookURL
	case "ALERT_TELEGRAM_TOKEN":
		return c.TelegramToken
	case "ALERT_TELEGRAM_CHAT":
		return c.TelegramChat
	case "VERIFY_INTERVAL_HOURS":
		return itoa(c.VerifyIntervalHours)
	case "VERIFY_FULL_DAYS":
		return itoa(c.VerifyFullDays)
	case "BACKUP_INTERVAL_MINUTES":
		return itoa(c.BackupIntervalMinutes)
	case "SYSLOG_ALLOWED":
		return c.SyslogAllowed
	}
	return ""
}
