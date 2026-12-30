// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/backup"
	"github.com/alptekinsunnetci/netio.logger/internal/collector"
	"github.com/alptekinsunnetci/netio.logger/internal/credit"
	"github.com/alptekinsunnetci/netio.logger/internal/notify"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
)

type fakeNotifier struct {
	st    notify.Status
	err   error
	tests []string
}

func (f *fakeNotifier) Status() notify.Status { return f.st }
func (f *fakeNotifier) Test(_ context.Context, user string) error {
	f.tests = append(f.tests, user)
	return f.err
}

type fakeVerifier struct{ st verify.RunStatus }

func (f *fakeVerifier) Status() verify.RunStatus { return f.st }

type fakeBackup struct {
	st        backup.Status
	busy      bool
	triggered int
}

func (f *fakeBackup) Status() backup.Status { return f.st }
func (f *fakeBackup) Trigger() bool {
	if f.busy {
		return false
	}
	f.triggered++
	return true
}

func warningKeys(t *testing.T, h http.Handler) map[string]Warning {
	t.Helper()
	var st struct{ Warnings []Warning }
	get(t, h, "/api/status", &st)
	out := map[string]Warning{}
	for _, w := range st.Warnings {
		if w.Key == "" {
			t.Errorf("warning without a key: %+v", w)
		}
		out[w.Key] = w
	}
	return out
}

func TestOperations(t *testing.T) {
	var tr *credit.Tracker
	nf := &fakeNotifier{st: notify.Status{Enabled: true, Channels: []notify.ChannelStatus{{Name: "e-posta", LastError: "dial tcp: timeout"}}}}
	vf := &fakeVerifier{verify.RunStatus{Enabled: true, FailedCount: 4, Failed: []verify.Failure{
		{Archive: "2026/03/01/sys_2026030101.zip"}, {Archive: "2026/03/01/sys_2026030102.zip"},
		{Archive: "2026/03/01/sys_2026030103.zip"}, {Archive: "2026/03/01/sys_2026030104.zip"}}}}
	bf := &fakeBackup{st: backup.Status{Enabled: true, Target: "/mnt/yedek", LastError: "yedek dizini yok", IntervalSec: 3600}}
	e := newEnv(t, "p", func(o *Options) {
		now := o.Now()
		var err error
		tr, err = credit.Open(filepath.Join(o.Config.LogDir, "..", "tsa_usage.json"), o.Now)
		if err != nil {
			t.Fatal(err)
		}
		o.Credit, o.Notifier, o.Verifier, o.Backup = tr, nf, vf, bf
		o.Started = now.Add(-2 * time.Hour)
		o.Collector = &fakeCollector{collector.Stats{History: make([]collector.Sample, 10), Exporters: []collector.ExporterStats{
			{Addr: "192.0.2.1", Allowed: true, LastSeen: now.Add(-20 * time.Minute), Packets: 50, Flows: 100},
			{Addr: "192.0.2.2", Allowed: true, LastSeen: now.Add(-time.Minute), Packets: 50, Flows: 100},
		}}}
	})
	e.cfg.ExporterSilenceMinutes = 15

	w := warningKeys(t, e.h)
	if s := w["silent:192.0.2.1"]; s.Level != "warn" || !strings.Contains(s.Message, "20 dakika") {
		t.Errorf("silence: %+v", s)
	}
	if _, ok := w["silent:192.0.2.2"]; ok {
		t.Error("an exporter seen a minute ago is silent")
	}
	if v := w["verify"]; v.Level != "error" || !strings.Contains(v.Message, "4 arşiv") || !strings.Contains(v.Message, "ve 1 arşiv daha") {
		t.Errorf("verify: %+v", v)
	}
	if b := w["backup"]; b.Level != "error" || !strings.Contains(b.Message, "/mnt/yedek") {
		t.Errorf("backup: %+v", b)
	}
	if n := w["notify:e-posta"]; n.Level != "warn" {
		t.Errorf("notify: %+v", n)
	}
	if _, ok := w["credit_untracked"]; ok {
		t.Error("credit warning while the provider is FreeTSA")
	}

	// Zamane: untracked, then low.
	os.WriteFile("tsa_settings.json", []byte(`{"provider":"zamane","zamane_jar_path":"/opt/z.jar","zamane_user":"12345","zamane_server":"http://zd.kamusm.gov.tr","zamane_port":"80"}`), 0o600)
	if w = warningKeys(t, e.h); w["credit_untracked"].Level != "info" {
		t.Errorf("untracked: %+v", w)
	}
	post := func(user, pass, path, body string) *http.Response {
		return do(e.h, "POST", path, user, pass, jsonHdr, body).Result()
	}
	if r := post("admin", "p", "/api/credit", `{"kind":"add","amount":100,"note":"fatura"}`); r.StatusCode != http.StatusOK {
		t.Fatalf("credit add: %d", r.StatusCode)
	}
	if r := post("admin", "p", "/api/credit", `{"kind":"set","amount":-5}`); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative: %d", r.StatusCode)
	}
	if r := post("admin", "p", "/api/credit", `{"kind":"x","amount":5}`); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad kind: %d", r.StatusCode)
	}
	tr.Use(95)
	w = warningKeys(t, e.h)
	if c := w["credit"]; c.Level != "warn" || !strings.Contains(c.Message, "tahminen 5 damga") {
		t.Errorf("low credit: %+v", w)
	}
	var st struct {
		Credit credit.Status
		Notify notify.Status
		Verify verify.RunStatus
		Backup backup.Status
		Config map[string]any
	}
	get(t, e.h, "/api/status", &st)
	if !st.Credit.Tracking || st.Credit.Balance != 5 || len(st.Credit.History) != 1 || st.Credit.History[0].User != "admin" ||
		!st.Notify.Enabled || st.Verify.FailedCount != 4 || st.Backup.Target != "/mnt/yedek" {
		t.Fatalf("status sections: %+v", st)
	}

	// Notification test and backup run: administrators only, audited.
	if r := post("admin", "p", "/api/notify/test", `{}`); r.StatusCode != http.StatusOK || len(nf.tests) != 1 || nf.tests[0] != "admin" {
		t.Fatalf("notify test: %d %v", r.StatusCode, nf.tests)
	}
	nf.err = errors.New("smtp: 535 auth failed")
	if r := post("admin", "p", "/api/notify/test", `{}`); r.StatusCode != http.StatusBadGateway {
		t.Fatalf("failing notify test: %d", r.StatusCode)
	}
	if r := post("admin", "p", "/api/backup/run", `{}`); r.StatusCode != http.StatusOK || bf.triggered != 1 {
		t.Fatalf("backup run: %d", r.StatusCode)
	}
	bf.busy = true
	if r := post("admin", "p", "/api/backup/run", `{}`); r.StatusCode != http.StatusConflict {
		t.Fatalf("busy backup: %d", r.StatusCode)
	}
	var audit struct {
		Events []struct{ Action, Detail string } `json:"events"`
	}
	get(t, e.h, "/api/audit?limit=20", &audit)
	actions := map[string]int{}
	for _, ev := range audit.Events {
		actions[ev.Action]++
	}
	if actions["credit"] != 1 || actions["notify_test"] != 2 || actions["backup_run"] != 1 {
		t.Errorf("audit: %v", actions)
	}

	// Webhook paths are not shown: they often carry the token.
	e.cfg.AlertWebhookURL = "https://hooks.example.com/services/T000/B000/SECRET"
	rec := get(t, e.h, "/api/status", nil)
	if strings.Contains(rec.Body.String(), "SECRET") || !strings.Contains(rec.Body.String(), "https://hooks.example.com/…") {
		t.Errorf("webhook URL in status: %s", rec.Body)
	}
}
