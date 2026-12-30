// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"archive/zip"
	"encoding/csv"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/dhcp"
	"github.com/alptekinsunnetci/netio.logger/internal/index"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
)

type fakeDHCP struct{ st dhcp.Stats }

func (f *fakeDHCP) Stats() dhcp.Stats { return f.st }

func dhcpLine(t time.Time, event, ip, mac, host string) string {
	r := dhcp.Record{Time: t, Source: netip.MustParseAddr("192.0.2.53"), Event: event, IP: netip.MustParseAddr(ip), MAC: mac, Hostname: host,
		Message: "dhcpd: DHCPACK on " + ip + " to " + mac + " via eth1"}
	return string(r.AppendCSV(nil)) + "\n"
}

func TestDHCP(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 3, 6, h, m, 0, 0, time.Local) }
	e := newEnv(t, "p", func(o *Options) {
		o.DHCP = &fakeDHCP{dhcp.Stats{Port: 514, Sources: []dhcp.SourceStats{{Addr: "192.0.2.53", LastSeen: o.Now().Add(-3 * time.Hour)}}}}
	})
	// Hour 08 is archived (with its index), hour 10 is still a log file.
	archived := worker.ArchivePath(filepath.Join(e.cfg.ArchiveDir, DHCPDir), DHCPArchiveID("sys"), 2026, 3, 6, 8)
	writeZip(t, archived, map[string]string{"08.log": dhcp.CSVHeader + "\n" +
		dhcpLine(at(8, 0), "lease", "100.64.1.10", "00:11:22:33:44:01", "pc, \"muhasebe\"") +
		dhcpLine(at(8, 30), "lease", "100.64.1.11", "00:11:22:33:44:02", "=cmd|' /C calc'!A0")})
	if err := index.BuildArchive(archived, dhcp.IndexColumns); err != nil {
		t.Fatal(err)
	}
	writeLog(t, e.cfg, "dhcp/2026/03/06/10.log", dhcp.CSVHeader+"\n"+
		dhcpLine(at(10, 0), "release", "100.64.1.10", "00:11:22:33:44:01", "")+
		dhcpLine(at(10, 5), "lease", "100.64.1.10", "aa:bb:cc:dd:ee:ff", "telefon"))
	// The DHCP directory is not a day of flow logs.
	var logs logsResponse
	get(t, e.h, "/api/logs?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00", &logs)
	if logs.Total != 2 {
		t.Fatalf("flow search sees DHCP logs: %+v", logs)
	}

	type resp struct {
		Records      []dhcpRow
		Total        int
		FilesRead    int `json:"files_read"`
		FilesSkipped int `json:"files_skipped"`
	}
	var r resp
	get(t, e.h, "/api/dhcp?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00", &r)
	if r.Total != 4 || r.Records[0].Hostname != `pc, "muhasebe"` || r.Records[3].Hostname != "telefon" {
		t.Fatalf("all: %+v", r)
	}
	get(t, e.h, "/api/dhcp?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&mac=00-11-22-33-44-01", &r)
	if r.Total != 2 {
		t.Fatalf("by MAC: %+v", r)
	}
	get(t, e.h, "/api/dhcp?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&mac=00:11:22", &r)
	if r.Total != 3 {
		t.Fatalf("by MAC prefix: %+v", r)
	}
	get(t, e.h, "/api/dhcp?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&host=TELEF&event=lease", &r)
	if r.Total != 1 || r.Records[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("by host: %+v", r)
	}
	// The index lets an address search skip the archive.
	get(t, e.h, "/api/dhcp?from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&ip=100.64.9.9", &r)
	if r.Total != 0 || r.FilesSkipped != 1 || r.FilesRead != 1 {
		t.Fatalf("indexed: %+v", r)
	}
	for _, bad := range []string{
		"from=2026-02-20T00:00:00&to=2026-03-06T12:00:00",             // 14 days, no address
		"from=2026-01-20T00:00:00&to=2026-03-06T12:00:00&ip=10.0.0.1", // over 31 days
		"from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&mac=zz",
		"from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&event=x",
	} {
		if c := get(t, e.h, "/api/dhcp?"+bad, nil).Code; c != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, c)
		}
	}

	// Export: valid CSV, formulas defused.
	rec := get(t, e.h, "/api/dhcp/export?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00", nil)
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || len(rows) != 5 || rows[0][0] != "time" || rows[2][5] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("export: %v %q", err, rows)
	}

	// Who had the address: the last event at or before the time.
	var lease struct{ Lease *dhcpHit }
	for _, c := range []struct{ time, event, mac string }{
		{"2026-03-06T09:00:00", "lease", "00:11:22:33:44:01"},
		{"2026-03-06T10:02:00", "release", "00:11:22:33:44:01"},
		{"2026-03-06T11:00:00", "lease", "aa:bb:cc:dd:ee:ff"},
	} {
		get(t, e.h, "/api/dhcp/at?ip=100.64.1.10&time="+c.time, &lease)
		if lease.Lease == nil || lease.Lease.Event != c.event || lease.Lease.MAC != c.mac {
			t.Errorf("%s: %+v", c.time, lease.Lease)
		}
	}
	get(t, e.h, "/api/dhcp/at?ip=100.64.1.10&time=2026-03-06T07:00:00", &lease)
	if lease.Lease != nil {
		t.Errorf("before any event: %+v", lease.Lease)
	}

	// NAT lookup candidates carry the device.
	writeLog(t, e.cfg, "2026/03/06/09.log", header+
		"2026-03-06 09:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,2026-03-06 09:00:00.000,,alloc,1024,1535\n")
	var nat natLookupResponse
	get(t, e.h, "/api/nat-lookup?ip=203.0.113.10&port=1100&time=2026-03-06T09:30:00", &nat)
	if nat.Verdict.Status != "found" || nat.Candidates[0].DHCP == nil || nat.Candidates[0].DHCP.MAC != "00:11:22:33:44:01" ||
		nat.Candidates[0].DHCP.Hostname != `pc, "muhasebe"` {
		t.Fatalf("NAT lookup with DHCP: %+v", nat.Candidates)
	}

	// Status: the silent DHCP server is reported.
	w := warningKeys(t, e.h)
	if s := w["dhcp_silent:192.0.2.53"]; s.Level != "warn" {
		t.Errorf("silent DHCP server: %+v", w)
	}
	var session map[string]any
	get(t, e.h, "/api/session", &session)
	if session["dhcp"] != true {
		t.Errorf("session: %v", session)
	}
}

func writeZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, _ := zw.Create(name)
		w.Write([]byte(content))
	}
	zw.Close()
	f.Close()
}

func TestDHCPDisabled(t *testing.T) {
	h, _ := testServer(t, "p")
	if c := get(t, h, "/api/dhcp?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00", nil).Code; c != http.StatusNotFound {
		t.Fatalf("disabled: %d", c)
	}
}
