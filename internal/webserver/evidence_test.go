// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
)

// signedHour writes an archive of the hour holding the log and a valid
// .meta, as the finalizer would (without a timestamp token).
func signedHour(t *testing.T, cfg *config.Config, hour int, content string) string {
	t.Helper()
	c, err := chain.Scan(strings.NewReader(content), chain.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(&chain.Meta{Version: chain.MetaVersion, Algorithm: chain.Algorithm, SystemID: "sys",
		PrevHash: chain.Hash{}.String(), HourHash: c.Sum().String(), Records: c.Count(), Timestamp: 1772780400})
	name := (hourQuery{2026, 3, 6, hour}).logName()
	return writeArchive(t, cfg, hour, map[string]string{name: content, name + ".meta": string(meta)})
}

func readZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("package is not a ZIP: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	return out
}

func TestEvidencePackage(t *testing.T) {
	e := newEnv(t, "p", nil)
	archive := signedHour(t, e.cfg, 9, header+
		"2026-03-06 09:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,2026-03-06 09:00:00.000,,alloc,1024,1535\n"+
		"2026-03-06 09:10:00,100.64.9.9,1000,198.51.100.1,53,UDP,100,1,,,,,,,,,\n")
	signedHour(t, e.cfg, 8, header+ // read, nothing matches
		"2026-03-06 08:10:00,100.64.9.9,1000,198.51.100.1,53,UDP,100,1,,,,,,,,,\n")
	logPath := writeLog(t, e.cfg, "2026/03/06/10.log", header+
		"2026-03-06 10:05:01,100.64.1.10,40000,198.51.100.7,443,TCP,900,4,203.0.113.10,1100,,,2026-03-06 10:00:00.000,2026-03-06 10:05:00.000,,,\n")
	writeMeta(t, logPath)

	target := "/api/evidence?from=2026-03-06T08:00:00&to=2026-03-06T10:59:59&nat_ip=203.0.113.10&nat_port=1100&lookup_time=2026-03-06T10:02:00"
	rec := get(t, e.h, target, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "netio_delil_sys_20260306-080000_20260306-105959.zip") {
		t.Fatalf("evidence: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	pkg := rec.Body.Bytes()
	files := readZip(t, pkg)
	for _, name := range []string{"sonuc.csv", "kaynaklar/sys_2026030609.zip", "rapor.json", "rapor.txt", "DOGRULAMA.txt", "SHA256SUMS"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing %s in %v", name, keys(files))
		}
	}
	if len(files) != 6 {
		t.Errorf("unexpected entries: %v", keys(files))
	}

	// Every entry is in SHA256SUMS with its hash.
	sums := strings.Split(strings.TrimSpace(string(files["SHA256SUMS"])), "\n")
	if len(sums) != 5 {
		t.Fatalf("SHA256SUMS: %q", sums)
	}
	for _, line := range sums {
		hash, name, ok := strings.Cut(line, "  ")
		sum := sha256.Sum256(files[name])
		if !ok || hex.EncodeToString(sum[:]) != hash {
			t.Errorf("checksum of %s: %q", name, line)
		}
	}

	// The copied archive is the original, byte for byte.
	orig, _ := os.ReadFile(archive)
	if !bytes.Equal(files["kaynaklar/sys_2026030609.zip"], orig) {
		t.Error("copied archive differs from the original")
	}

	csv := string(files["sonuc.csv"])
	if strings.Count(csv, "\n") != 3 || !strings.Contains(csv, "alloc,1024,1535") || !strings.Contains(csv, "203.0.113.10,1100") {
		t.Errorf("sonuc.csv: %s", csv)
	}

	var rep evidenceReport
	if err := json.Unmarshal(files["rapor.json"], &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Rows != 2 || rep.User != "admin" || rep.Role != "admin" || rep.SystemID != "sys" ||
		rep.Filters["nat_ip"] != "203.0.113.10" || rep.Lookup == nil ||
		rep.Lookup.Verdict.Status != "found" || rep.Lookup.Verdict.InsideIP != "100.64.1.10" {
		t.Fatalf("report: %+v", rep)
	}
	if len(rep.Sources) != 2 || !rep.Verified {
		t.Fatalf("sources: %+v", rep.Sources)
	}
	arc, lg := rep.Sources[0], rep.Sources[1]
	if arc.Kind != "archive" || arc.Included != "kaynaklar/sys_2026030609.zip" || !arc.Verified || !arc.OK ||
		arc.Matched != 1 || arc.Records == nil || *arc.Records != 2 || arc.HourHash == "" ||
		arc.SHA256 != hex.EncodeToString(sha256Of(orig)) {
		t.Errorf("archive source: %+v", arc)
	}
	if lg.Kind != "log" || lg.File != "2026/03/06/10.log" || lg.Included != "" || !lg.Verified || !lg.OK || lg.Matched != 1 {
		t.Errorf("log source: %+v", lg)
	}
	if len(rep.ReadNoMatch) != 1 || rep.ReadNoMatch[0] != "sys_2026030608.zip" {
		t.Errorf("read without match: %v", rep.ReadNoMatch)
	}
	txt := string(files["rapor.txt"])
	for _, want := range []string{"NETIO.LOGGER DELİL PAKETİ", "100.64.1.10", "anı kapsıyor", "sys_2026030609.zip", "BAŞARILI", "denetim kaydına"} {
		if !strings.Contains(txt, want) {
			t.Errorf("rapor.txt lacks %q:\n%s", want, txt)
		}
	}

	// The package's hash is in the audit log.
	var audit struct {
		Events []struct{ Action, Detail string } `json:"events"`
	}
	get(t, e.h, "/api/audit?limit=5", &audit)
	pkgSum := hex.EncodeToString(sha256Of(pkg))
	found := false
	for _, ev := range audit.Events {
		found = found || (ev.Action == "evidence" && strings.Contains(ev.Detail, "sha256="+pkgSum))
	}
	if !found {
		t.Errorf("no evidence event with the package hash %s: %+v", pkgSum, audit.Events)
	}

	// A changed archive fails verification, and the report says so.
	tampered := header + "2026-03-06 09:00:01,100.64.1.99,0,,,0,0,0,203.0.113.10,,,,2026-03-06 09:00:00.000,,alloc,1024,1535\n" +
		"2026-03-06 09:10:00,100.64.9.9,1000,198.51.100.1,53,UDP,100,1,,,,,,,,,\n"
	meta := readZip(t, orig)["09.log.meta"]
	writeArchive(t, e.cfg, 9, map[string]string{"09.log": tampered, "09.log.meta": string(meta)})
	files = readZip(t, get(t, e.h, target, nil).Body.Bytes())
	rep = evidenceReport{}
	json.Unmarshal(files["rapor.json"], &rep)
	if rep.Verified || rep.Sources[0].OK || !strings.Contains(string(files["rapor.txt"]), "BAŞARISIZ") {
		t.Errorf("tampered archive: %+v", rep.Sources[0])
	}

	for _, bad := range []string{
		"from=2026-03-06T08:00:00&to=2026-03-06T10:59:59&nat_ip=203.0.113.0/24&lookup_time=2026-03-06T10:00:00",
		"from=2026-03-06T08:00:00&to=2026-03-06T10:59:59&nat_ip=203.0.113.10&lookup_time=2026-03-06T12:00:00",
		"from=2026-03-06T08:00:00&to=2026-03-06T10:59:59&nat_ip=203.0.113.10&lookup_time=2026-03-06T10:00:00&tolerance=999",
		"from=2026-03-01T08:00:00&to=2026-03-06T10:59:59",
	} {
		if c := get(t, e.h, "/api/evidence?"+bad, nil).Code; c != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, c)
		}
	}
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
