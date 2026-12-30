// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
)

// archiveWithMeta archives an hour whose .meta matches its content.
func archiveWithMeta(t *testing.T, logDir, archDir, rel, content string) string {
	t.Helper()
	path := filepath.Join(logDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := chain.ScanFile(path, chain.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	m := &chain.Meta{Version: chain.MetaVersion, Algorithm: chain.Algorithm, SystemID: "sys",
		PrevHash: chain.Hash{}.String(), HourHash: c.Sum().String(), Records: c.Count(), Timestamp: 1}
	if err := chain.WriteMeta(path+".meta", m); err != nil {
		t.Fatal(err)
	}
	if err := worker.ArchiveHour(path, archDir, "sys"); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(rel, "/")
	return worker.ArchivePath(archDir, "sys", atoi(parts[0]), atoi(parts[1]), atoi(parts[2]), atoi(strings.TrimSuffix(parts[3], ".log")))
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func TestVerifier(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	good := archiveWithMeta(t, logDir, archDir, "2026/02/22/10.log", "a,1\nb,2\n")
	bad := archiveWithMeta(t, logDir, archDir, "2026/02/22/11.log", "c,3\n")
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.Local)
	v := &Verifier{ArchiveDir: archDir, Interval: time.Hour, Recheck: 30 * 24 * time.Hour, Now: func() time.Time { return now }}
	ctx := context.Background()

	if err := v.Once(ctx); err != nil {
		t.Fatal(err)
	}
	st := v.Status()
	if st.Archives != 2 || st.Verified != 2 || st.LastChecked != 2 || st.FailedCount != 0 || !st.Enabled {
		t.Fatalf("first run: %+v", st)
	}
	// Nothing new: nothing is read again.
	now = now.Add(24 * time.Hour)
	v.Once(ctx)
	if st = v.Status(); st.LastChecked != 0 {
		t.Fatalf("second run checked %d", st.LastChecked)
	}

	// Change a record of an archive, keeping its .meta: detected.
	rewriteEntry(t, bad, "11.log", "c,4\n")
	v.Once(ctx)
	st = v.Status()
	if st.LastChecked != 1 || st.FailedCount != 1 || st.Failed[0].Archive != "2026/02/22/sys_2026022211.zip" ||
		!strings.Contains(st.Failed[0].Error, "chain") {
		t.Fatalf("tampered: %+v", st)
	}

	// The state survives a restart; a failed archive is checked at every run.
	v2 := &Verifier{ArchiveDir: archDir, Interval: time.Hour, Recheck: 30 * 24 * time.Hour, Now: func() time.Time { return now }}
	v2.Once(ctx)
	if st = v2.Status(); st.LastChecked != 1 || st.FailedCount != 1 {
		t.Fatalf("after restart: %+v", st)
	}

	// After Recheck every archive is read again.
	now = now.Add(31 * 24 * time.Hour)
	v2.Once(ctx)
	if st = v2.Status(); st.LastChecked != 2 {
		t.Fatalf("recheck: %+v", st)
	}

	// Removed archives leave the state.
	os.Remove(good)
	os.Remove(bad)
	v2.Once(ctx)
	if st = v2.Status(); st.Archives != 0 || st.FailedCount != 0 {
		t.Fatalf("after removal: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(archDir, StateFile)); err != nil {
		t.Fatal(err)
	}
}

func rewriteEntry(t *testing.T, path, name, content string) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = b
	}
	zr.Close()
	files[name] = []byte(content)
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	for n, b := range files {
		w, _ := zw.Create(n)
		w.Write(b)
	}
	zw.Close()
	out.Close()
}
