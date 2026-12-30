// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"archive/zip"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/index"
)

func writeHour(t *testing.T, logDir, rel, content string, sidecars ...string) string {
	t.Helper()
	path := filepath.Join(logDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(content), 0o644)
	for _, ext := range sidecars {
		os.WriteFile(path+ext, []byte(ext), 0o644)
	}
	return path
}

func zipNames(t *testing.T, path string) []string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return names
}

func TestArchiveHour(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	path := writeHour(t, logDir, "2026/02/22/12.log", "data", ".meta", ".tsq", ".tsr")

	if err := ArchiveHour(path, archDir, "sys"); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(archDir, "2026", "02", "22", "sys_2026022212.zip")
	if got := zipNames(t, zipPath); len(got) != 4 || got[0] != "12.log" {
		t.Fatalf("archive contains %v", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original not removed")
	}
	if _, err := os.Stat(filepath.Join(logDir, "2026")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty past directories not removed")
	}
	if _, err := os.Stat(logDir); err != nil {
		t.Fatal("log dir itself must stay")
	}

	// Same hour again with different content: never overwrite, use a suffix.
	path = writeHour(t, logDir, "2026/02/22/12.log", "other data", ".meta")
	if err := ArchiveHour(path, archDir, "sys"); err != nil {
		t.Fatal(err)
	}
	if got := zipNames(t, zipPath); len(got) != 4 {
		t.Fatalf("first archive was modified: %v", got)
	}
	if got := zipNames(t, filepath.Join(archDir, "2026", "02", "22", "sys_2026022212_2.zip")); len(got) != 2 {
		t.Fatalf("second archive contains %v", got)
	}
}

func TestArchiveHourIndexed(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	content := "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets\n2026-02-22 14:00:00,10.0.0.1,1,198.51.100.1,2,TCP,1,1\n"
	path := writeHour(t, logDir, "2026/02/22/14.log", content, ".meta")
	if err := ArchiveHourIndexed(path, archDir, "sys", index.FlowColumns); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(archDir, "2026", "02", "22", "sys_2026022214.zip")
	ix, err := index.Load(zipPath)
	if err != nil || !ix.Contains(netip.MustParsePrefix("198.51.100.1/32")) || ix.Contains(netip.MustParsePrefix("10.0.0.2/32")) {
		t.Fatalf("index: %v", err)
	}
	if got := zipNames(t, zipPath); len(got) != 2 {
		t.Fatalf("the index must not be inside the archive: %v", got)
	}

	// Retention deletes the index with its archive.
	r := &Retention{ArchiveDir: archDir, Days: 1, Now: func() time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.Local) }}
	if n, err := r.Prune(); n != 1 || err != nil {
		t.Fatalf("prune: %d %v", n, err)
	}
	if _, err := os.Stat(index.Path(zipPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("index left behind")
	}
}

func TestArchiveHourInterruptedRun(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	path := writeHour(t, logDir, "2026/02/22/13.log", "data", ".meta")
	if err := ArchiveHour(path, archDir, "sys"); err != nil {
		t.Fatal(err)
	}
	// The previous run crashed after writing the archive: originals are back.
	path = writeHour(t, logDir, "2026/02/22/13.log", "data", ".meta")
	if err := ArchiveHour(path, archDir, "sys"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("originals not removed")
	}
	if _, err := os.Stat(filepath.Join(archDir, "2026", "02", "22", "sys_2026022213_2.zip")); err == nil {
		t.Fatal("duplicate archive created")
	}
}

func TestFinalizer(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	signed := writeHour(t, logDir, "2026/02/22/10.log", "a", ".meta")
	failing := writeHour(t, logDir, "2026/02/22/11.log", "b", ".meta")
	active := writeHour(t, logDir, "2026/02/22/12.log", "c")

	var mu sync.Mutex
	stamped := map[string]bool{}
	tsaDown := true
	f := &Finalizer{
		LogDir: logDir, ArchiveDir: archDir, SystemID: "sys",
		SweepInterval: 50 * time.Millisecond,
		InUse:         func(p string) bool { return p == active },
		List: func() ([]string, error) {
			var out []string
			for _, p := range []string{signed, failing, active} {
				if _, err := os.Stat(p); err == nil {
					out = append(out, p)
				}
			}
			return out, nil
		},
		HasTimestamp: func(p string) bool { mu.Lock(); defer mu.Unlock(); return stamped[p] },
		Timestamp: func(ctx context.Context, p string) error {
			mu.Lock()
			defer mu.Unlock()
			if p == failing && tsaDown {
				return errors.New("tsa down")
			}
			stamped[p] = true
			os.WriteFile(p+".tsr", []byte("tsr"), 0o644)
			return nil
		},
		retry: time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()

	day := filepath.Join(archDir, "2026", "02", "22")
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(day, "sys_2026022210.zip")); return err == nil })
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(failing); err != nil {
		t.Fatal("unsigned file must stay in the log directory")
	}
	if _, err := os.Stat(filepath.Join(day, "sys_2026022211.zip")); err == nil {
		t.Fatal("unsigned file was archived")
	}
	if st := f.Status(); st.LastTimestampErr != "tsa down" || st.LastFailure.IsZero() || st.Archived != 1 ||
		st.Timestamped != 1 || st.LastArchive.IsZero() || st.LastSweep.IsZero() {
		t.Fatalf("status while the TSA is down: %+v", st)
	}

	mu.Lock()
	tsaDown = false
	mu.Unlock()
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(day, "sys_2026022211.zip")); return err == nil })
	cancel()
	<-done

	if _, err := os.Stat(active); err != nil {
		t.Fatal("file in use was touched")
	}
	if got := zipNames(t, filepath.Join(day, "sys_2026022211.zip")); len(got) != 3 {
		t.Fatalf("archive contains %v", got)
	}
	if st := f.Status(); st.LastTimestampErr != "" || st.Archived != 2 || st.LastArchivedFile != failing {
		t.Fatalf("status after recovery: %+v", st)
	}
}

// A TSA that refuses every request is asked about one file per sweep, not
// about every file of a backlog; signed files are still archived meanwhile.
func TestFinalizerHoldsAfterFailure(t *testing.T) {
	root := t.TempDir()
	logDir, archDir := filepath.Join(root, "logs"), filepath.Join(root, "archive")
	var files []string
	for _, name := range []string{"2026/05/18/15.log", "2026/05/18/16.log", "2026/05/18/17.log"} {
		files = append(files, writeHour(t, logDir, name, "x", ".meta"))
	}
	signed := writeHour(t, logDir, "2026/05/18/18.log", "y", ".meta", ".zd")
	files = append(files, signed)

	var mu sync.Mutex
	var asked []string
	f := &Finalizer{
		LogDir: logDir, ArchiveDir: archDir, SystemID: "sys",
		SweepInterval: time.Hour,
		InUse:         func(string) bool { return false },
		List:          func() ([]string, error) { return files, nil },
		HasTimestamp:  func(p string) bool { return p == signed },
		Timestamp: func(ctx context.Context, p string) error {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, p)
			return errors.New("zamane rejected the request: PKI status 2: kredisi yetersiz")
		},
		retry: time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	waitFor(t, func() bool { return f.Status().Archived == 1 })
	cancel()
	<-done

	mu.Lock()
	got := append([]string(nil), asked...)
	mu.Unlock()
	if len(got) != timestampAttempts {
		t.Fatalf("TSA asked %d times (%v), want %d attempts for the oldest file only", len(got), got, timestampAttempts)
	}
	for _, p := range got {
		if p != files[0] {
			t.Fatalf("TSA asked about %s, want only %s", p, files[0])
		}
	}
	for _, p := range files[:3] {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("unsigned %s left the log directory", p)
		}
	}
	if st := f.Status(); st.Failures != 1 || st.LastArchivedFile != signed {
		t.Fatalf("status: %+v", st)
	}

	// The next sweep tries again.
	f.sweep()
	f.process(context.Background(), <-f.queue)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2*timestampAttempts {
		t.Fatalf("next sweep: TSA asked %d times, want %d", len(asked), 2*timestampAttempts)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
