// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package writer

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func newTestWriter(dir string, clk *clock) (*LogWriter, *[]string) {
	w := New(dir, "test-01")
	w.now = clk.now
	var mu sync.Mutex
	closed := &[]string{}
	w.OnClosed = func(p string) { mu.Lock(); *closed = append(*closed, p); mu.Unlock() }
	return w, closed
}

func rec(i int) models.FlowRecord {
	return models.FlowRecord{
		Time:     time.Date(2026, 1, 1, 10, 0, i%60, 0, time.Local),
		SrcIP:    netip.MustParseAddr("10.0.0.1"),
		DstIP:    netip.MustParseAddr("1.1.1.1"),
		SrcPort:  uint16(1000 + i),
		DstPort:  53,
		Protocol: 17,
		Bytes:    uint64(100 + i),
		Packets:  1,
	}
}

// verifyFile checks that the .meta of path matches the file content.
func verifyFile(t *testing.T, path string) *chain.Meta {
	t.Helper()
	m, err := chain.ReadMeta(path + ".meta")
	if err != nil {
		t.Fatalf("meta of %s: %v", path, err)
	}
	start, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	c, err := chain.ScanFile(path, start)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sum().String() != m.HourHash || c.Count() != m.Records {
		t.Fatalf("%s: chain %s/%d does not match meta %s/%d", path, c.Sum(), c.Count(), m.HourHash, m.Records)
	}
	return m
}

func TestWriteRotateAndChain(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 10, 30, 0, 0, time.Local)}
	w, closed := newTestWriter(dir, clk)
	if err := w.Recover(); err != nil {
		t.Fatal(err)
	}
	// Drive the writer synchronously so the clock changes are deterministic.
	for i := 0; i < 5; i++ {
		w.handle(rec(i))
	}
	clk.set(time.Date(2026, 1, 1, 11, 0, 1, 0, time.Local))
	for i := 0; i < 3; i++ {
		w.handle(rec(i))
	}
	w.close(false)

	p10 := filepath.Join(dir, "2026", "01", "01", "10.log")
	p11 := filepath.Join(dir, "2026", "01", "01", "11.log")
	m10 := verifyFile(t, p10)
	m11 := verifyFile(t, p11)
	if m10.Records != 5 || m11.Records != 3 {
		t.Fatalf("records = %d, %d", m10.Records, m11.Records)
	}
	if m11.PrevHash != m10.HourHash {
		t.Fatal("11.log is not chained to 10.log")
	}
	if len(*closed) != 1 || (*closed)[0] != p10 {
		t.Fatalf("closed = %v, want only %s (stop must not finalize the open hour)", *closed, p10)
	}
	data, _ := os.ReadFile(p10)
	if !strings.HasPrefix(string(data), models.CSVHeader+"\n2026-01-01 10:00:00,10.0.0.1,1000,1.1.1.1,53,UDP,100,1,,,,,,,,,\n") {
		t.Fatalf("unexpected content:\n%s", data)
	}
}

func TestTickClosesHourWithoutTraffic(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 10, 59, 0, 0, time.Local)}
	w, closed := newTestWriter(dir, clk)
	w.Recover()
	w.handle(rec(1))
	p10 := filepath.Join(dir, "2026", "01", "01", "10.log")
	w.tick()
	if len(*closed) != 0 || !w.InUse(p10) {
		t.Fatal("file closed before the hour ended")
	}
	clk.set(time.Date(2026, 1, 1, 11, 0, 0, 0, time.Local))
	w.tick()
	if len(*closed) != 1 || w.InUse(p10) {
		t.Fatalf("closed = %v, want 10.log after the hour ended", *closed)
	}
	verifyFile(t, p10)
}

func TestStartStopDrainsQueue(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 10, 10, 0, 0, time.Local)}
	w, _ := newTestWriter(dir, clk)
	w.Recover()
	w.Start()
	for i := 0; i < 1000; i++ {
		w.Write(rec(i))
	}
	w.Stop()
	if m := verifyFile(t, filepath.Join(dir, "2026", "01", "01", "10.log")); m.Records != 1000 {
		t.Fatalf("records = %d, want 1000", m.Records)
	}
}

func TestRestartSameHourContinuesChain(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 10, 10, 0, 0, time.Local)}
	w, _ := newTestWriter(dir, clk)
	w.Recover()
	w.Start()
	w.Write(rec(1))
	w.Write(rec(2))
	w.Stop()

	clk.set(time.Date(2026, 1, 1, 10, 20, 0, 0, time.Local))
	w2, _ := newTestWriter(dir, clk)
	if err := w2.Recover(); err != nil {
		t.Fatal(err)
	}
	w2.Start()
	w2.Write(rec(3))
	w2.Stop()

	m := verifyFile(t, filepath.Join(dir, "2026", "01", "01", "10.log"))
	if m.Records != 3 {
		t.Fatalf("records = %d, want 3", m.Records)
	}
}

func TestRecoverAfterCrash(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 9, 10, 0, 0, time.Local)}
	w, _ := newTestWriter(dir, clk)
	w.Recover()
	w.handle(rec(1))
	clk.set(time.Date(2026, 1, 1, 10, 0, 0, 0, time.Local))
	w.handle(rec(2))
	// Crash while 10.log is open: the buffer reached the disk, but no meta
	// was written and the chain state still points at 09.log.
	w.out.Flush()
	w.file.Close()
	m9 := verifyFile(t, filepath.Join(dir, "2026", "01", "01", "09.log"))

	// The crash also left a half-written last line.
	p10 := filepath.Join(dir, "2026", "01", "01", "10.log")
	if _, err := os.Stat(p10 + ".meta"); err == nil {
		t.Fatal("unexpected meta for the open file")
	}
	f, _ := os.OpenFile(p10, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("2026-01-01 10:00:05,10.0.0.1,9")
	f.Close()

	// Restart two hours later: 10.log must get a rebuilt meta chained to 09.log.
	clk.set(time.Date(2026, 1, 1, 12, 5, 0, 0, time.Local))
	w2, _ := newTestWriter(dir, clk)
	var calls [][2]int
	w2.OnRecover = func(done, total int) { calls = append(calls, [2]int{done, total}) }
	if err := w2.Recover(); err != nil {
		t.Fatal(err)
	}
	// Progress before the first file, after each one and at the end.
	if want := [][2]int{{0, 2}, {1, 2}, {2, 2}}; fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Errorf("progress = %v, want %v", calls, want)
	}
	m10 := verifyFile(t, p10)
	if m10.PrevHash != m9.HourHash || m10.Records != 2 {
		t.Fatalf("recovered meta = %+v", m10)
	}
	w2.Start()
	w2.Write(rec(3))
	w2.Stop()
	m12 := verifyFile(t, filepath.Join(dir, "2026", "01", "01", "12.log"))
	if m12.PrevHash != m10.HourHash {
		t.Fatal("12.log is not chained to the recovered 10.log")
	}
}

func TestResumeTerminatesPartialLine(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 10, 10, 0, 0, time.Local)}
	w, _ := newTestWriter(dir, clk)
	w.Recover()
	w.Start()
	w.Write(rec(1))
	w.Stop()
	p := filepath.Join(dir, "2026", "01", "01", "10.log")
	os.Remove(p + ".meta")
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("partial")
	f.Close()

	w2, _ := newTestWriter(dir, clk)
	w2.Recover()
	w2.Start()
	w2.Write(rec(2))
	w2.Stop()
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "partial\n2026-01-01") {
		t.Fatalf("partial line was not terminated:\n%s", data)
	}
	if m := verifyFile(t, p); m.Records != 3 {
		t.Fatalf("records = %d, want 3", m.Records)
	}
}

// After an upgrade the writer continues a file that an older version started,
// with the shorter header. The chain must stay verifiable.
func TestResumeLegacyHeaderFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "2026", "01", "01", "10.log")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(models.LegacyCSVHeader+"\n2026-01-01 10:00:00,10.0.0.9,1,1.1.1.1,53,UDP,10,1\n"), 0o644)

	clk := &clock{t: time.Date(2026, 1, 1, 10, 10, 0, 0, time.Local)}
	w, _ := newTestWriter(dir, clk)
	w.Recover()
	w.Start()
	w.Write(rec(2))
	w.Stop()
	if m := verifyFile(t, p); m.Records != 2 {
		t.Fatalf("records = %d, want 2", m.Records)
	}
}

func TestListLogFiles(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"2026/01/02/03.log", "2026/01/02/03.log.meta", "2025/12/31/23.log", "other.log", "2026/01/02/x.log"} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, nil, 0o644)
	}
	files, err := ListLogFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "2025", "12", "31", "23.log"), filepath.Join(dir, "2026", "01", "02", "03.log")}
	if len(files) != 2 || files[0] != want[0] || files[1] != want[1] {
		t.Fatalf("got %v, want %v", files, want)
	}
}
