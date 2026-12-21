// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionPrune(t *testing.T) {
	dir := t.TempDir()
	touch := func(rel string) string {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old1 := touch("2024/12/30/netio-01_2024123023.zip")
	old2 := touch("2024/12/31/netio-01_2024123100.zip")
	oldTmp := touch("2024/12/31/.netio-01_2024123101.zip.123.tmp")
	foreign := touch("2025/01/01/notes.txt")
	oldInForeignDir := touch("2025/01/01/netio-01_2025010100.zip")
	edge := touch("2025/01/02/netio-01_2025010200.zip") // exactly at the cutoff: kept
	recent := touch("2025/06/01/netio-01_2025060112.zip")
	bogus := touch("2025/02/31/netio-01_2025023100.zip") // not a real date
	other := touch("misc/2020.zip")

	// Now 2025-12-31 15:00, keep 363 days: the first kept day is 2025-01-02.
	r := &Retention{ArchiveDir: dir, Days: 363, Now: func() time.Time {
		return time.Date(2025, 12, 31, 15, 0, 0, 0, time.Local)
	}}
	if got := r.Cutoff().Format("2006-01-02"); got != "2025-01-02" {
		t.Fatalf("cutoff = %s", got)
	}
	n, err := r.Prune()
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("deleted %d archives, want 3", n)
	}
	for _, p := range []string{old1, old2, oldTmp, oldInForeignDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was not deleted", p)
		}
	}
	for _, p := range []string{foreign, edge, recent, bogus, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was deleted: %v", p, err)
		}
	}
	// The emptied year 2024 is removed; 2025 still has content.
	if _, err := os.Stat(filepath.Join(dir, "2024")); !os.IsNotExist(err) {
		t.Errorf("empty year directory left behind")
	}
	if _, err := os.Stat(filepath.Join(dir, "2025", "01", "01")); err != nil {
		t.Errorf("directory with a foreign file was removed")
	}

	// Disabled retention deletes nothing.
	r.Days = 0
	if n, _ := r.Prune(); n != 0 {
		t.Fatal("retention 0 deleted files")
	}
}
