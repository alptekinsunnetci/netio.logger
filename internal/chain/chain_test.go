// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package chain

import (
	"crypto/sha256"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

func TestScanMatchesManualChain(t *testing.T) {
	start := Hash(sha256.Sum256([]byte("previous hour")))
	lines := []string{"a,b,c", "d,e,f", ""}

	want := start
	for _, l := range lines {
		want = sha256.Sum256(append(want[:], l...))
	}

	file := models.CSVHeader + "\n" + strings.Join(lines, "\n") + "\n"
	c, err := Scan(strings.NewReader(file), start)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sum() != want || c.Count() != int64(len(lines)) {
		t.Fatalf("got %s (%d), want %s (%d)", c.Sum(), c.Count(), Hash(want), len(lines))
	}
}

// Files written before the NAT columns were added have a shorter header; it
// must be skipped too. Only the first line can be a header.
func TestScanHeaders(t *testing.T) {
	want := New(Hash{})
	want.Add([]byte("x"))
	for _, header := range []string{models.CSVHeader, models.LegacyCSVHeader} {
		c, _ := Scan(strings.NewReader(header+"\nx\n"), Hash{})
		if c.Sum() != want.Sum() || c.Count() != 1 {
			t.Errorf("header %q was chained", header)
		}
	}
	c, _ := Scan(strings.NewReader("x\n"+models.CSVHeader+"\n"), Hash{})
	if c.Count() != 2 {
		t.Errorf("a header-like line after the first line must be chained")
	}
	c, _ = Scan(strings.NewReader("x\n"), Hash{})
	if c.Sum() != want.Sum() {
		t.Errorf("a file without a header must chain its first line")
	}
}

func TestScanFinalLineWithoutNewline(t *testing.T) {
	a, _ := Scan(strings.NewReader(models.CSVHeader+"\nx\ny"), Hash{})
	b, _ := Scan(strings.NewReader(models.CSVHeader+"\nx\ny\n"), Hash{})
	if a.Sum() != b.Sum() || a.Count() != 2 {
		t.Fatalf("partial last line should be chained like a complete one")
	}
}

func TestScanLongLines(t *testing.T) {
	long := strings.Repeat("x", 600*1024)
	c, err := Scan(strings.NewReader(models.CSVHeader+"\n"+long+"\nshort\n"), Hash{})
	if err != nil {
		t.Fatal(err)
	}
	want := New(Hash{})
	want.Add([]byte(long))
	want.Add([]byte("short"))
	if c.Sum() != want.Sum() {
		t.Fatal("long line chained incorrectly")
	}
}

func TestScanDetectsTampering(t *testing.T) {
	orig := models.CSVHeader + "\n1,2\n3,4\n"
	base, _ := Scan(strings.NewReader(orig), Hash{})
	for _, tampered := range []string{
		models.CSVHeader + "\n1,2\n3,5\n",   // changed
		models.CSVHeader + "\n3,4\n1,2\n",   // reordered
		models.CSVHeader + "\n1,2\n",        // removed
		models.CSVHeader + "\n1,2\r\n3,4\n", // invisible change
	} {
		c, _ := Scan(strings.NewReader(tampered), Hash{})
		if c.Sum() == base.Sum() {
			t.Errorf("tampering not detected: %q", tampered)
		}
	}
}

func TestMetaRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "00.log.meta")
	m := &Meta{Version: MetaVersion, Algorithm: Algorithm, SystemID: "x", PrevHash: Hash{1}.String(), HourHash: Hash{2}.String(), Records: 3}
	if err := WriteMeta(path, m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadMeta(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *m {
		t.Fatalf("got %+v, want %+v", got, m)
	}
	if s, err := got.Start(); err != nil || s != (Hash{1}) {
		t.Fatalf("Start() = %v, %v", s, err)
	}

	legacy, _ := ParseMeta([]byte(`{"hour_hash":"ab","system_id":"x","timestamp":1}`))
	if legacy.Verifiable() {
		t.Fatal("legacy meta must not be verifiable")
	}
}
