// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestChainAcrossDaysAndRestarts(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 5, 1, 23, 59, 0, 0, time.Local)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return now }
	l.Record("admin", "admin", "192.0.2.1", "login", "")
	l.Record("admin", "admin", "192.0.2.1", "query", `ip="10.0.0.1"`)
	now = now.Add(2 * time.Minute) // next day
	l.Record("ayse", "operator", "192.0.2.2", "export", "rows=3")
	l.Close()

	l, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return now }
	e := l.Record("ayse", "operator", "192.0.2.2", "logout", "")
	l.Close()
	if e.Seq != 4 {
		t.Fatalf("seq after restart = %d", e.Seq)
	}
	if got := l.Recent(10); len(got) != 4 || got[0].Action != "logout" || got[3].Action != "login" {
		t.Fatalf("recent after restart: %+v", got)
	}
	r, err := Verify(dir)
	if err != nil || !r.OK || r.Files != 2 || r.Events != 4 {
		t.Fatalf("verify: %+v %v", r, err)
	}

	events, total, err := l.Search(Query{From: now.AddDate(0, 0, -1), To: now, User: "AYSE"})
	if err != nil || total != 2 || events[0].Action != "logout" {
		t.Fatalf("search by user: %d %+v %v", total, events, err)
	}
	if _, total, _ := l.Search(Query{From: now, To: now, Text: "rows="}); total != 1 {
		t.Fatalf("search by text: %d", total)
	}
	if _, total, _ := l.Search(Query{From: now.AddDate(0, 0, -1), To: now, Action: "query"}); total != 1 {
		t.Fatalf("search by action: %d", total)
	}
	if page, total, _ := l.Search(Query{From: now.AddDate(0, 0, -1), To: now, Offset: 1, Limit: 2}); total != 4 || len(page) != 2 || page[0].Action != "export" {
		t.Fatalf("paging: %d %+v", total, page)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	setup := func(t *testing.T) (string, string) {
		dir := t.TempDir()
		l, _ := Open(dir)
		l.now = func() time.Time { return time.Date(2026, 5, 1, 10, 0, 0, 0, time.Local) }
		for _, a := range []string{"login", "query", "export", "logout"} {
			l.Record("admin", "admin", "192.0.2.1", a, "detail of "+a)
		}
		l.Close()
		return dir, filepath.Join(dir, "2026-05-01.jsonl")
	}
	edits := map[string]func(string) string{
		"changed detail": func(s string) string { return strings.Replace(s, "detail of query", "detail of nothing", 1) },
		"deleted event": func(s string) string {
			lines := strings.SplitAfter(s, "\n")
			return strings.Join(append(lines[:1], lines[2:]...), "")
		},
		"swapped events": func(s string) string {
			lines := strings.SplitAfter(s, "\n")
			lines[1], lines[2] = lines[2], lines[1]
			return strings.Join(lines, "")
		},
		"garbage line": func(s string) string { return s + "not json\n" },
	}
	for name, edit := range edits {
		dir, file := setup(t)
		data, _ := os.ReadFile(file)
		os.WriteFile(file, []byte(edit(string(data))), 0o644)
		r, err := Verify(dir)
		if err != nil || r.OK || r.Error == "" {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}

func TestMemoryLog(t *testing.T) {
	l := Memory()
	for i := 0; i < recentSize+10; i++ {
		l.Record("u", "admin", "192.0.2.1", "query", "")
	}
	if got := l.Recent(1000); len(got) != recentSize || got[0].Seq != recentSize+10 {
		t.Fatalf("recent: %d, newest %d", len(got), got[0].Seq)
	}
	// Out-of-range counts neither allocate past the buffer nor panic.
	for _, n := range []int{-1, 0, 1 << 40} {
		if got := l.Recent(n); len(got) != min(max(n, 0), recentSize) || cap(got) > recentSize {
			t.Fatalf("Recent(%d): len %d cap %d", n, len(got), cap(got))
		}
	}
	if got := Memory().Recent(5); got == nil || len(got) != 0 {
		t.Fatalf("empty log: %v", got)
	}
	if _, total, _ := l.Search(Query{}); total != recentSize {
		t.Fatalf("search: %d", total)
	}
}
