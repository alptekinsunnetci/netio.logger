// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLocalBackup(t *testing.T) {
	root := t.TempDir()
	arch, aud, dst := filepath.Join(root, "archive"), filepath.Join(root, "audit"), filepath.Join(root, "backup")
	write(t, filepath.Join(arch, "2026/03/06/sys_2026030610.zip"), "zip-10")
	write(t, filepath.Join(arch, "2026/03/06/sys_2026030610.zip.idx"), "idx")
	write(t, filepath.Join(arch, "2026/03/06/.sys_2026030611.zip.123.tmp"), "partial")
	write(t, filepath.Join(arch, ".verify_state.json"), "{}")
	write(t, filepath.Join(aud, "audit-2026-03-06.jsonl"), "line1\n")
	b := &Backup{Target: dst, Sources: []Source{{Dir: arch, Name: "archive"}, {Dir: aud, Name: "audit", Growing: true}}}
	ctx := context.Background()

	if err := b.Once(ctx); err == nil || !strings.Contains(err.Error(), "yedek dizini yok") {
		t.Fatalf("missing target: %v", err)
	}
	os.Mkdir(dst, 0o755)
	if err := b.Once(ctx); err != nil {
		t.Fatal(err)
	}
	st := b.Status()
	if st.Copied != 2 || st.Bytes != 12 || st.LastSuccess.IsZero() || st.LastError != "" {
		t.Fatalf("first run: %+v", st)
	}
	if read(t, filepath.Join(dst, "archive/2026/03/06/sys_2026030610.zip")) != "zip-10" ||
		read(t, filepath.Join(dst, "audit/audit-2026-03-06.jsonl")) != "line1\n" {
		t.Fatal("content")
	}
	for _, skipped := range []string{"archive/2026/03/06/sys_2026030610.zip.idx", "archive/.verify_state.json", "archive/2026/03/06/.sys_2026030611.zip.123.tmp"} {
		if _, err := os.Stat(filepath.Join(dst, skipped)); err == nil {
			t.Errorf("%s copied", skipped)
		}
	}

	// Nothing changed: nothing copied. The audit file grew: copied again.
	write(t, filepath.Join(aud, "audit-2026-03-06.jsonl"), "line1\nline2\n")
	write(t, filepath.Join(arch, "2026/03/06/sys_2026030611.zip"), "zip-11")
	if err := b.Once(ctx); err != nil || b.Status().Copied != 2 {
		t.Fatalf("second run: %v %+v", err, b.Status())
	}
	if read(t, filepath.Join(dst, "audit/audit-2026-03-06.jsonl")) != "line1\nline2\n" {
		t.Fatal("grown audit file not updated")
	}

	// An archive that differs from its backup is reported and the backup
	// is kept.
	write(t, filepath.Join(arch, "2026/03/06/sys_2026030610.zip"), "zip-10-changed")
	err := b.Once(ctx)
	if err == nil || !strings.Contains(err.Error(), "archive/2026/03/06/sys_2026030610.zip") {
		t.Fatalf("conflict: %v", err)
	}
	if st = b.Status(); len(st.Conflicts) != 1 || st.LastError == "" {
		t.Fatalf("conflict status: %+v", st)
	}
	if read(t, filepath.Join(dst, "archive/2026/03/06/sys_2026030610.zip")) != "zip-10" {
		t.Fatal("backup overwritten")
	}
	// A shrunken audit file is a conflict too.
	write(t, filepath.Join(aud, "audit-2026-03-06.jsonl"), "x\n")
	if err := b.Once(ctx); err == nil || !strings.Contains(err.Error(), "audit/audit-2026-03-06.jsonl") {
		t.Fatalf("shrunk audit: %v", err)
	}
}

func TestRemoteBackup(t *testing.T) {
	root := t.TempDir()
	arch := filepath.Join(root, "archive")
	os.MkdirAll(arch, 0o755)
	var calls [][]string
	out := "Number of files: 10\nNumber of regular files transferred: 3\nTotal file size: 1,234 bytes\n"
	var fail error
	b := &Backup{
		Target: "backup@192.0.2.10:/srv/netio", Remote: true, SSHKey: "/var/lib/netio-logger/backup_ed25519",
		KnownHosts: "/var/lib/netio-logger/backup_known_hosts",
		Sources:    []Source{{Dir: arch, Name: "archive"}, {Dir: filepath.Join(root, "audit"), Name: "audit", Growing: true}},
		Command: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{name}, args...))
			return []byte(out), fail
		},
	}
	if err := b.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The audit directory does not exist: only the archive is sent.
	if len(calls) != 1 || calls[0][0] != "rsync" || !slices.Contains(calls[0], "--ignore-existing") ||
		calls[0][len(calls[0])-1] != "backup@192.0.2.10:/srv/netio/archive/" || calls[0][len(calls[0])-2] != arch+"/" {
		t.Fatalf("rsync call: %q", calls)
	}
	ssh := calls[0][slices.Index(calls[0], "-e")+1]
	for _, want := range []string{"BatchMode=yes", "StrictHostKeyChecking=accept-new", "-i '/var/lib/netio-logger/backup_ed25519'", "UserKnownHostsFile='/var/lib/netio-logger/backup_known_hosts'", "-F /dev/null"} {
		if !strings.Contains(ssh, want) {
			t.Errorf("ssh command lacks %q: %s", want, ssh)
		}
	}
	if st := b.Status(); st.Copied != 3 || st.LastSuccess.IsZero() {
		t.Fatalf("status: %+v", st)
	}

	os.MkdirAll(filepath.Join(root, "audit"), 0o755)
	calls = nil
	b.Once(context.Background())
	if len(calls) != 2 || !slices.Contains(calls[1], "--append-verify") || slices.Contains(calls[1], "--ignore-existing") {
		t.Fatalf("audit call: %q", calls)
	}

	fail = errors.New("exit status 255")
	out = "Permission denied (publickey).\n"
	err := b.Once(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Permission denied") || b.Status().LastError == "" {
		t.Fatalf("failure: %v", err)
	}

	b.SSHKey = "/tmp/it's"
	if err := b.Once(context.Background()); err == nil {
		t.Error("quote in key path accepted")
	}
}

func TestTrigger(t *testing.T) {
	b := &Backup{Target: t.TempDir()}
	if !b.Trigger() || !b.Trigger() {
		t.Fatal("trigger refused while idle")
	}
	if len(b.trigger) != 1 {
		t.Fatal("triggers are not coalesced")
	}
}
