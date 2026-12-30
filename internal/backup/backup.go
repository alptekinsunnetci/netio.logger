// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package backup copies the signed archives and the audit log to a second
// place: a directory (another disk, an NFS or SMB mount) or a server reached
// with rsync over SSH. Archives never change once written, so a copy is
// never overwritten: a file that differs from its backup is reported, not
// copied over the good one. Audit log files only grow and are brought up to
// date.
package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxRun bounds one backup run.
const maxRun = 12 * time.Hour

// Source is a directory to back up, into Name under the target.
type Source struct {
	Dir  string
	Name string
	// Growing marks files that are appended to (the audit log): a larger
	// file replaces its copy. Other files are copied once.
	Growing bool
}

// Backup copies Sources to Target every Interval.
type Backup struct {
	Target string // a directory, or user@host:/path when Remote
	Remote bool
	SSHKey string // private key for a remote target
	// KnownHosts is the known_hosts file of a remote target. The host key
	// is accepted at the first connection and checked from then on.
	KnownHosts string
	Sources    []Source
	Interval   time.Duration
	Now        func() time.Time
	// Command runs rsync; nil runs it with os/exec (tests replace it).
	Command func(ctx context.Context, name string, args ...string) ([]byte, error)

	once    sync.Once
	trigger chan struct{}
	mu      sync.Mutex
	status  Status
}

// Status is shown on the status page.
type Status struct {
	Enabled     bool      `json:"enabled"`
	Target      string    `json:"target"`
	Remote      bool      `json:"remote"`
	Running     bool      `json:"running"`
	LastRun     time.Time `json:"last_run,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	NextRun     time.Time `json:"next_run,omitzero"`
	Copied      int       `json:"copied"` // files copied by the last run; -1 if rsync did not say
	Bytes       int64     `json:"bytes"`
	Conflicts   []string  `json:"conflicts,omitempty"` // archives that differ from their backup
	LastError   string    `json:"last_error,omitempty"`
	IntervalSec float64   `json:"interval_sec"`
}

func (b *Backup) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *Backup) init() {
	b.once.Do(func() {
		b.trigger = make(chan struct{}, 1)
		b.status.Enabled = true
		b.status.Target = b.Target
		b.status.Remote = b.Remote
		b.status.IntervalSec = b.Interval.Seconds()
	})
}

// Status returns the state of the backups.
func (b *Backup) Status() Status {
	b.init()
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.status
	st.Conflicts = append([]string(nil), st.Conflicts...)
	return st
}

// Trigger starts a run now; false if one is running.
func (b *Backup) Trigger() bool {
	b.init()
	b.mu.Lock()
	running := b.status.Running
	b.mu.Unlock()
	if running {
		return false
	}
	select {
	case b.trigger <- struct{}{}:
	default:
	}
	return true
}

// Run backs up every Interval, and when triggered, until ctx is done. The
// first run is a few minutes after the start.
func (b *Backup) Run(ctx context.Context) {
	b.init()
	wait := 5 * time.Minute
	for {
		b.mu.Lock()
		b.status.NextRun = b.now().Add(wait)
		b.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-b.trigger:
			timer.Stop()
		}
		if err := b.Once(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Backup to %s failed: %v", b.Target, err)
		}
		wait = b.Interval
	}
}

// Once runs one backup.
func (b *Backup) Once(ctx context.Context) error {
	b.init()
	b.mu.Lock()
	if b.status.Running {
		b.mu.Unlock()
		return errors.New("a backup is already running")
	}
	b.status.Running = true
	b.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, maxRun)
	defer cancel()
	res := &result{}
	var err error
	if b.Remote {
		err = b.rsync(ctx, res)
	} else {
		err = b.local(ctx, res)
	}
	if err == nil && len(res.conflicts) > 0 {
		err = fmt.Errorf("%d arşiv yedektekinden farklı; yedek korunuyor, üzerine yazılmadı: %s",
			len(res.conflicts), strings.Join(res.conflicts[:min(5, len(res.conflicts))], ", "))
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.status.Running = false
	b.status.LastRun = now
	b.status.Copied, b.status.Bytes = res.copied, res.bytes
	b.status.Conflicts = res.conflicts
	b.status.LastError = ""
	if err != nil {
		b.status.LastError = err.Error()
	} else {
		b.status.LastSuccess = now
		if res.copied != 0 {
			log.Printf("Backup: %d file(s) copied to %s", res.copied, b.Target)
		}
	}
	return err
}

type result struct {
	copied    int
	bytes     int64
	conflicts []string
}

// ---------------------------------------------------------------------------
// Directory target
// ---------------------------------------------------------------------------

func (b *Backup) local(ctx context.Context, res *result) error {
	if fi, err := os.Stat(b.Target); err != nil || !fi.IsDir() {
		return fmt.Errorf("yedek dizini yok veya erişilemiyor: %s (bağlı bir disk ise bağlı olduğunu kontrol edin)", b.Target)
	}
	for _, src := range b.Sources {
		if err := b.copyTree(ctx, src, filepath.Join(b.Target, src.Name), res); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backup) copyTree(ctx context.Context, src Source, dst string, res *result) error {
	err := filepath.WalkDir(src.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == src.Dir && errors.Is(err, fs.ErrNotExist) {
				return filepath.SkipDir
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") && path != src.Dir {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil // temporary files and state
		}
		if !d.Type().IsRegular() || strings.HasSuffix(d.Name(), ".idx") {
			return nil // address indexes are rebuilt from the archives
		}
		rel, err := filepath.Rel(src.Dir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if ti, err := os.Stat(target); err == nil {
			switch {
			case ti.Size() == fi.Size():
				return nil
			case src.Growing && ti.Size() < fi.Size():
				// The file grew: copy it again.
			default:
				res.conflicts = append(res.conflicts, filepath.ToSlash(filepath.Join(src.Name, rel)))
				return nil
			}
		}
		n, err := copyFile(path, target, fi, src.Growing)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		res.copied++
		res.bytes += n
		return nil
	})
	if errors.Is(err, filepath.SkipDir) {
		err = nil
	}
	return err
}

// copyFile copies through a temporary file in the target directory, checks
// the size, and renames it into place, so a backup never holds half a file.
func copyFile(src, dst string, fi fs.FileInfo, growing bool) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return 0, err
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, in)
	if err == nil && (n < fi.Size() || (n > fi.Size() && !growing)) {
		err = fmt.Errorf("copied %d of %d bytes (file changed while copying)", n, fi.Size())
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chtimes(tmp.Name(), fi.ModTime(), fi.ModTime())
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// SSH target
// ---------------------------------------------------------------------------

var transferredRe = regexp.MustCompile(`(?m)^Number of regular files transferred:\s*([\d,.]+)`)

// SSHCommand is the ssh command rsync runs: key-only, no prompts, its own
// known_hosts, and no user ssh_config (the service has no home directory).
func (b *Backup) SSHCommand() string {
	quote := func(s string) string { return "'" + s + "'" }
	cmd := "ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=30 -o StrictHostKeyChecking=accept-new"
	if b.KnownHosts != "" {
		cmd += " -o UserKnownHostsFile=" + quote(b.KnownHosts)
	}
	if b.SSHKey != "" {
		cmd += " -o IdentitiesOnly=yes -i " + quote(b.SSHKey)
	}
	return cmd
}

func (b *Backup) rsync(ctx context.Context, res *result) error {
	if strings.ContainsAny(b.SSHKey+b.KnownHosts, `'"`) {
		return errors.New("BACKUP_SSH_KEY yolu tırnak içeremez")
	}
	run := b.Command
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	res.copied = 0
	for _, src := range b.Sources {
		if _, err := os.Stat(src.Dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		args := []string{"-a", "--stats", "--exclude=.*", "--exclude=*.idx", "-e", b.SSHCommand()}
		if src.Growing {
			args = append(args, "--append-verify")
		} else {
			// Never replace a file already backed up.
			args = append(args, "--ignore-existing")
		}
		args = append(args, strings.TrimSuffix(src.Dir, "/")+"/", strings.TrimSuffix(b.Target, "/")+"/"+src.Name+"/")
		out, err := run(ctx, "rsync", args...)
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if len(msg) > 400 {
				msg = msg[len(msg)-400:]
			}
			if errors.Is(err, exec.ErrNotFound) {
				return errors.New("rsync kurulu değil (apt install rsync / dnf install rsync)")
			}
			return fmt.Errorf("rsync (%s): %v: %s", src.Name, err, msg)
		}
		if m := transferredRe.FindSubmatch(out); m != nil && res.copied >= 0 {
			n, _ := strconv.Atoi(strings.NewReplacer(",", "", ".", "").Replace(string(m[1])))
			res.copied += n
		} else {
			res.copied = -1
		}
	}
	return nil
}
