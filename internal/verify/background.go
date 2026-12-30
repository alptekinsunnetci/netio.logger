// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
)

// StateFile keeps, in the archive directory, which archives the Verifier
// checked when and with what result.
const StateFile = ".verify_state.json"

// maxFailures bounds the failed archives listed in the status.
const maxFailures = 20

// Verifier checks the hash chain and timestamp of archived hours in the
// background: new archives at every run, and every archive again once its
// last check is older than Recheck. Checks are spread over the runs, so a
// damaged disk or a changed file is noticed while a backup still holds a
// good copy, without reading the whole archive at once.
type Verifier struct {
	ArchiveDir string
	Interval   time.Duration // between runs
	Recheck    time.Duration // verify an archive again after this long; 0 = never
	Pause      time.Duration // between archives, to spare the disk
	Now        func() time.Time

	mu     sync.Mutex
	state  verifyState
	status RunStatus
}

type verifyState struct {
	Files map[string]verifyEntry `json:"files"` // archive path relative to ArchiveDir
}

type verifyEntry struct {
	Size    int64     `json:"size"`
	ModTime int64     `json:"mtime"`
	OK      bool      `json:"ok"`
	Checked time.Time `json:"checked"`
	Error   string    `json:"error,omitempty"`
}

// Failure is an archive whose last check failed.
type Failure struct {
	Archive string    `json:"archive"`
	Error   string    `json:"error"`
	Checked time.Time `json:"checked"`
}

// RunStatus is shown on the status page.
type RunStatus struct {
	Enabled     bool      `json:"enabled"`
	Running     bool      `json:"running"`
	LastRun     time.Time `json:"last_run,omitzero"`
	NextRun     time.Time `json:"next_run,omitzero"`
	Archives    int       `json:"archives"`     // archives known
	Verified    int       `json:"verified"`     // of them checked at least once
	LastChecked int       `json:"last_checked"` // in the last run
	RecheckDays int       `json:"recheck_days"`
	FailedCount int       `json:"failed_count"`
	Failed      []Failure `json:"failed"`
	LastError   string    `json:"last_error,omitempty"`
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Status returns the state of the background verification.
func (v *Verifier) Status() RunStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := v.status
	st.Failed = slices.Clone(st.Failed)
	if st.Failed == nil {
		st.Failed = []Failure{}
	}
	return st
}

// Run verifies every Interval until ctx is done, the first time a few
// minutes after the start.
func (v *Verifier) Run(ctx context.Context) {
	if v.Interval <= 0 {
		return
	}
	v.load()
	wait := 3 * time.Minute
	for {
		v.mu.Lock()
		v.status.NextRun = v.now().Add(wait)
		v.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := v.Once(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Verify: %v", err)
		}
		wait = v.Interval
	}
}

func (v *Verifier) statePath() string { return filepath.Join(v.ArchiveDir, StateFile) }

func (v *Verifier) load() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.status.Enabled = true
	v.status.RecheckDays = int(v.Recheck / (24 * time.Hour))
	v.state = verifyState{Files: map[string]verifyEntry{}}
	data, err := os.ReadFile(v.statePath())
	if err == nil {
		if err := json.Unmarshal(data, &v.state); err != nil {
			log.Printf("Verify: ignoring %s: %v", v.statePath(), err)
		}
	}
	if v.state.Files == nil {
		v.state.Files = map[string]verifyEntry{}
	}
	v.summarize()
}

// save writes the state; the caller holds mu.
func (v *Verifier) save() error {
	data, err := json.Marshal(&v.state)
	if err != nil {
		return err
	}
	return chain.WriteFileAtomic(v.statePath(), data, 0o640)
}

// summarize updates the status counters from the state; the caller holds mu.
func (v *Verifier) summarize() {
	v.status.Archives = len(v.state.Files)
	v.status.Verified, v.status.FailedCount = 0, 0
	var failed []Failure
	for name, e := range v.state.Files {
		if !e.Checked.IsZero() {
			v.status.Verified++
		}
		if !e.Checked.IsZero() && !e.OK {
			v.status.FailedCount++
			failed = append(failed, Failure{Archive: name, Error: e.Error, Checked: e.Checked})
		}
	}
	slices.SortFunc(failed, func(a, b Failure) int { return strings.Compare(a.Archive, b.Archive) })
	if len(failed) > maxFailures {
		failed = failed[:maxFailures]
	}
	v.status.Failed = failed
}

// Once runs one round: every archive that is new, changed, or due for a
// recheck is verified.
func (v *Verifier) Once(ctx context.Context) error {
	v.mu.Lock()
	if v.state.Files == nil {
		v.mu.Unlock()
		v.load()
		v.mu.Lock()
	}
	if v.status.Running {
		v.mu.Unlock()
		return errors.New("a verification is already running")
	}
	v.status.Running = true
	v.mu.Unlock()

	checked := 0
	err := v.round(ctx, &checked)

	v.mu.Lock()
	defer v.mu.Unlock()
	v.status.Running = false
	v.status.LastRun = v.now()
	v.status.LastChecked = checked
	v.status.LastError = ""
	if err != nil && ctx.Err() == nil {
		v.status.LastError = err.Error()
	}
	if serr := v.save(); serr != nil && err == nil {
		err = serr
	}
	v.summarize()
	if checked > 0 {
		log.Printf("Verify: checked %d archive(s), %d failed in total", checked, v.status.FailedCount)
	}
	return err
}

type archiveFile struct {
	rel     string
	path    string
	size    int64
	modTime int64
}

func (v *Verifier) round(ctx context.Context, checked *int) error {
	var files []archiveFile
	err := filepath.WalkDir(v.ArchiveDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == v.ArchiveDir {
				return err
			}
			return nil // an unreadable directory is skipped, not fatal
		}
		if strings.HasPrefix(d.Name(), ".") && path != v.ArchiveDir {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".zip") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(v.ArchiveDir, path)
		files = append(files, archiveFile{rel: filepath.ToSlash(rel), path: path, size: fi.Size(), modTime: fi.ModTime().Unix()})
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	// Newest first: a new archive matters more than a recheck.
	slices.SortFunc(files, func(a, b archiveFile) int { return strings.Compare(b.rel, a.rel) })

	now := v.now()
	v.mu.Lock()
	present := make(map[string]bool, len(files))
	var due []archiveFile
	for _, f := range files {
		present[f.rel] = true
		e, ok := v.state.Files[f.rel]
		switch {
		case !ok || e.Checked.IsZero():
			due = append(due, f)
		case e.Size != f.size || e.ModTime != f.modTime:
			due = append(due, f) // changed since it was verified
		case v.Recheck > 0 && now.Sub(e.Checked) >= v.Recheck:
			due = append(due, f)
		case !e.OK:
			due = append(due, f) // keep checking a failed one: it may be restored
		}
		if !ok {
			v.state.Files[f.rel] = verifyEntry{Size: f.size, ModTime: f.modTime}
		}
	}
	for name := range v.state.Files {
		if !present[name] {
			delete(v.state.Files, name) // removed by retention
		}
	}
	v.summarize()
	v.mu.Unlock()

	for i, f := range due {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, msg := verifyArchive(f.path)
		v.mu.Lock()
		v.state.Files[f.rel] = verifyEntry{Size: f.size, ModTime: f.modTime, OK: ok, Checked: v.now(), Error: msg}
		if !ok {
			log.Printf("Verify: %s FAILED: %s", f.rel, msg)
		}
		if (i+1)%100 == 0 {
			v.save()
			v.summarize()
		}
		v.mu.Unlock()
		*checked++
		if v.Pause > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(v.Pause):
			}
		}
	}
	return nil
}

// verifyArchive checks one archive; msg names the first failed check.
func verifyArchive(path string) (ok bool, msg string) {
	reports, err := Paths([]string{path})
	if err != nil {
		return false, err.Error()
	}
	for _, r := range reports {
		for _, c := range r.Checks {
			if c.Status == Fail {
				return false, fmt.Sprintf("%s: %s: %s", r.File, c.Name, c.Detail)
			}
		}
	}
	return true, ""
}
