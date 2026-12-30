// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"
	"log"
	"os"
	"sync"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/metrics"
)

const (
	defaultSweepInterval = 15 * time.Minute
	timestampAttempts    = 3
	queueSize            = 4096
)

// TimestampFunc signs a file. HasTimestampFunc reports whether it is
// already signed.
type (
	TimestampFunc    func(ctx context.Context, path string) error
	HasTimestampFunc func(path string) bool
)

// Finalizer signs closed hourly files and then archives them. A file is
// archived only after it has been timestamped; if the TSA is unreachable the
// file stays in the log directory and is retried on the next sweep, so no
// file is ever archived unsigned or lost.
//
// Once a file cannot be timestamped, the other unsigned files are left alone
// until the next sweep: a TSA that is down, or one that refuses every request
// (an exhausted Zamane credit), is then asked about one file per sweep rather
// than about every file of a backlog, several times each.
type Finalizer struct {
	LogDir        string
	ArchiveDir    string
	SystemID      string
	SweepInterval time.Duration
	// IndexColumns are the address columns indexed for every archive (see
	// package index); nil writes no index.
	IndexColumns []int

	// InUse reports files the writer still owns. Required.
	InUse func(path string) bool
	// List returns the hourly files currently in the log directory. Required.
	List         func() ([]string, error)
	Timestamp    TimestampFunc
	HasTimestamp HasTimestampFunc

	queue   chan string
	mu      sync.Mutex
	pending map[string]struct{}
	retry   time.Duration // wait between attempts; overridden in tests
	status  FinalizerStatus
	held    bool // a timestamp failed: leave unsigned files until the next sweep (Run goroutine only)
}

// FinalizerStatus reports the progress of signing and archiving.
type FinalizerStatus struct {
	Waiting          int       `json:"waiting"` // closed files in the log directory at the last sweep
	LastSweep        time.Time `json:"last_sweep,omitzero"`
	LastTimestamp    time.Time `json:"last_timestamp,omitzero"`
	LastTimestampErr string    `json:"last_timestamp_error,omitempty"`
	LastFailure      time.Time `json:"last_failure,omitzero"`
	LastArchive      time.Time `json:"last_archive,omitzero"`
	LastArchivedFile string    `json:"last_archived_file,omitempty"`
	LastArchiveErr   string    `json:"last_archive_error,omitempty"`
	Timestamped      int       `json:"timestamped"` // since start
	Archived         int       `json:"archived"`
	Failures         int       `json:"failures"`
}

// Status returns the current progress.
func (f *Finalizer) Status() FinalizerStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *Finalizer) update(fn func(s *FinalizerStatus)) {
	f.mu.Lock()
	fn(&f.status)
	f.mu.Unlock()
}

func (f *Finalizer) init() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queue == nil {
		f.queue = make(chan string, queueSize)
		f.pending = make(map[string]struct{})
	}
}

// Enqueue schedules a closed file. It never blocks; files that do not fit in
// the queue are picked up by the next sweep.
func (f *Finalizer) Enqueue(path string) {
	f.init()
	f.mu.Lock()
	if _, ok := f.pending[path]; ok {
		f.mu.Unlock()
		return
	}
	select {
	case f.queue <- path:
		f.pending[path] = struct{}{}
	default:
	}
	f.mu.Unlock()
}

// Run processes the queue until ctx is cancelled. It sweeps the log directory
// once at start (to pick up files left by a previous run) and then
// periodically (to retry files whose timestamp failed).
func (f *Finalizer) Run(ctx context.Context) {
	f.init()
	interval := f.SweepInterval
	if interval <= 0 {
		interval = defaultSweepInterval
	}
	f.sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.sweep()
		case path := <-f.queue:
			f.process(ctx, path)
			f.mu.Lock()
			delete(f.pending, path)
			f.mu.Unlock()
		}
	}
}

func (f *Finalizer) sweep() {
	f.held = false
	files, err := f.List()
	if err != nil {
		log.Printf("Finalizer: cannot list log files: %v", err)
	}
	n := 0
	for _, path := range files {
		if f.InUse(path) {
			continue
		}
		n++
		f.Enqueue(path)
	}
	metrics.PendingFiles.Set(float64(n))
	f.update(func(s *FinalizerStatus) { s.Waiting, s.LastSweep = n, time.Now() })
}

func (f *Finalizer) process(ctx context.Context, path string) {
	if f.InUse(path) {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return // already archived
	}

	if !f.HasTimestamp(path) {
		if f.held {
			return // the next sweep picks it up again
		}
		var err error
		for attempt := 1; attempt <= timestampAttempts; attempt++ {
			if err = f.Timestamp(ctx, path); err == nil {
				break
			}
			log.Printf("Timestamp failed for %s (attempt %d/%d): %v", path, attempt, timestampAttempts, err)
			if attempt == timestampAttempts {
				break
			}
			wait := f.retry
			if wait == 0 {
				wait = time.Duration(attempt) * 10 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if err != nil {
			f.held = true
			metrics.Timestamps.WithLabelValues("failure").Inc()
			log.Printf("WARNING: %s is not timestamped yet; unsigned files stay in the log directory and timestamping is retried at the next sweep", path)
			f.update(func(s *FinalizerStatus) {
				s.LastFailure, s.LastTimestampErr = time.Now(), err.Error()
				s.Failures++
			})
			return
		}
		metrics.Timestamps.WithLabelValues("success").Inc()
		f.update(func(s *FinalizerStatus) {
			s.LastTimestamp, s.LastTimestampErr = time.Now(), ""
			s.Timestamped++
		})
	}

	if err := ArchiveHourIndexed(path, f.ArchiveDir, f.SystemID, f.IndexColumns); err != nil {
		metrics.Archives.WithLabelValues("failure").Inc()
		log.Printf("ERROR: archiving %s failed: %v", path, err)
		f.update(func(s *FinalizerStatus) {
			s.LastFailure, s.LastArchiveErr = time.Now(), err.Error()
			s.Failures++
		})
		return
	}
	metrics.Archives.WithLabelValues("success").Inc()
	f.update(func(s *FinalizerStatus) {
		s.LastArchive, s.LastArchivedFile, s.LastArchiveErr = time.Now(), path, ""
		s.Archived++
		s.Waiting = max(0, s.Waiting-1)
	})
}
