// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package worker

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/index"
	"github.com/alptekinsunnetci/netio.logger/internal/metrics"
)

// Retention deletes archives that are older than the retention period.
// Archives live in ArchiveDir/YYYY/MM/DD/; a day is deleted as a whole once
// it is more than Days days old, judged by the directory name (the hour the
// traffic was logged), not by file times. Only archive files (*.zip) and
// leftover temporary files are deleted; anything else is left alone and
// keeps its directory.
type Retention struct {
	ArchiveDir string
	Days       int
	Interval   time.Duration    // default 6h
	Now        func() time.Time // for tests
}

// Run prunes once at start and then every Interval until ctx is done.
func (r *Retention) Run(ctx context.Context) {
	if r.Days <= 0 {
		return
	}
	interval := r.Interval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	log.Printf("Retention: archives older than %d days are deleted from %s", r.Days, r.ArchiveDir)
	r.prune()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.prune()
		}
	}
}

// Cutoff returns the first day that is kept: days before it are deleted.
func (r *Retention) Cutoff() time.Time {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	t := now()
	return time.Date(t.Year(), t.Month(), t.Day()-r.Days, 0, 0, 0, 0, t.Location())
}

func (r *Retention) prune() {
	n, err := r.Prune()
	if n > 0 {
		log.Printf("Retention: deleted %d archive(s) older than %s", n, r.Cutoff().Format("2006-01-02"))
	}
	if err != nil {
		log.Printf("Retention: %v", err)
	}
}

// Prune deletes the expired archives and returns how many were deleted.
func (r *Retention) Prune() (int, error) {
	if r.Days <= 0 {
		return 0, nil
	}
	cutoff := r.Cutoff()
	deleted := 0
	var errs []error
	for _, year := range numberedDirs(r.ArchiveDir, 4) {
		yearDir := filepath.Join(r.ArchiveDir, year.name)
		for _, month := range numberedDirs(yearDir, 2) {
			monthDir := filepath.Join(yearDir, month.name)
			for _, day := range numberedDirs(monthDir, 2) {
				date := time.Date(year.n, time.Month(month.n), day.n, 0, 0, 0, 0, cutoff.Location())
				// Reject names such as 02/31 that time.Date would normalise.
				if date.Year() != year.n || int(date.Month()) != month.n || date.Day() != day.n {
					continue
				}
				if !date.Before(cutoff) {
					continue
				}
				n, err := pruneDay(filepath.Join(monthDir, day.name))
				deleted += n
				if err != nil {
					errs = append(errs, err)
				}
			}
			// Remove emptied month and year directories, but only once they
			// are entirely in the past, so that the archiver never races with
			// us for a directory it is creating.
			if !time.Date(year.n, time.Month(month.n)+1, 1, 0, 0, 0, 0, cutoff.Location()).After(cutoff) {
				os.Remove(monthDir) // only succeeds when empty
			}
		}
		if !time.Date(year.n+1, 1, 1, 0, 0, 0, 0, cutoff.Location()).After(cutoff) {
			os.Remove(yearDir)
		}
	}
	return deleted, errors.Join(errs...)
}

func pruneDay(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	deleted := 0
	var errs []error
	for _, e := range entries {
		name := e.Name()
		isZip := strings.HasSuffix(name, ".zip")
		isIdx := strings.HasSuffix(name, ".zip"+index.Ext)
		isTmp := strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".tmp")
		if !e.Type().IsRegular() || !(isZip || isIdx || isTmp) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		if isZip {
			deleted++
			metrics.ArchivesDeleted.Inc()
		}
	}
	os.Remove(dir) // only succeeds when empty
	return deleted, errors.Join(errs...)
}

type numberedDir struct {
	name string
	n    int
}

// numberedDirs lists the subdirectories of dir whose names are exactly
// digits long and numeric.
func numberedDirs(dir string, digits int) []numberedDir {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []numberedDir
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) != digits {
			continue
		}
		n, err := strconv.Atoi(e.Name())
		if err != nil || n < 0 {
			continue
		}
		out = append(out, numberedDir{e.Name(), n})
	}
	return out
}
