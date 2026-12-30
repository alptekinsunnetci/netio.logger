// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package worker signs closed hourly log files and moves them into ZIP
// archives.
package worker

import (
	"archive/zip"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/index"
	_ "github.com/alptekinsunnetci/netio.logger/internal/zipcompat" // legacy zstd archives
)

// sidecarExts are the files that belong to an hourly log file.
var sidecarExts = []string{"", ".meta", ".tsq", ".tsr", ".zd"}

// ArchiveName returns the archive file name for an hour, e.g.
// "netio-01_2026022212.zip".
func ArchiveName(systemID string, year, month, day, hour int) string {
	return fmt.Sprintf("%s_%04d%02d%02d%02d.zip", systemID, year, month, day, hour)
}

// ArchivePath returns the archive path for an hour below archiveDir.
func ArchivePath(archiveDir, systemID string, year, month, day, hour int) string {
	return filepath.Join(archiveDir, fmt.Sprintf("%04d", year), fmt.Sprintf("%02d", month),
		fmt.Sprintf("%02d", day), ArchiveName(systemID, year, month, day, hour))
}

// hourOfLogPath extracts the hour from .../YYYY/MM/DD/HH.log.
func hourOfLogPath(logPath string) (year, month, day, hour int, err error) {
	dayDir := filepath.Dir(logPath)
	monthDir := filepath.Dir(dayDir)
	yearDir := filepath.Dir(monthDir)
	parts := []string{
		filepath.Base(yearDir), filepath.Base(monthDir), filepath.Base(dayDir),
		strings.TrimSuffix(filepath.Base(logPath), ".log"),
	}
	var nums [4]int
	for i, p := range parts {
		n, convErr := strconv.Atoi(p)
		if convErr != nil {
			return 0, 0, 0, 0, fmt.Errorf("unexpected log path %s", logPath)
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], nums[3], nil
}

// ArchiveHour moves an hourly log file and its sidecars (.meta, .tsq, .tsr,
// .zd) into archiveDir/YYYY/MM/DD/<systemID>_YYYYMMDDHH.zip. The originals
// are removed only after the archive has been written and synced. Existing
// archives are never overwritten: if one exists with different content the
// new archive gets a _2, _3, ... suffix.
func ArchiveHour(logPath, archiveDir, systemID string) error {
	return ArchiveHourIndexed(logPath, archiveDir, systemID, nil)
}

// ArchiveHourIndexed is ArchiveHour that also writes the archive's address
// index (see package index) from the given columns of the log, before the
// originals are removed. A failure to index is logged, not returned: the
// background indexer retries, and searches read unindexed archives in full.
func ArchiveHourIndexed(logPath, archiveDir, systemID string, indexCols []int) error {
	year, month, day, hour, err := hourOfLogPath(logPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(logPath); err != nil {
		return err
	}
	var files []string
	for _, ext := range sidecarExts {
		if _, err := os.Stat(logPath + ext); err == nil {
			files = append(files, logPath+ext)
		}
	}

	target := ArchivePath(archiveDir, systemID, year, month, day, hour)
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return fmt.Errorf("creating archive dir: %w", err)
	}

	// An earlier run may have been interrupted after writing the archive but
	// before removing the originals.
	base := strings.TrimSuffix(target, ".zip")
	for i := 2; ; i++ {
		if _, err := os.Stat(target); errors.Is(err, fs.ErrNotExist) {
			break
		}
		same, err := zipContainsFile(target, logPath)
		if err != nil {
			log.Printf("Warning: cannot inspect existing archive %s: %v", target, err)
		}
		if same {
			log.Printf("%s is already archived in %s, removing originals", logPath, target)
			if indexCols != nil && !index.Valid(target) {
				writeIndex(logPath, target, indexCols)
			}
			removeOriginals(files, logPath)
			return nil
		}
		target = fmt.Sprintf("%s_%d.zip", base, i)
	}

	if err := writeZip(target, files); err != nil {
		return err
	}
	if indexCols != nil {
		writeIndex(logPath, target, indexCols)
	}
	removeOriginals(files, logPath)
	log.Printf("Archived %d files into %s", len(files), target)
	return nil
}

func writeIndex(logPath, target string, cols []int) {
	if err := index.BuildFile(logPath, target, cols); err != nil {
		log.Printf("Warning: cannot index %s: %v", target, err)
	}
}

func writeZip(target string, files []string) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary archive: %w", err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	zw := zip.NewWriter(tmp)
	for _, path := range files {
		if err := addToZip(zw, path); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("finishing archive: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("syncing archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing archive: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return fmt.Errorf("renaming archive: %w", err)
	}
	syncDir(filepath.Dir(target))
	return nil
}

func addToZip(zw *zip.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	h, err := zip.FileInfoHeader(st)
	if err != nil {
		return err
	}
	h.Name = filepath.Base(path)
	h.Method = zip.Deflate
	w, err := zw.CreateHeader(h)
	if err != nil {
		return fmt.Errorf("adding %s: %w", h.Name, err)
	}
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("adding %s: %w", h.Name, err)
	}
	return nil
}

// zipContainsFile reports whether the archive holds an entry with the same
// name, size and CRC-32 as the file at path.
func zipContainsFile(zipPath, path string) (bool, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false, err
	}
	defer zr.Close()
	name := filepath.Base(path)
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		st, err := os.Stat(path)
		if err != nil || uint64(st.Size()) != f.UncompressedSize64 {
			return false, err
		}
		src, err := os.Open(path)
		if err != nil {
			return false, err
		}
		defer src.Close()
		crc := crc32.NewIEEE()
		if _, err := io.Copy(crc, src); err != nil {
			return false, err
		}
		return crc.Sum32() == f.CRC32, nil
	}
	return false, nil
}

func removeOriginals(files []string, logPath string) {
	for _, path := range files {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Warning: cannot remove %s: %v", path, err)
		}
	}
	// Remove the day/month/year directories once they are empty, except for
	// today's, which the writer may be about to use. os.Remove refuses to
	// delete non-empty directories.
	dayDir := filepath.Dir(logPath)
	if dayDir == filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(dayDir))), time.Now().Format("2006/01/02")) {
		return
	}
	for dir, i := dayDir, 0; i < 3; dir, i = filepath.Dir(dir), i+1 {
		if os.Remove(dir) != nil {
			return
		}
	}
}

// syncDir makes a rename durable on file systems that need it. Errors are
// ignored: directories cannot be synced on every platform.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
