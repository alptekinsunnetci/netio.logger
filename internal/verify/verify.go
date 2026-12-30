// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package verify checks hourly log files and archives offline: it recomputes
// the hash chain against the .meta file and checks the RFC 3161 timestamp
// against the file content.
package verify

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	_ "github.com/alptekinsunnetci/netio.logger/internal/zipcompat" // legacy zstd archives
	"github.com/digitorus/timestamp"
)

// Status of a single check.
type Status int

const (
	OK Status = iota
	Warn
	Fail
)

func (s Status) String() string {
	switch s {
	case OK:
		return "OK"
	case Warn:
		return "WARN"
	default:
		return "FAIL"
	}
}

// Check is the result of one verification step.
type Check struct {
	Name   string
	Status Status
	Detail string
}

// Report lists the checks of one log file.
type Report struct {
	File   string // log file name
	Source string // directory or archive it was read from
	Checks []Check
}

// Failed reports whether any check failed.
func (r *Report) Failed() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return true
		}
	}
	return false
}

func (r *Report) add(name string, s Status, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Status: s, Detail: fmt.Sprintf(format, args...)})
}

// source gives access to a log file and its sidecars by base name.
type source interface {
	open(name string) (io.ReadCloser, error)
	desc() string
}

type dirSource string

func (d dirSource) open(name string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(string(d), name))
}
func (d dirSource) desc() string { return string(d) }

type zipSource struct {
	path  string
	files map[string]*zip.File
}

func (z *zipSource) open(name string) (io.ReadCloser, error) {
	f, ok := z.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return f.Open()
}
func (z *zipSource) desc() string { return z.path }

func readAll(src source, name string) ([]byte, error) {
	rc, err := src.open(name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// Paths verifies log files (.log), archives (.zip) and directories
// containing them (searched recursively).
func Paths(paths []string) ([]Report, error) {
	var reports []Report
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return reports, err
		}
		var targets []string
		if st.IsDir() {
			err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && (strings.HasSuffix(path, ".log") || strings.HasSuffix(path, ".zip")) {
					targets = append(targets, path)
				}
				return nil
			})
			if err != nil {
				return reports, err
			}
			sort.Strings(targets)
		} else {
			targets = []string{p}
		}
		for _, t := range targets {
			rs, err := file(t)
			if err != nil {
				return reports, fmt.Errorf("%s: %w", t, err)
			}
			reports = append(reports, rs...)
		}
	}
	return reports, nil
}

func file(path string) ([]Report, error) {
	if !strings.EqualFold(filepath.Ext(path), ".zip") {
		r := Log(dirSource(filepath.Dir(path)), filepath.Base(path))
		return []Report{r}, nil
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	src := &zipSource{path: path, files: make(map[string]*zip.File)}
	var logs []string
	for _, f := range zr.File {
		// Our archives hold plain file names only. An entry with a directory
		// or ".." is not one of ours: refuse the archive rather than skip it.
		if strings.Contains(f.Name, "..") || strings.ContainsAny(f.Name, `/\`) {
			return nil, fmt.Errorf("unexpected entry %q in archive", f.Name)
		}
		src.files[f.Name] = f
		if strings.HasSuffix(f.Name, ".log") {
			logs = append(logs, f.Name)
		}
	}
	sort.Strings(logs)
	if len(logs) == 0 {
		return nil, errors.New("archive contains no .log file")
	}
	var reports []Report
	for _, name := range logs {
		reports = append(reports, Log(src, name))
	}
	return reports, nil
}

// Log verifies one log file and its sidecars.
func Log(src source, name string) Report {
	r := Report{File: name, Source: src.desc()}

	var meta *chain.Meta
	start := chain.Hash{}
	if data, err := readAll(src, name+".meta"); err == nil {
		if meta, err = chain.ParseMeta(data); err != nil {
			r.add("meta", Fail, "%v", err)
		} else if meta.Verifiable() {
			if start, err = meta.Start(); err != nil {
				r.add("meta", Fail, "invalid prev_hash: %v", err)
				meta = nil
			}
		}
	}

	// One pass over the log: replay the chain and hash the whole file.
	rc, err := src.open(name)
	if err != nil {
		r.add("file", Fail, "%v", err)
		return r
	}
	digest := sha256.New()
	c, err := chain.Scan(io.TeeReader(rc, digest), start)
	rc.Close()
	if err != nil {
		r.add("file", Fail, "%v", err)
		return r
	}
	sum := digest.Sum(nil)

	switch {
	case meta == nil:
		r.add("chain", Warn, "no usable .meta file; %d records, chain from zero hash = %s", c.Count(), c.Sum())
	case !meta.Verifiable():
		r.add("chain", Warn, "meta was written by an older release; hash chain cannot be recomputed")
	case meta.HourHash == c.Sum().String() && meta.Records == c.Count():
		r.add("chain", OK, "%d records, hour_hash %s", c.Count(), meta.HourHash)
	default:
		r.add("chain", Fail, "file gives %d records / %s, meta says %d records / %s",
			c.Count(), c.Sum(), meta.Records, meta.HourHash)
	}

	checkToken := func(label string, data []byte) bool {
		ts, err := timestamp.ParseResponse(data)
		if err != nil {
			var perr error
			if ts, perr = timestamp.Parse(data); perr != nil {
				return false
			}
		}
		switch {
		case ts.HashAlgorithm != crypto.SHA256:
			r.add("timestamp", Fail, "%s uses %v, expected SHA-256", label, ts.HashAlgorithm)
		case !bytes.Equal(ts.HashedMessage, sum):
			r.add("timestamp", Fail, "%s does not match the file content (file was changed after signing)", label)
		default:
			sig := "signature verified"
			if len(ts.Certificates) == 0 {
				sig = "no certificate in token, signature not checked"
			} else if cn := ts.Certificates[0].Subject.CommonName; cn != "" {
				sig += " (" + cn + ")"
			}
			r.add("timestamp", OK, "%s signed at %s, %s", label, ts.Time.UTC().Format(time.RFC3339), sig)
		}
		return true
	}

	signed := false
	if data, err := readAll(src, name+".tsr"); err == nil {
		signed = true
		if !checkToken(".tsr", data) {
			r.add("timestamp", Fail, ".tsr is not a valid RFC 3161 response")
		}
	}
	if data, err := readAll(src, name+".zd"); err == nil {
		signed = true
		if !checkToken(".zd", data) {
			r.add("timestamp", Warn, "Zamane token (.zd) present; verify it with the Zamane client")
		}
	}
	if !signed {
		r.add("timestamp", Warn, "no .tsr or .zd file (not signed yet)")
	}
	return r
}

// Print writes reports in a human readable form.
func Print(w io.Writer, reports []Report) {
	for _, r := range reports {
		fmt.Fprintf(w, "%s  (%s)\n", r.File, r.Source)
		for _, c := range r.Checks {
			fmt.Fprintf(w, "  %-10s %-5s %s\n", c.Name, c.Status, c.Detail)
		}
	}
}
