// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package chain implements the SHA-256 hash chain that protects the hourly
// log files, and the .meta sidecar file that records its result.
//
// Every data line of a log file (everything after the CSV header, without the
// trailing "\n") is chained as
//
//	h(0) = prev_hash   (last hash of the previous hour, all zeros at the very start)
//	h(n) = SHA256( h(n-1) || line(n) )
//
// The final h(n) is stored as hour_hash in <file>.meta. Because the chain is
// computed over the exact bytes on disk, anyone can recompute it from the log
// file alone; changing, removing or reordering a line changes hour_hash.
package chain

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

// Algorithm identifies the chain construction described in the package doc.
const Algorithm = "sha256-chain-v1"

// MetaVersion is the version of the .meta format written by this package.
// Files written by older releases have no version field.
const MetaVersion = 2

// Hash is a SHA-256 digest.
type Hash [sha256.Size]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// ParseHash parses a hex-encoded SHA-256 digest.
func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil {
		return h, fmt.Errorf("invalid hash %q: %w", s, err)
	}
	if len(b) != len(h) {
		return h, fmt.Errorf("invalid hash length %d", len(b))
	}
	copy(h[:], b)
	return h, nil
}

// Chain is a running hash chain. It is not safe for concurrent use.
type Chain struct {
	h   hash.Hash
	sum Hash
	n   int64
}

// New starts a chain at start (the previous file's final hash).
func New(start Hash) *Chain {
	return &Chain{h: sha256.New(), sum: start}
}

// Add chains one line. line must not contain the trailing newline.
func (c *Chain) Add(line []byte) {
	c.h.Reset()
	c.h.Write(c.sum[:])
	c.h.Write(line)
	c.h.Sum(c.sum[:0])
	c.n++
}

// Sum returns the current head of the chain.
func (c *Chain) Sum() Hash { return c.sum }

// Count returns the number of lines added.
func (c *Chain) Count() int64 { return c.n }

// Scan replays the chain over a log file read from r, starting at start.
// The first line is skipped if it is a CSV header, that is if it starts
// with "time," (data lines start with a date). A final line without a
// trailing newline is included.
func Scan(r io.Reader, start Hash) (*Chain, error) {
	c := New(start)
	br := bufio.NewReaderSize(r, 256*1024)
	header := []byte(models.HeaderPrefix)
	first := true
	var long []byte // accumulates lines longer than the read buffer
	for {
		chunk, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			long = append(long, chunk...)
			continue
		}
		line := chunk
		if len(long) > 0 {
			long = append(long, chunk...)
			line = long
		}
		if len(line) > 0 {
			line = bytes.TrimSuffix(line, []byte{'\n'})
			if !(first && bytes.HasPrefix(line, header)) {
				c.Add(line)
			}
			first = false
		}
		long = long[:0]
		if err == io.EOF {
			return c, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// ScanFile is Scan for a file on disk.
func ScanFile(path string, start Hash) (*Chain, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Scan(f, start)
}

// Meta is the content of the <file>.meta sidecar.
type Meta struct {
	Version   int    `json:"version,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	SystemID  string `json:"system_id"`
	File      string `json:"file,omitempty"`
	PrevHash  string `json:"prev_hash,omitempty"`
	HourHash  string `json:"hour_hash"`
	Records   int64  `json:"records"`
	Timestamp int64  `json:"timestamp"` // unix time the meta was written
}

// Verifiable reports whether the meta was written with the chain described
// in this package. Metas written by older releases are not.
func (m *Meta) Verifiable() bool {
	return m.Version >= MetaVersion && m.Algorithm == Algorithm
}

// ErrNotVerifiable is returned for metas written by older releases.
var ErrNotVerifiable = errors.New("meta was written by an older release and cannot be verified")

// Start returns the chain start (prev_hash) of a verifiable meta.
func (m *Meta) Start() (Hash, error) {
	if !m.Verifiable() {
		return Hash{}, ErrNotVerifiable
	}
	return ParseHash(m.PrevHash)
}

// ParseMeta decodes a .meta file.
func ParseMeta(data []byte) (*Meta, error) {
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("invalid meta: %w", err)
	}
	return &m, nil
}

// ReadMeta reads and decodes a .meta file.
func ReadMeta(path string) (*Meta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMeta(data)
}

// WriteMeta writes a .meta file atomically.
func WriteMeta(path string, m *Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// WriteFileAtomic writes data to a temporary file in the same directory,
// syncs it and renames it over path, so readers never see a partial file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}
