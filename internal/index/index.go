// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package index keeps, next to every archived hour, the sorted set of IP
// addresses that appear in it. A search for an address or a narrow prefix
// reads only the hours whose index contains a match, which makes searches
// over weeks practical.
//
// An index only ever lets a search skip a file; it never adds results. A
// missing, stale or damaged index is ignored and the file is read in full.
package index

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	_ "github.com/alptekinsunnetci/netio.logger/internal/zipcompat" // legacy zstd archives
)

// Ext is appended to the archive path to name its index.
const Ext = ".idx"

// File layout, big-endian:
//
//	magic        8 bytes  "NXIDX\x00\x00\x01"
//	source size  8 bytes  size of the archive the index was built from
//	n4           8 bytes  number of IPv4 addresses
//	n6           8 bytes  number of IPv6 addresses
//	n4 × 4 bytes          sorted IPv4 addresses
//	n6 × 16 bytes         sorted IPv6 addresses
//	CRC-32 (IEEE)         of everything before it, 4 bytes
var magic = [8]byte{'N', 'X', 'I', 'D', 'X', 0, 0, 1}

const headerSize = 32

// FlowColumns are the address columns of a flow log line: source,
// destination and the two translated endpoints.
var FlowColumns = []int{1, 3, 8, 10}

// ErrStale reports an index that was built from a different archive.
var ErrStale = errors.New("index does not belong to this archive")

// Path returns the index path of an archive.
func Path(archive string) string { return archive + Ext }

// Builder collects addresses.
type Builder struct {
	v4 map[uint32]struct{}
	v6 map[[16]byte]struct{}
}

// NewBuilder returns an empty builder.
func NewBuilder() *Builder {
	return &Builder{v4: make(map[uint32]struct{}), v6: make(map[[16]byte]struct{})}
}

// Add adds an address in text form; empty and invalid values are ignored.
func (b *Builder) Add(s string) {
	if s == "" {
		return
	}
	if a, err := netip.ParseAddr(s); err == nil {
		b.AddAddr(a)
	}
}

// AddAddr adds an address.
func (b *Builder) AddAddr(a netip.Addr) {
	a = a.Unmap()
	switch {
	case a.Is4():
		b.v4[binary.BigEndian.Uint32(a.AsSlice())] = struct{}{}
	case a.Is6():
		b.v6[a.WithZone("").As16()] = struct{}{}
	}
}

// Len returns the number of distinct addresses.
func (b *Builder) Len() int { return len(b.v4) + len(b.v6) }

// AddLog adds the given columns of every data line of a CSV log. The
// header line (it starts with "time,") yields no address.
func (b *Builder) AddLog(r io.Reader, cols []int) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	cr.LazyQuotes = true
	for {
		row, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				continue // the search skips such lines too
			}
			return err
		}
		for _, c := range cols {
			if c < len(row) {
				b.Add(row[c])
			}
		}
	}
}

// Encode returns the index file contents.
func (b *Builder) Encode(sourceSize int64) []byte {
	v4 := make([]uint32, 0, len(b.v4))
	for a := range b.v4 {
		v4 = append(v4, a)
	}
	slices.Sort(v4)
	v6 := make([][16]byte, 0, len(b.v6))
	for a := range b.v6 {
		v6 = append(v6, a)
	}
	slices.SortFunc(v6, func(x, y [16]byte) int { return bytes.Compare(x[:], y[:]) })

	out := make([]byte, 0, headerSize+4*len(v4)+16*len(v6)+4)
	out = append(out, magic[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(sourceSize))
	out = binary.BigEndian.AppendUint64(out, uint64(len(v4)))
	out = binary.BigEndian.AppendUint64(out, uint64(len(v6)))
	for _, a := range v4 {
		out = binary.BigEndian.AppendUint32(out, a)
	}
	for _, a := range v6 {
		out = append(out, a[:]...)
	}
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
}

// WriteFile writes the index atomically.
func (b *Builder) WriteFile(path string, sourceSize int64) error {
	return writeAtomic(path, b.Encode(sourceSize))
}

func writeAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Index is a loaded index.
type Index struct {
	v4, v6 []byte // sorted fixed-width addresses
}

// Load reads and checks the index of the archive at archivePath.
func Load(archivePath string) (*Index, error) {
	st, err := os.Stat(archivePath)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(Path(archivePath))
	if err != nil {
		return nil, err
	}
	return Decode(data, st.Size())
}

// Decode parses index file contents built from an archive of sourceSize
// bytes.
func Decode(data []byte, sourceSize int64) (*Index, error) {
	if len(data) < headerSize+4 || !bytes.Equal(data[:8], magic[:]) {
		return nil, errors.New("not an index file")
	}
	body, sum := data[:len(data)-4], binary.BigEndian.Uint32(data[len(data)-4:])
	if crc32.ChecksumIEEE(body) != sum {
		return nil, errors.New("index checksum mismatch")
	}
	if int64(binary.BigEndian.Uint64(data[8:])) != sourceSize {
		return nil, ErrStale
	}
	n4, n6 := binary.BigEndian.Uint64(data[16:]), binary.BigEndian.Uint64(data[24:])
	if n4 > uint64(len(body))/4 || n6 > uint64(len(body))/16 || uint64(len(body)) != headerSize+4*n4+16*n6 {
		return nil, errors.New("index size mismatch")
	}
	v4end := headerSize + 4*n4
	return &Index{v4: body[headerSize:v4end], v6: body[v4end:]}, nil
}

// Len returns the number of addresses in the index.
func (ix *Index) Len() int { return len(ix.v4)/4 + len(ix.v6)/16 }

// Contains reports whether an address in p appears in the indexed hour.
func (ix *Index) Contains(p netip.Prefix) bool {
	p = p.Masked()
	a := p.Addr()
	if a.Is4() {
		lo := binary.BigEndian.Uint32(a.AsSlice())
		hi := lo | uint32(uint64(1)<<(32-p.Bits())-1)
		n := len(ix.v4) / 4
		i := sort.Search(n, func(i int) bool { return binary.BigEndian.Uint32(ix.v4[4*i:]) >= lo })
		return i < n && binary.BigEndian.Uint32(ix.v4[4*i:]) <= hi
	}
	lo := a.As16()
	hi := lo
	for bit := p.Bits(); bit < 128; bit++ {
		hi[bit/8] |= 0x80 >> (bit % 8)
	}
	n := len(ix.v6) / 16
	i := sort.Search(n, func(i int) bool { return bytes.Compare(ix.v6[16*i:16*i+16], lo[:]) >= 0 })
	return i < n && bytes.Compare(ix.v6[16*i:16*i+16], hi[:]) <= 0
}

// ContainsAll reports whether every prefix has a match in the hour: a
// record can match a filter only if each of its address prefixes does.
func (ix *Index) ContainsAll(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if !ix.Contains(p) {
			return false
		}
	}
	return true
}

// BuildFile indexes a log file for the archive at archivePath.
func BuildFile(logPath, archivePath string, cols []int) error {
	st, err := os.Stat(archivePath)
	if err != nil {
		return err
	}
	f, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer f.Close()
	b := NewBuilder()
	if err := b.AddLog(f, cols); err != nil {
		return err
	}
	return b.WriteFile(Path(archivePath), st.Size())
}

// BuildArchive indexes the log inside an archive (its only .log entry).
func BuildArchive(archivePath string, cols []int) error {
	st, err := os.Stat(archivePath)
	if err != nil {
		return err
	}
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()
	b := NewBuilder()
	found := false
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".log") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = b.AddLog(rc, cols)
		rc.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("no log file in %s", archivePath)
	}
	return b.WriteFile(Path(archivePath), st.Size())
}

// Valid reports whether the archive has a usable index.
func Valid(archivePath string) bool {
	_, err := Load(archivePath)
	return err == nil
}

// headerMatches is a cheap check, used when walking the whole archive: the
// index exists and was built from an archive of this size. Load also checks
// the contents.
func headerMatches(archivePath string) bool {
	st, err := os.Stat(archivePath)
	if err != nil {
		return false
	}
	f, err := os.Open(Path(archivePath))
	if err != nil {
		return false
	}
	defer f.Close()
	var h [headerSize]byte
	if _, err := io.ReadFull(f, h[:]); err != nil {
		return false
	}
	return bytes.Equal(h[:8], magic[:]) && int64(binary.BigEndian.Uint64(h[8:])) == st.Size()
}

// BuildMissing indexes the archives below archiveDir (in its YYYY/MM/DD
// directories) that have no valid index, newest first. pause is waited
// between archives to keep the disk available for the collector. It returns
// the number of indexes built.
func BuildMissing(ctx context.Context, archiveDir string, cols []int, pause time.Duration) (int, error) {
	var todo []string
	years, err := os.ReadDir(archiveDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	for _, y := range years {
		if !y.IsDir() || !isDigits(y.Name(), 4) {
			continue // other trees below the archive directory, e.g. dhcp
		}
		err := filepath.WalkDir(filepath.Join(archiveDir, y.Name()), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !d.IsDir() && strings.HasSuffix(path, ".zip") && !headerMatches(path) {
				todo = append(todo, path)
			}
			return ctx.Err()
		})
		if err != nil {
			return 0, err
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(todo)))
	built := 0
	for _, path := range todo {
		if err := ctx.Err(); err != nil {
			return built, err
		}
		if err := BuildArchive(path, cols); err != nil {
			log.Printf("Warning: cannot index %s: %v", path, err)
			continue
		}
		built++
		if pause > 0 {
			select {
			case <-ctx.Done():
				return built, ctx.Err()
			case <-time.After(pause):
			}
		}
	}
	return built, nil
}

func isDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
