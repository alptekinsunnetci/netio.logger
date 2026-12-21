// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package viewer reads hourly log files for the web UI.
package viewer

import (
	"archive/zip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
)

// Query holds the raw filter values entered in the web UI.
type Query struct {
	SrcIP, SrcPort string
	DstIP, DstPort string
	NatIP, NatPort string // translated (post-NAT) endpoint, either direction
}

// Filter selects records. ParseFilter(Query{}) matches everything.
type Filter struct {
	Src, Dst, Nat             netip.Prefix // invalid prefix = any
	SrcPort, DstPort, NatPort int          // -1 = any
}

// ParseFilter parses a query. IP filters accept a single address or a CIDR
// prefix such as 10.0.0.0/24 or 2001:db8::/48.
func ParseFilter(q Query) (Filter, error) {
	f := Filter{SrcPort: -1, DstPort: -1, NatPort: -1}
	var err error
	if f.Src, err = parsePrefix(q.SrcIP); err != nil {
		return f, fmt.Errorf("geçersiz kaynak IP: %w", err)
	}
	if f.Dst, err = parsePrefix(q.DstIP); err != nil {
		return f, fmt.Errorf("geçersiz hedef IP: %w", err)
	}
	if f.Nat, err = parsePrefix(q.NatIP); err != nil {
		return f, fmt.Errorf("geçersiz NAT IP: %w", err)
	}
	if f.SrcPort, err = parsePort(q.SrcPort); err != nil {
		return f, fmt.Errorf("geçersiz kaynak port: %w", err)
	}
	if f.DstPort, err = parsePort(q.DstPort); err != nil {
		return f, fmt.Errorf("geçersiz hedef port: %w", err)
	}
	if f.NatPort, err = parsePort(q.NatPort); err != nil {
		return f, fmt.Errorf("geçersiz NAT port: %w", err)
	}
	return f, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return -1, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
		return -1, errors.New("0-65535 arası olmalı")
	}
	return p, nil
}

func (f *Filter) active() bool {
	return f.Src.IsValid() || f.Dst.IsValid() || f.Nat.IsValid() ||
		f.SrcPort >= 0 || f.DstPort >= 0 || f.NatPort >= 0
}

func (f *Filter) natActive() bool { return f.Nat.IsValid() || f.NatPort >= 0 }

func matchIP(p netip.Prefix, s string) bool {
	if !p.IsValid() {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && p.Contains(a.Unmap())
}

func matchPort(want int, got *uint16) bool {
	return want < 0 || (got != nil && int(*got) == want)
}

// matchNat reports whether either translated endpoint of the record matches
// the NAT filter.
func (f *Filter) matchNat(r *FlowRecord) bool {
	return (r.NatSrcIP != "" && matchIP(f.Nat, r.NatSrcIP) && matchPort(f.NatPort, r.NatSrcPort)) ||
		(r.NatDstIP != "" && matchIP(f.Nat, r.NatDstIP) && matchPort(f.NatPort, r.NatDstPort))
}

func (f *Filter) match(r *FlowRecord) bool {
	return (f.SrcPort < 0 || int(r.SrcPort) == f.SrcPort) &&
		(f.DstPort < 0 || int(r.DstPort) == f.DstPort) &&
		matchIP(f.Src, r.SrcIP) &&
		matchIP(f.Dst, r.DstIP) &&
		(!f.natActive() || f.matchNat(r))
}

// parseRow parses a log line. Columns 8-11 (the NAT endpoints) are missing
// in files written by older versions.
func parseRow(row []string) (FlowRecord, bool) {
	if len(row) < 8 {
		return FlowRecord{}, false
	}
	sp, err1 := strconv.ParseUint(row[2], 10, 16)
	dp, err2 := strconv.ParseUint(row[4], 10, 16)
	by, err3 := strconv.ParseUint(row[6], 10, 64)
	pk, err4 := strconv.ParseUint(row[7], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return FlowRecord{}, false
	}
	rec := FlowRecord{
		Time:     row[0],
		SrcIP:    row[1],
		SrcPort:  uint16(sp),
		DstIP:    row[3],
		DstPort:  uint16(dp),
		Protocol: row[5],
		Bytes:    by,
		Packets:  pk,
	}
	if len(row) >= 12 {
		rec.NatSrcIP, rec.NatSrcPort = parseEndpoint(row[8], row[9])
		rec.NatDstIP, rec.NatDstPort = parseEndpoint(row[10], row[11])
	}
	return rec, true
}

func parseEndpoint(ip, port string) (string, *uint16) {
	if ip == "" {
		return "", nil
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return ip, nil
	}
	v := uint16(p)
	return ip, &v
}

// ReadPage streams a log file, applies the filter and returns the matching
// records in [offset, offset+limit) together with the total number of
// matches. Only one page is kept in memory.
func ReadPage(r io.Reader, f Filter, offset, limit int) ([]FlowRecord, int, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	cr.LazyQuotes = true

	page := make([]FlowRecord, 0, min(limit, 1024))
	total := 0
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				continue // a malformed line, e.g. truncated by a crash
			}
			return nil, 0, err
		}
		rec, ok := parseRow(row)
		if !ok { // header or malformed line
			continue
		}
		if f.active() && !f.match(&rec) {
			continue
		}
		if total >= offset && len(page) < limit {
			page = append(page, rec)
		}
		total++
	}
	return page, total, nil
}

// OpenFromZip opens the entry name inside a ZIP archive. Closing the returned
// reader also closes the archive.
func OpenFromZip(zipPath, name string) (io.ReadCloser, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				zr.Close()
				return nil, err
			}
			return &zipEntry{ReadCloser: rc, zr: zr}, nil
		}
	}
	zr.Close()
	return nil, fmt.Errorf("%s not found in %s: %w", name, zipPath, fs.ErrNotExist)
}

type zipEntry struct {
	io.ReadCloser
	zr *zip.ReadCloser
}

func (z *zipEntry) Close() error {
	err := z.ReadCloser.Close()
	if cerr := z.zr.Close(); err == nil {
		err = cerr
	}
	return err
}
