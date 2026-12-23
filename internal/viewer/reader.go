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
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

// LateWrite bounds how long after its timestamp a record can be written.
// Records are timestamped when the packet arrives and filed in the hour in
// which they are written, so a record of 14:59:59 can be in the file of
// 15:00; and files are in write order, which can differ slightly from
// timestamp order between decoder workers.
const LateWrite = 2 * time.Minute

// Query holds the raw filter values entered in the web UI.
type Query struct {
	SrcIP, SrcPort string
	DstIP, DstPort string
	NatIP, NatPort string // translated (post-NAT) endpoint, either direction
	IP, Port       string // any endpoint: source, destination or NAT
	Proto          string // TCP, UDP, ICMP, ICMPv6 or a protocol number
}

// Filter selects records. ParseFilter(Query{}) matches everything.
type Filter struct {
	Src, Dst, Nat, Any                 netip.Prefix // invalid prefix = any
	SrcPort, DstPort, NatPort, AnyPort int          // -1 = any
	Proto                              string       // as written in the log; "" = any

	// From and To limit the record time, both inclusive, in
	// models.TimeLayout; "" leaves that side open. Set them with SetWindow.
	From, To  string
	stopAfter string
}

// ParseFilter parses a query. IP filters accept a single address or a CIDR
// prefix such as 10.0.0.0/24 or 2001:db8::/48.
func ParseFilter(q Query) (Filter, error) {
	f := Filter{SrcPort: -1, DstPort: -1, NatPort: -1, AnyPort: -1}
	var err error
	ips := []struct {
		dst   *netip.Prefix
		value string
		name  string
	}{
		{&f.Src, q.SrcIP, "kaynak IP"}, {&f.Dst, q.DstIP, "hedef IP"},
		{&f.Nat, q.NatIP, "NAT IP"}, {&f.Any, q.IP, "IP"},
	}
	for _, p := range ips {
		if *p.dst, err = parsePrefix(p.value); err != nil {
			return f, fmt.Errorf("geçersiz %s: %w", p.name, err)
		}
	}
	ports := []struct {
		dst   *int
		value string
		name  string
	}{
		{&f.SrcPort, q.SrcPort, "kaynak port"}, {&f.DstPort, q.DstPort, "hedef port"},
		{&f.NatPort, q.NatPort, "NAT port"}, {&f.AnyPort, q.Port, "port"},
	}
	for _, p := range ports {
		if *p.dst, err = parsePort(p.value); err != nil {
			return f, fmt.Errorf("geçersiz %s: %w", p.name, err)
		}
	}
	if f.Proto, err = parseProto(q.Proto); err != nil {
		return f, fmt.Errorf("geçersiz protokol: %w", err)
	}
	return f, nil
}

// SetWindow limits the filter to records timestamped in [from, to].
func (f *Filter) SetWindow(from, to time.Time) {
	f.From = from.Format(models.TimeLayout)
	f.To = to.Format(models.TimeLayout)
	f.stopAfter = to.Add(LateWrite).Format(models.TimeLayout)
}

// ParseTime parses a time entered in the UI: 2006-01-02T15:04:05, with a
// space instead of the T, or without seconds.
func ParseTime(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("YYYY-AA-GGTSS:DD:ss biçiminde olmalı")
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

// parseProto returns the protocol as the writer spells it.
func parseProto(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch strings.ToUpper(s) {
	case "":
		return "", nil
	case "TCP", "6":
		return "TCP", nil
	case "UDP", "17":
		return "UDP", nil
	case "ICMP", "1":
		return "ICMP", nil
	case "ICMPV6", "IPV6-ICMP", "58":
		return "ICMPv6", nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return "", errors.New("TCP, UDP, ICMP, ICMPv6 veya 0-255 arası bir sayı olmalı")
	}
	return strconv.Itoa(n), nil
}

func (f *Filter) active() bool {
	return f.Src.IsValid() || f.Dst.IsValid() || f.Nat.IsValid() || f.Any.IsValid() ||
		f.SrcPort >= 0 || f.DstPort >= 0 || f.NatPort >= 0 || f.AnyPort >= 0 || f.Proto != ""
}

func (f *Filter) natActive() bool { return f.Nat.IsValid() || f.NatPort >= 0 }
func (f *Filter) anyActive() bool { return f.Any.IsValid() || f.AnyPort >= 0 }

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

// matchAny reports whether one endpoint of the record (source, destination
// or a translated one) matches the IP and port filter. IP and port have to
// match the same endpoint.
func (f *Filter) matchAny(r *FlowRecord) bool {
	sp, dp := r.SrcPort, r.DstPort
	return (matchIP(f.Any, r.SrcIP) && matchPort(f.AnyPort, &sp)) ||
		(matchIP(f.Any, r.DstIP) && matchPort(f.AnyPort, &dp)) ||
		(r.NatSrcIP != "" && matchIP(f.Any, r.NatSrcIP) && matchPort(f.AnyPort, r.NatSrcPort)) ||
		(r.NatDstIP != "" && matchIP(f.Any, r.NatDstIP) && matchPort(f.AnyPort, r.NatDstPort))
}

func (f *Filter) match(r *FlowRecord) bool {
	return (f.SrcPort < 0 || int(r.SrcPort) == f.SrcPort) &&
		(f.DstPort < 0 || int(r.DstPort) == f.DstPort) &&
		(f.Proto == "" || r.Protocol == f.Proto) &&
		matchIP(f.Src, r.SrcIP) &&
		matchIP(f.Dst, r.DstIP) &&
		(!f.natActive() || f.matchNat(r)) &&
		(!f.anyActive() || f.matchAny(r))
}

// parseRow parses a log line. Columns 8-11 (the NAT endpoints) are missing
// in files written by older versions.
func parseRow(row []string) (FlowRecord, bool) {
	if len(row) < 8 || len(row[0]) != len(models.TimeLayout) {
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

// Scan streams a log file and calls fn for every record that matches f,
// with the parsed record and its raw columns (both valid only during the
// call). fn returns false to stop. The header and malformed lines, e.g. one
// truncated by a crash, are skipped. With an upper time bound the scan ends
// at the first record more than LateWrite past it.
func Scan(r io.Reader, f *Filter, fn func(rec *FlowRecord, row []string) bool) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	cr.LazyQuotes = true

	filtered := f.active()
	for {
		row, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				continue
			}
			return err
		}
		rec, ok := parseRow(row)
		if !ok {
			continue
		}
		if f.To != "" && rec.Time > f.To {
			if f.stopAfter != "" && rec.Time > f.stopAfter {
				return nil
			}
			continue
		}
		if f.From != "" && rec.Time < f.From {
			continue
		}
		if filtered && !f.match(&rec) {
			continue
		}
		if !fn(&rec, row) {
			return nil
		}
	}
}

// Page collects the matches in [Offset, Offset+Limit) and counts all of
// them, across any number of files.
type Page struct {
	Offset, Limit int
	Records       []FlowRecord
	Total         int
}

// Add counts a match and keeps it if it falls on the page.
func (p *Page) Add(rec *FlowRecord) bool {
	if p.Total >= p.Offset && len(p.Records) < p.Limit {
		p.Records = append(p.Records, *rec)
	}
	p.Total++
	return true
}

// ReadPage streams one log file, applies the filter and returns the matching
// records in [offset, offset+limit) together with the total number of
// matches. Only one page is kept in memory.
func ReadPage(r io.Reader, f Filter, offset, limit int) ([]FlowRecord, int, error) {
	p := Page{Offset: offset, Limit: limit, Records: make([]FlowRecord, 0, min(limit, 1024))}
	err := Scan(r, &f, func(rec *FlowRecord, _ []string) bool { return p.Add(rec) })
	if err != nil {
		return nil, 0, err
	}
	return p.Records, p.Total, nil
}

// CSVWriter writes records in the current log format, with header. Lines
// from older files, which have no NAT columns, are padded.
type CSVWriter struct {
	w    *csv.Writer
	cols []string
	n    int
}

// NewCSVWriter writes the header and returns the writer.
func NewCSVWriter(w io.Writer) (*CSVWriter, error) {
	header := strings.Split(models.CSVHeader, ",")
	cw := &CSVWriter{w: csv.NewWriter(w), cols: make([]string, len(header))}
	return cw, cw.w.Write(header)
}

// Write writes one raw log row.
func (c *CSVWriter) Write(row []string) error {
	out := row
	if len(row) < len(c.cols) {
		n := copy(c.cols, row)
		clear(c.cols[n:])
		out = c.cols
	}
	c.n++
	return c.w.Write(out)
}

// Count returns the number of rows written, without the header.
func (c *CSVWriter) Count() int { return c.n }

// Flush writes buffered data.
func (c *CSVWriter) Flush() error {
	c.w.Flush()
	return c.w.Error()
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
