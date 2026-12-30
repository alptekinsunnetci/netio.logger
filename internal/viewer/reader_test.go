// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package viewer

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

const sample = `time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets
2026-02-22 20:43:02,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16
2026-02-22 20:43:02,10.0.0.2,53,198.51.100.91,62102,UDP,109,1
2026-02-22 20:43:03,10.0.1.7,54332,1.1.1.1,53,UDP,61,1
2026-02-22 20:43:0
2026-02-22 20:43:04,198.51.100.53,53,10.0.0.1,58912,UDP,1088,1
`

// natSample mixes the current format with a line from an older version
// (no NAT columns), as happens when the program is upgraded mid-hour.
const natSample = `time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets,nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port
2026-02-22 20:43:02,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16
2026-02-22 20:43:03,192.168.1.10,51000,93.184.216.34,443,TCP,1500,3,203.0.113.5,40001,,
2026-02-22 20:43:03,93.184.216.34,443,203.0.113.5,40001,TCP,9000,7,,,192.168.1.10,51000
2026-02-22 20:43:04,192.168.1.11,51001,93.184.216.34,443,TCP,1500,3,203.0.113.5,40002,,
2026-02-22 20:43:05,2001:db8::10,50000,2a00:1450::5,443,TCP,800,4,,,,
2026-02-22 20:43:06,192.168.1.12,5000,8.8.8.8,53,UDP,80,1,203.0.113.6,,,
`

func mustFilter(t *testing.T, srcIP, srcPort, dstIP, dstPort string) Filter {
	t.Helper()
	return mustQuery(t, Query{SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort})
}

func mustQuery(t *testing.T, q Query) Filter {
	t.Helper()
	f, err := ParseFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReadPage(t *testing.T) {
	all := mustFilter(t, "", "", "", "")
	recs, total, err := ReadPage(strings.NewReader(sample), all, 0, 100)
	if err != nil || total != 4 || len(recs) != 4 {
		t.Fatalf("got %d/%d, %v (header and truncated line must be skipped)", len(recs), total, err)
	}
	if recs[0].SrcPort != 443 || recs[0].Bytes != 5908 || recs[0].Protocol != "TCP" {
		t.Fatalf("bad parse: %+v", recs[0])
	}

	recs, total, _ = ReadPage(strings.NewReader(sample), all, 2, 1)
	if total != 4 || len(recs) != 1 || recs[0].SrcIP != "10.0.1.7" {
		t.Fatalf("paging: %+v total=%d", recs, total)
	}
}

func TestFilters(t *testing.T) {
	cases := []struct {
		f    Filter
		want int
	}{
		{mustFilter(t, "10.0.0.1", "", "", ""), 1},
		{mustFilter(t, "10.0.0.0/24", "", "", ""), 2},
		{mustFilter(t, "10.0.0.0/16", "", "", ""), 3},
		{mustFilter(t, "", "", "", "53"), 1},
		{mustFilter(t, "", "53", "", ""), 2},
		{mustFilter(t, "", "", "10.0.0.1", "58912"), 1},
		{mustFilter(t, " 10.0.0.2 ", "53", "", ""), 1},
	}
	for i, c := range cases {
		_, total, _ := ReadPage(strings.NewReader(sample), c.f, 0, 10)
		if total != c.want {
			t.Errorf("case %d: total = %d, want %d", i, total, c.want)
		}
	}
	for _, bad := range []Query{
		{SrcIP: "10.0.0"}, {SrcPort: "70000"}, {DstIP: "x/24"}, {DstPort: "-1"},
		{NatIP: "203.0.113"}, {NatPort: "abc"},
	} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("ParseFilter(%+v) accepted invalid input", bad)
		}
	}
}

func TestNATColumns(t *testing.T) {
	recs, total, err := ReadPage(strings.NewReader(natSample), mustQuery(t, Query{}), 0, 100)
	if err != nil || total != 6 {
		t.Fatalf("total=%d err=%v", total, err)
	}
	if recs[0].NatSrcIP != "" || recs[0].NatSrcPort != nil {
		t.Errorf("legacy line has NAT fields: %+v", recs[0])
	}
	if r := recs[1]; r.NatSrcIP != "203.0.113.5" || r.NatSrcPort == nil || *r.NatSrcPort != 40001 || r.NatDstIP != "" {
		t.Errorf("source NAT: %+v", r)
	}
	if r := recs[2]; r.NatDstIP != "192.168.1.10" || r.NatDstPort == nil || *r.NatDstPort != 51000 {
		t.Errorf("destination NAT: %+v", r)
	}
	if r := recs[5]; r.NatSrcIP != "203.0.113.6" || r.NatSrcPort != nil {
		t.Errorf("NAT without port: %+v", r)
	}

	cases := []struct {
		q    Query
		want int
	}{
		{Query{NatIP: "203.0.113.5"}, 2},
		{Query{NatIP: "203.0.113.5", NatPort: "40001"}, 1},
		{Query{NatIP: "203.0.113.0/24"}, 3},
		{Query{NatPort: "51000"}, 1}, // the reply's translated destination
		{Query{NatIP: "203.0.113.6", NatPort: "5000"}, 0},
		{Query{NatIP: "203.0.113.5", SrcIP: "192.168.1.11"}, 1},
		{Query{SrcIP: "2001:db8::/32"}, 1},
	}
	for _, c := range cases {
		_, total, _ := ReadPage(strings.NewReader(natSample), mustQuery(t, c.q), 0, 10)
		if total != c.want {
			t.Errorf("%+v: total = %d, want %d", c.q, total, c.want)
		}
	}
}

func TestOpenFromZip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.zip")
	f, _ := os.Create(path)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("20.log")
	io.WriteString(w, sample)
	zw.Close()
	f.Close()

	rc, err := OpenFromZip(path, "20.log")
	if err != nil {
		t.Fatal(err)
	}
	_, total, err := ReadPage(rc, mustQuery(t, Query{}), 0, 10)
	rc.Close()
	if err != nil || total != 4 {
		t.Fatalf("total=%d err=%v", total, err)
	}
	if _, err := OpenFromZip(path, "21.log"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing entry: %v", err)
	}
	if _, err := OpenFromZip(path+"x", "20.log"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing archive: %v", err)
	}
}

func TestAnyEndpointAndProtocol(t *testing.T) {
	cases := []struct {
		q    Query
		want int
	}{
		{Query{IP: "203.0.113.5"}, 3}, // translated source twice, destination once
		{Query{IP: "203.0.113.5", Port: "40001"}, 2},
		{Query{IP: "192.168.1.10"}, 2}, // source, and the reply's translated destination
		{Query{Port: "443"}, 5},
		// IP and port must match the same endpoint.
		{Query{IP: "93.184.216.34", Port: "51000"}, 0},
		{Query{IP: "2001:db8::/32"}, 1},
		{Query{Proto: "udp"}, 1},
		{Query{Proto: "6"}, 5},
		{Query{Proto: "TCP", IP: "203.0.113.6"}, 0},
		{Query{Proto: "47"}, 0},
	}
	for _, c := range cases {
		_, total, _ := ReadPage(strings.NewReader(natSample), mustQuery(t, c.q), 0, 10)
		if total != c.want {
			t.Errorf("%+v: total = %d, want %d", c.q, total, c.want)
		}
	}
	for _, bad := range []Query{{Proto: "xyz"}, {Proto: "300"}, {IP: "1.2.3"}, {Port: "99999"}} {
		if _, err := ParseFilter(bad); err == nil {
			t.Errorf("ParseFilter(%+v) accepted invalid input", bad)
		}
	}
}

const windowSample = `time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets,nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port
2026-02-22 20:00:00,10.0.0.1,1000,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:10:00,10.0.0.1,1001,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:20:00,10.0.0.1,1002,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:21:59,10.0.0.1,1003,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:19:00,10.0.0.1,1004,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:30:00,10.0.0.1,1005,198.51.100.1,443,TCP,100,1,,,,
2026-02-22 20:15:00,10.0.0.1,1006,198.51.100.1,443,TCP,100,1,,,,
`

func TestTimeWindow(t *testing.T) {
	from := time.Date(2026, 2, 22, 20, 5, 0, 0, time.Local)
	to := time.Date(2026, 2, 22, 20, 20, 0, 0, time.Local)
	f := mustQuery(t, Query{})
	f.SetWindow(from, to)
	recs, total, err := ReadPage(strings.NewReader(windowSample), f, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	// 20:19:00 is written after 20:21:59 but still found; the scan stops at
	// 20:30:00, more than LateWrite past the window.
	var ports []uint16
	for _, r := range recs {
		ports = append(ports, r.SrcPort)
	}
	if total != 3 || fmt.Sprint(ports) != "[1001 1002 1004]" {
		t.Fatalf("total=%d ports=%v", total, ports)
	}

	f = mustQuery(t, Query{SrcPort: "1000"})
	f.SetWindow(time.Date(2026, 2, 22, 20, 0, 0, 0, time.Local), to)
	if _, total, _ := ReadPage(strings.NewReader(windowSample), f, 0, 10); total != 1 {
		t.Fatalf("inclusive start: total=%d", total)
	}
}

func TestParseTime(t *testing.T) {
	want := time.Date(2026, 12, 20, 14, 30, 5, 0, time.Local)
	for _, s := range []string{"2026-12-20T14:30:05", "2026-12-20 14:30:05", " 2026-12-20T14:30:05 "} {
		if got, err := ParseTime(s, time.Local); err != nil || !got.Equal(want) {
			t.Errorf("ParseTime(%q) = %v, %v", s, got, err)
		}
	}
	if got, err := ParseTime("2026-12-20T14:30", time.Local); err != nil || !got.Equal(want.Add(-5*time.Second)) {
		t.Errorf("without seconds: %v, %v", got, err)
	}
	for _, s := range []string{"", "2026-12-20", "20.12.2026 14:30", "2026-13-01T00:00"} {
		if _, err := ParseTime(s, time.Local); err == nil {
			t.Errorf("ParseTime(%q) accepted invalid input", s)
		}
	}
}

func TestCSVWriter(t *testing.T) {
	var b strings.Builder
	w, err := NewCSVWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	err = Scan(strings.NewReader(natSample), &Filter{SrcPort: -1, DstPort: -1, NatPort: -1, AnyPort: -1, Proto: "UDP"},
		func(_ *FlowRecord, row []string) bool { return w.Write(row) == nil })
	if err != nil {
		t.Fatal(err)
	}
	Scan(strings.NewReader(natSample), &Filter{SrcPort: 443, DstPort: -1, NatPort: -1, AnyPort: -1},
		func(_ *FlowRecord, row []string) bool { return w.Write(row) == nil })
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	want := models.CSVHeader + "\n" +
		"2026-02-22 20:43:06,192.168.1.12,5000,8.8.8.8,53,UDP,80,1,203.0.113.6,,,,,,,,\n" +
		"2026-02-22 20:43:02,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16,,,,,,,,,\n" + // padded legacy line
		"2026-02-22 20:43:03,93.184.216.34,443,203.0.113.5,40001,TCP,9000,7,,,192.168.1.10,51000,,,,,\n"
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	if w.Count() != 3 {
		t.Fatalf("count = %d", w.Count())
	}
}
