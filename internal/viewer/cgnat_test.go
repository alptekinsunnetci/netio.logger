// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package viewer

import (
	"strings"
	"testing"

	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

// cgnatSample mixes the three log formats, as a file that was resumed after
// an upgrade does.
const cgnatSample = models.NATCSVHeader + "\n" +
	"2026-05-01 10:00:00,192.168.1.10,51000,93.184.216.34,443,TCP,1500,3,203.0.113.5,40001,,\n" +
	"2026-05-01 10:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,2026-05-01 09:59:59.120,,alloc,1024,1535\n" +
	"2026-05-01 10:00:02,100.64.1.10,40000,198.51.100.7,443,TCP,900,4,203.0.113.10,1100,,,2026-05-01 09:59:58.000,2026-05-01 10:00:01.500,,,\n" +
	"2026-05-01 10:00:03,100.64.1.11,0,,,0,0,0,203.0.113.10,,,,,2026-05-01 10:00:02.000,dealloc,1536,2047\n" +
	"2026-05-01 10:00:04,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16\n"

func scanAll(t *testing.T, q Query) []FlowRecord {
	t.Helper()
	f, err := ParseFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	var out []FlowRecord
	if err := Scan(strings.NewReader(cgnatSample), &f, func(rec *FlowRecord, _ []string) bool {
		out = append(out, *rec)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParseNewColumns(t *testing.T) {
	recs := scanAll(t, Query{})
	if len(recs) != 5 {
		t.Fatalf("got %d records", len(recs))
	}
	alloc := recs[1]
	lo, hi, ok := alloc.NatPortRange()
	if alloc.DstIP != "" || alloc.DstPort != 0 || alloc.NatEvent != "alloc" || !ok || lo != 1024 || hi != 1535 ||
		alloc.FlowStart != "2026-05-01 09:59:59.120" || alloc.FlowEnd != "" || alloc.NatSrcIP != "203.0.113.10" {
		t.Errorf("alloc: %+v", alloc)
	}
	flow := recs[2]
	if flow.FlowEnd != "2026-05-01 10:00:01.500" || flow.NatEvent != "" || flow.NatPortStart != nil ||
		flow.NatSrcPort == nil || *flow.NatSrcPort != 1100 {
		t.Errorf("flow: %+v", flow)
	}
	if recs[0].FlowStart != "" || recs[0].NatEvent != "" || recs[4].NatSrcIP != "" {
		t.Errorf("older formats: %+v %+v", recs[0], recs[4])
	}
}

func TestNatPortMatchesPortBlock(t *testing.T) {
	times := func(recs []FlowRecord) string {
		var s []string
		for _, r := range recs {
			s = append(s, r.Time[len(r.Time)-2:])
		}
		return strings.Join(s, " ")
	}
	cases := []struct {
		q    Query
		want string
	}{
		// Port 1100 of 203.0.113.10: the allocated block 1024-1535 and the
		// flow translated to exactly that port.
		{Query{NatIP: "203.0.113.10", NatPort: "1100"}, "01 02"},
		{Query{NatIP: "203.0.113.10", NatPort: "1536"}, "03"},
		{Query{NatIP: "203.0.113.10", NatPort: "3000"}, ""},
		{Query{IP: "203.0.113.10", Port: "1535"}, "01"},
		{Query{Event: "alloc"}, "01"},
		{Query{Event: "DEALLOC"}, "03"},
		{Query{NatIP: "203.0.113.10", Event: "dealloc"}, "03"},
		// Records without a destination match no destination filter.
		{Query{DstPort: "0"}, ""},
		{Query{DstIP: "0.0.0.0/0"}, "00 02 04"},
	}
	for _, c := range cases {
		if got := times(scanAll(t, c.q)); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.q, got, c.want)
		}
	}
	if _, err := ParseFilter(Query{Event: "alloc; drop"}); err == nil {
		t.Error("invalid event accepted")
	}
	if f, err := ParseFilter(Query{Event: "nat:99"}); err != nil || f.Event != "nat:99" {
		t.Errorf("nat:99: %v %q", err, f.Event)
	}
}

func TestCSVWriterPadsToCurrentFormat(t *testing.T) {
	var b strings.Builder
	w, err := NewCSVWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ParseFilter(Query{})
	Scan(strings.NewReader(cgnatSample), &f, func(_ *FlowRecord, row []string) bool { return w.Write(row) == nil })
	w.Flush()
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if lines[0] != models.CSVHeader || len(lines) != 6 {
		t.Fatalf("got:\n%s", b.String())
	}
	for _, l := range lines[1:] {
		if n := strings.Count(l, ",") + 1; n != models.Columns {
			t.Errorf("%d columns: %s", n, l)
		}
	}
}
