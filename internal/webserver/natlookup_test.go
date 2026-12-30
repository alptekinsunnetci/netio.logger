// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"net/http"
	"testing"
)

type natLookupResponse struct {
	Verdict    natVerdict     `json:"verdict"`
	Candidates []natCandidate `json:"candidates"`
	Evidence   []natEvidence  `json:"evidence"`
	Matches    int            `json:"matches"`
	FilesRead  int            `json:"files_read"`
}

func natEnv(t *testing.T) http.Handler {
	t.Helper()
	h, cfg := testServer(t, "p")
	// Port blocks of 203.0.113.10: 1024-1535 held by .10 from 09:00 to
	// 11:00, then by .11; 2048-2559 given to .12 at 09:30 and to .13 at
	// 10:30 without a release in between.
	writeLog(t, cfg, "2026/03/06/09.log", header+
		"2026-03-06 09:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,2026-03-06 09:00:00.000,,alloc,1024,1535\n"+
		"2026-03-06 09:30:01,100.64.1.12,0,,,0,0,0,203.0.113.10,,,,2026-03-06 09:30:00.000,,alloc,2048,2559\n")
	writeLog(t, cfg, "2026/03/06/10.log", header+
		// Sessions of 203.0.113.20:5000 with device times, and one without.
		"2026-03-06 10:05:01,100.64.2.20,40000,198.51.100.7,443,TCP,900,4,203.0.113.20,5000,,,2026-03-06 10:00:00.000,2026-03-06 10:05:00.000,,,\n"+
		"2026-03-06 10:30:01,100.64.1.13,0,,,0,0,0,203.0.113.10,,,,2026-03-06 10:30:00.000,,alloc,2048,2559\n"+
		"2026-03-06 10:40:00,100.64.2.21,41000,198.51.100.8,443,TCP,500,2,203.0.113.20,5001,,\n"+
		"2026-03-06 10:50:00,100.64.2.22,42000,198.51.100.9,443,TCP,500,2,203.0.113.30,6000,,,2026-03-06 10:49:00.000,2026-03-06 10:51:00.000,,,\n"+
		"2026-03-06 10:50:00,100.64.2.23,43000,198.51.100.9,443,TCP,500,2,203.0.113.30,6000,,,2026-03-06 10:48:00.000,2026-03-06 10:52:00.000,,,\n")
	writeLog(t, cfg, "2026/03/06/11.log", header+
		"2026-03-06 11:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,,2026-03-06 11:00:00.000,dealloc,1024,1535\n"+
		"2026-03-06 11:05:01,100.64.1.11,0,,,0,0,0,203.0.113.10,,,,2026-03-06 11:05:00.000,,alloc,1024,1535\n")
	return h
}

func TestNatLookup(t *testing.T) {
	h := natEnv(t)
	cases := []struct {
		query, status, inside string
	}{
		{"ip=203.0.113.10&port=1100&time=2026-03-06T10:00:00", "found", "100.64.1.10"},
		{"ip=203.0.113.10&port=1100&time=2026-03-06T11:10:00", "found", "100.64.1.11"},
		{"ip=203.0.113.10&port=1100&time=2026-03-06T11:02:00", "none", ""}, // released, not reallocated yet
		{"ip=203.0.113.10&port=2100&time=2026-03-06T10:00:00", "found", "100.64.1.12"},
		{"ip=203.0.113.10&port=2100&time=2026-03-06T10:45:00", "found", "100.64.1.13"},
		{"ip=203.0.113.20&port=5000&time=2026-03-06T10:02:30", "found", "100.64.2.20"},
		{"ip=203.0.113.20&port=5001&time=2026-03-06T10:39:00", "possible", "100.64.2.21"}, // no device times
		{"ip=203.0.113.20&port=5000&time=2026-03-06T10:30:00", "none", ""},
		{"ip=203.0.113.30&port=6000&time=2026-03-06T10:50:00", "conflict", ""},
		{"ip=203.0.113.99&time=2026-03-06T10:00:00", "none", ""},
	}
	for _, c := range cases {
		var resp natLookupResponse
		get(t, h, "/api/nat-lookup?"+c.query, &resp)
		if resp.Verdict.Status != c.status || resp.Verdict.InsideIP != c.inside {
			t.Errorf("%s: got %+v", c.query, resp.Verdict)
		}
	}

	var resp natLookupResponse
	get(t, h, "/api/nat-lookup?ip=203.0.113.10&port=1100&time=2026-03-06T10:30:00", &resp)
	// The alloc/dealloc pair of .10 is one observation, the later alloc of .11
	// another.
	if resp.Matches != 2 || len(resp.Evidence) != 2 || !resp.Evidence[0].Covers ||
		resp.Evidence[0].Start != "2026-03-06 09:00:00.000" || resp.Evidence[0].End != "2026-03-06 11:00:00.000" ||
		len(resp.Candidates) != 2 || resp.Candidates[0].ActiveBlock != "1024-1535" {
		t.Errorf("evidence: %+v", resp)
	}
	// Without a port every holder of the address is a candidate.
	get(t, h, "/api/nat-lookup?ip=203.0.113.10&time=2026-03-06T10:45:00", &resp)
	if resp.Verdict.Status != "conflict" || len(resp.Candidates) != 4 {
		t.Errorf("no port: %+v", resp)
	}
	// A short lookback does not see the allocation; the release after the
	// time shows that the block was held.
	get(t, h, "/api/nat-lookup?ip=203.0.113.10&port=1100&time=2026-03-06T10:45:00&lookback=30m", &resp)
	if resp.Verdict.Status != "found" || resp.Candidates[0].InsideIP != "100.64.1.10" {
		t.Errorf("block released after the window start counts as held: %+v", resp.Verdict)
	}

	for _, bad := range []string{
		"ip=x&time=2026-03-06T10:00:00",
		"ip=203.0.113.10&port=0&time=2026-03-06T10:00:00",
		"ip=203.0.113.10&time=yesterday",
		"ip=203.0.113.10&time=2026-03-06T10:00:00&lookback=720h",
		"ip=203.0.113.10&time=2026-03-06T10:00:00&tolerance=900",
	} {
		if c := get(t, h, "/api/nat-lookup?"+bad, nil).Code; c != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, c)
		}
	}
}
