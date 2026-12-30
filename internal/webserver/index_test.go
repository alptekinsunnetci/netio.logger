// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"net/http"
	"testing"

	"github.com/alptekinsunnetci/netio.logger/internal/index"
)

func TestIndexedSearch(t *testing.T) {
	h, cfg := testServer(t, "p")
	indexed := writeArchive(t, cfg, 3, map[string]string{"03.log": header +
		"2026-03-06 03:00:01,10.0.0.3,1000,198.51.100.3,53,UDP,100,1,,,,\n"})
	if err := index.BuildArchive(indexed, index.FlowColumns); err != nil {
		t.Fatal(err)
	}
	writeArchive(t, cfg, 4, map[string]string{"04.log": header + // no index: read in full
		"2026-03-06 04:00:01,10.0.0.4,1000,198.51.100.4,53,UDP,100,1,,,,\n"})

	var resp logsResponse
	// 15 days for a single address: allowed; the indexed hour without it is
	// skipped, the unindexed one and the log file are read.
	get(t, h, "/api/logs?from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&ip=10.0.0.1", &resp)
	if resp.Total != 1 || resp.FilesSkipped != 1 || resp.FilesRead != 2 {
		t.Fatalf("single address: %+v", resp)
	}
	get(t, h, "/api/logs?from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&src_ip=10.0.0.0/24", &resp)
	if resp.Total != 4 || resp.FilesSkipped != 0 || resp.FilesRead != 3 {
		t.Fatalf("/24 matches the indexed hour: %+v", resp)
	}
	get(t, h, "/api/logs?from=2026-03-06T00:00:00&to=2026-03-06T12:00:00&dst_ip=198.51.100.3&src_ip=10.0.0.1", &resp)
	if resp.Total != 0 || resp.FilesSkipped != 1 {
		t.Fatalf("every prefix must be in the index: %+v", resp)
	}
	for _, bad := range []string{
		"from=2026-02-20T00:00:00&to=2026-03-06T12:00:00",                  // no address
		"from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&ip=10.0.0.0/16",   // too wide
		"from=2026-01-20T00:00:00&to=2026-03-06T12:00:00&ip=10.0.0.1",      // over 31 days
		"from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&port=443",         // port only
		"from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&ip=2001:db8::/32", // too wide
	} {
		if c := get(t, h, "/api/logs?"+bad, nil).Code; c != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, c)
		}
	}
	get(t, h, "/api/logs?from=2026-02-20T00:00:00&to=2026-03-06T12:00:00&ip=2001:db8:1::/48", &resp)
}
