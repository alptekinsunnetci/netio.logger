// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package sysinfo

import "testing"

func TestDiskUsage(t *testing.T) {
	d, err := DiskUsage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if d.Total == 0 || d.Free > d.Total {
		t.Fatalf("implausible usage: %+v", d)
	}
	if _, err := DiskUsage(t.TempDir() + "/missing/dir"); err == nil {
		t.Fatal("missing path accepted")
	}
}
