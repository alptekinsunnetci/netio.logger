// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"archive/zip"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleLog = "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets,nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port\n" +
	"2026-05-01 10:00:00,192.168.1.10,51000,198.51.100.7,443,TCP,1500,3,203.0.113.5,40001,,\n" +
	"2026-05-01 10:00:01,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,,,alloc,1024,1535\n" +
	"2026-05-01 10:00:02,2001:db8:1::10,50000,2001:db8:ffff::1,443,TCP,800,4,,,,\n" +
	"2026-05-01 10:00:03,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16\n" +
	"\"broken,line,192.0.2.99\n"

func build(t *testing.T) *Index {
	t.Helper()
	b := NewBuilder()
	if err := b.AddLog(strings.NewReader(sampleLog), FlowColumns); err != nil {
		t.Fatal(err)
	}
	ix, err := Decode(b.Encode(1234), 1234)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestContains(t *testing.T) {
	ix := build(t)
	if n := ix.Len(); n != 9 {
		t.Errorf("len = %d, want 9", n)
	}
	for p, want := range map[string]bool{
		"192.168.1.10/32":    true,
		"192.168.1.11/32":    false,
		"192.168.1.0/24":     true,
		"203.0.113.10/32":    true, // NAT source
		"100.64.0.0/10":      true,
		"198.51.100.46/32":   false,
		"198.51.100.44/31":   true,
		"0.0.0.0/0":          true,
		"172.16.0.0/12":      false,
		"255.255.255.255/32": false,
		"2001:db8:1::10/128": true,
		"2001:db8:1::11/128": false,
		"2001:db8::/32":      true,
		"2001:db8:ffff::/48": true,
		"2001:db8:fffe::/48": false,
		"2001:db9::/32":      false,
		"::/0":               true,
		"ffff:ffff::/32":     false,
		"src_ip/32":          false, // header words are not addresses
	} {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			continue
		}
		if got := ix.Contains(pfx); got != want {
			t.Errorf("Contains(%s) = %v, want %v", p, got, want)
		}
	}
	if !ix.ContainsAll([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("198.51.100.45/32")}) ||
		ix.ContainsAll([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("10.0.0.2/32")}) {
		t.Error("ContainsAll")
	}
}

func TestDecodeRejectsDamage(t *testing.T) {
	b := NewBuilder()
	b.Add("192.0.2.1")
	data := b.Encode(100)
	if _, err := Decode(data, 101); err != ErrStale {
		t.Errorf("stale: %v", err)
	}
	bad := append([]byte(nil), data...)
	bad[headerSize] ^= 1
	if _, err := Decode(bad, 100); err == nil {
		t.Error("bit flip accepted")
	}
	if _, err := Decode(data[:len(data)-1], 100); err == nil {
		t.Error("truncated index accepted")
	}
	if _, err := Decode([]byte("not an index at all, really not one"), 100); err == nil {
		t.Error("garbage accepted")
	}
}

func writeArchive(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("10.log")
	w.Write([]byte(content))
	m, _ := zw.Create("10.log.meta")
	m.Write([]byte("{}"))
	zw.Close()
	f.Close()
}

func TestBuildArchiveAndMissing(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "2026", "05", "01", "sys_2026050110.zip")
	b := filepath.Join(dir, "2026", "05", "02", "sys_2026050210.zip")
	other := filepath.Join(dir, "dhcp", "2026", "05", "01", "sys_2026050110.zip")
	writeArchive(t, a, sampleLog)
	writeArchive(t, b, sampleLog)
	writeArchive(t, other, sampleLog)
	if err := BuildArchive(a, FlowColumns); err != nil {
		t.Fatal(err)
	}
	ix, err := Load(a)
	if err != nil || !ix.Contains(netip.MustParsePrefix("203.0.113.5/32")) {
		t.Fatalf("load: %v", err)
	}
	n, err := BuildMissing(context.Background(), dir, FlowColumns, 0)
	if err != nil || n != 1 || !Valid(b) {
		t.Fatalf("BuildMissing = %d, %v", n, err)
	}
	if Valid(other) {
		t.Error("indexed a tree that is not a YYYY directory")
	}
	// An archive that changed after indexing (it never should) is stale.
	writeArchive(t, a, sampleLog+"2026-05-01 10:00:09,10.9.9.9,1,198.51.100.9,2,TCP,1,1\n")
	if Valid(a) {
		t.Error("stale index accepted")
	}
	if n, _ := BuildMissing(context.Background(), dir, FlowColumns, 0); n != 1 || !Valid(a) {
		t.Errorf("stale index not rebuilt: %d", n)
	}
}
