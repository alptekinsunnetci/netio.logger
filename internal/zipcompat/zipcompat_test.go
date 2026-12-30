// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package zipcompat

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestReadsZstdEntries(t *testing.T) {
	want := strings.Repeat("2026-02-22 12:00:00,192.0.2.1,198.51.100.2\n", 200)
	for _, method := range []uint16{zstd.ZipMethodWinZip, zstd.ZipMethodPKWare} {
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		w.RegisterCompressor(method, zstd.ZipCompressor())
		f, err := w.CreateHeader(&zip.FileHeader{Name: "12.log", Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, want); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		rc, err := r.File[0].Open()
		if err != nil {
			t.Fatalf("method %d: %v", method, err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || string(got) != want {
			t.Fatalf("method %d: read %d bytes, err %v", method, len(got), err)
		}
	}
}
