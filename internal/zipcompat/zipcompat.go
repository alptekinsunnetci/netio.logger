// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package zipcompat lets archive/zip read the Zstandard-compressed archives
// that releases before the open-source one wrote (ZIP method 93). Import it
// for its side effect in every package that opens archives.
package zipcompat

import (
	"archive/zip"

	"github.com/klauspost/compress/zstd"
)

func init() {
	zip.RegisterDecompressor(zstd.ZipMethodWinZip, zstd.ZipDecompressor())
	zip.RegisterDecompressor(zstd.ZipMethodPKWare, zstd.ZipDecompressor())
}
