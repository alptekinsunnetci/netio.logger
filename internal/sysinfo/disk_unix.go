// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sysinfo

import "golang.org/x/sys/unix"

func diskUsage(path string) (Disk, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return Disk{}, err
	}
	bs := uint64(st.Bsize)
	return Disk{Total: uint64(st.Blocks) * bs, Free: uint64(st.Bavail) * bs}, nil
}
