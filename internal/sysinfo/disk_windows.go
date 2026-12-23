// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package sysinfo

import "golang.org/x/sys/windows"

func diskUsage(path string) (Disk, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Disk{}, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return Disk{}, err
	}
	return Disk{Total: total, Free: free}, nil
}
