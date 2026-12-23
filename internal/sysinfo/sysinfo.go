// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package sysinfo reports disk usage for the status page.
package sysinfo

// Disk is the capacity of the file system holding a path, in bytes.
type Disk struct {
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"` // available to unprivileged users
}

// DiskUsage returns the capacity of the file system that holds path.
func DiskUsage(path string) (Disk, error) { return diskUsage(path) }
