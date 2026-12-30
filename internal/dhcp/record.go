// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package dhcp receives DHCP server logs over syslog, extracts the leases
// (which device, by MAC address and host name, held which address when) and
// defines the CSV format they are kept in. With CGNAT or any NAT, the flow
// logs answer which inside address used a public address and port; the
// DHCP logs answer which device that inside address was.
package dhcp

import (
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// CSVHeader is the first line of every hourly DHCP log file.
const CSVHeader = "time,source,event,ip,mac,hostname,message"

// Columns is the number of fields of a record.
const Columns = 7

// IndexColumns are the columns of the address index of DHCP archives: the
// leased address.
var IndexColumns = []int{3}

// TimeLayout is the format of the time column (server local time).
const TimeLayout = "2006-01-02 15:04:05"

// Events.
const (
	EventLease   = "lease"   // address given or renewed (DHCPACK, Kea LEASE_ALLOC, ...)
	EventRelease = "release" // released by the client
	EventExpire  = "expire"  // lease expired
	EventDecline = "decline" // client refused the address (conflict)
)

// Record is one lease event.
type Record struct {
	Time     time.Time  // when the log line was received
	Source   netip.Addr // the DHCP server (syslog sender)
	Event    string
	IP       netip.Addr
	MAC      string // aa:bb:cc:dd:ee:ff; the DUID for DHCPv6
	Hostname string
	Message  string // the log line as received, shortened
}

const (
	maxHostname = 64
	maxMessage  = 400
)

// AppendCSV appends the record as one CSV line, without the line break.
// Free-text fields are cleaned of control characters, so a record is always
// exactly one line of the hash chain, and quoted when needed.
func (r *Record) AppendCSV(b []byte) []byte {
	b = r.Time.Local().AppendFormat(b, TimeLayout)
	b = append(b, ',')
	if r.Source.IsValid() {
		b = r.Source.AppendTo(b)
	}
	b = append(b, ',')
	b = append(b, r.Event...)
	b = append(b, ',')
	if r.IP.IsValid() {
		b = r.IP.AppendTo(b)
	}
	b = append(b, ',')
	b = appendField(b, r.MAC, 128)
	b = append(b, ',')
	b = appendField(b, r.Hostname, maxHostname)
	b = append(b, ',')
	return appendField(b, r.Message, maxMessage)
}

// Clean replaces control characters with spaces, trims the text and cuts it
// to at most n runes.
func Clean(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n-1]) + "…"
	}
	return s
}

func appendField(b []byte, s string, n int) []byte {
	s = Clean(s, n)
	if !strings.ContainsAny(s, ",\"") {
		return append(b, s...)
	}
	b = append(b, '"')
	b = append(b, strings.ReplaceAll(s, `"`, `""`)...)
	return append(b, '"')
}

// NormalizeMAC returns a MAC address as aa:bb:cc:dd:ee:ff when it is one
// (any of the usual separators, or none), else the text lowercased.
func NormalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	hex := strings.NewReplacer(":", "", "-", "", ".", "").Replace(s)
	if len(hex) != 12 || strings.Trim(hex, "0123456789abcdef") != "" {
		return s
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hex[i : i+2])
	}
	return b.String()
}
