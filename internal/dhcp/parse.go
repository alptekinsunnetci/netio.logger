// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package dhcp

import (
	"net/netip"
	"regexp"
	"strings"
)

// A parser recognises the lease events of one DHCP server's log lines.
type parser struct {
	name   string
	hint   string // a substring every line it handles contains
	parse  func(msg string) (ev, ip, mac, host string, ok bool)
	strict bool // the address must be IPv4 (formats that use another for IPv6)
}

func reParser(re *regexp.Regexp, ev string, ipIdx, macIdx, hostIdx int) func(string) (string, string, string, string, bool) {
	return func(msg string) (string, string, string, string, bool) {
		m := re.FindStringSubmatch(msg)
		if m == nil {
			return "", "", "", "", false
		}
		host := ""
		if hostIdx > 0 {
			host = m[hostIdx]
		}
		return ev, m[ipIdx], m[macIdx], host, true
	}
}

const macRe = `([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})`

var (
	// ISC dhcpd.
	iscAck     = regexp.MustCompile(`DHCPACK on (\S+) to ` + macRe + `(?: \(([^)]*)\))? via`)
	iscRelease = regexp.MustCompile(`DHCPRELEASE of (\S+) from ` + macRe + `(?: \(([^)]*)\))? via`)
	iscDecline = regexp.MustCompile(`DHCPDECLINE of (\S+) from ` + macRe)
	iscExpire  = regexp.MustCompile(`DHCPEXPIRE on (\S+) to ` + macRe)
	isc6Reply  = regexp.MustCompile(`Reply NA: address (\S+) to client with duid (\S+)`)

	// Kea.
	kea4Alloc   = regexp.MustCompile(`DHCP4_LEASE_(?:ALLOC|REUSE) \[hwtype=\d+ ` + macRe + `\].*?lease (\S+) has been`)
	kea4Release = regexp.MustCompile(`DHCP4_RELEASE \[hwtype=\d+ ` + macRe + `\].*?address (\S+) was released`)
	kea6Alloc   = regexp.MustCompile(`DHCP6_LEASE_(?:ALLOC|REUSE) duid=\[([0-9A-Fa-f:]+)\].*?lease for address (\S+) and`)
	kea6Release = regexp.MustCompile(`DHCP6_RELEASE_NA duid=\[([0-9A-Fa-f:]+)\].*?address (\S+) was released`)

	// dnsmasq: "DHCPACK(eth0) 192.0.2.50 aa:bb:cc:dd:ee:ff laptop".
	dnsmasqAck     = regexp.MustCompile(`DHCPACK\([^)]*\) (\S+) ` + macRe + `(?: (\S+))?`)
	dnsmasqRelease = regexp.MustCompile(`DHCPRELEASE\([^)]*\) (\S+) ` + macRe)
	dnsmasqDecline = regexp.MustCompile(`DHCPDECLINE\([^)]*\) (\S+) ` + macRe)
	dnsmasqReply6  = regexp.MustCompile(`DHCPREPLY\([^)]*\) ([0-9A-Fa-f:]*:[0-9A-Fa-f:.]*) ([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5,})(?: (\S+))?`)

	// MikroTik RouterOS: "dhcp1 assigned 192.168.88.10 to AA:BB:..." (v6),
	// "... for AA:BB:... HOST" (v7).
	mikrotikAssigned   = regexp.MustCompile(`\S+ assigned (\d+\.\d+\.\d+\.\d+) (?:to|for) ` + macRe + `(?: (\S+))?`)
	mikrotikDeassigned = regexp.MustCompile(`\S+ deassigned (\d+\.\d+\.\d+\.\d+) (?:from|for) ` + macRe)

	kvRe = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*"|\S+)`)
)

var parsers = []parser{
	{"fortigate", "dhcp_msg=", parseFortiGate, false},
	{"isc", "DHCPACK on", reParser(iscAck, EventLease, 1, 2, 3), false},
	{"isc", "DHCPRELEASE of", reParser(iscRelease, EventRelease, 1, 2, 3), false},
	{"isc", "DHCPDECLINE of", reParser(iscDecline, EventDecline, 1, 2, 0), false},
	{"isc", "DHCPEXPIRE on", reParser(iscExpire, EventExpire, 1, 2, 0), false},
	{"isc", "Reply NA:", reParser(isc6Reply, EventLease, 1, 2, 0), false},
	{"kea", "DHCP4_LEASE_", reParser(kea4Alloc, EventLease, 2, 1, 0), false},
	{"kea", "DHCP4_RELEASE", reParser(kea4Release, EventRelease, 2, 1, 0), false},
	{"kea", "DHCP6_LEASE_", reParser(kea6Alloc, EventLease, 2, 1, 0), false},
	{"kea", "DHCP6_RELEASE_NA", reParser(kea6Release, EventRelease, 2, 1, 0), false},
	{"dnsmasq", "DHCPACK(", reParser(dnsmasqAck, EventLease, 1, 2, 3), true},
	{"dnsmasq", "DHCPRELEASE(", reParser(dnsmasqRelease, EventRelease, 1, 2, 0), false},
	{"dnsmasq", "DHCPDECLINE(", reParser(dnsmasqDecline, EventDecline, 1, 2, 0), false},
	{"dnsmasq", "DHCPREPLY(", reParser(dnsmasqReply6, EventLease, 1, 2, 3), false},
	{"mikrotik", " assigned ", reParser(mikrotikAssigned, EventLease, 1, 2, 3), false},
	{"mikrotik", " deassigned ", reParser(mikrotikDeassigned, EventRelease, 1, 2, 0), false},
}

// parseFortiGate reads FortiGate's key=value event logs.
func parseFortiGate(msg string) (ev, ip, mac, host string, ok bool) {
	kv := map[string]string{}
	for _, m := range kvRe.FindAllStringSubmatch(msg, -1) {
		v := m[2]
		if len(v) >= 2 && v[0] == '"' {
			v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
		}
		kv[m[1]] = v
	}
	switch strings.ToLower(kv["dhcp_msg"]) {
	case "ack":
		ev = EventLease
	case "release":
		ev = EventRelease
	case "decline":
		ev = EventDecline
	default:
		return "", "", "", "", false
	}
	return ev, kv["ip"], kv["mac"], kv["hostname"], kv["ip"] != "" && kv["mac"] != ""
}

// Parse extracts a lease event from a log line (the syslog header may be
// left on) and names the server software that wrote it. ok is false for
// lines that are not lease events: offers, requests, discovers and the
// servers' other messages.
func Parse(line string) (r Record, format string, ok bool) {
	for _, p := range parsers {
		if !strings.Contains(line, p.hint) {
			continue
		}
		ev, ip, mac, host, found := p.parse(line)
		if !found {
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
		if err != nil || (p.strict && !addr.Is4()) {
			continue
		}
		mac = NormalizeMAC(mac)
		if mac == "" {
			continue
		}
		if host == "*" || host == "-" {
			host = ""
		}
		return Record{Event: ev, IP: addr.Unmap(), MAC: mac, Hostname: Clean(host, maxHostname)}, p.name, true
	}
	return Record{}, "", false
}

// StripPriority removes the "<PRI>" of a syslog message and a UTF-8 byte
// order mark (RFC 5424 messages may carry one).
func StripPriority(msg string) string {
	if strings.HasPrefix(msg, "<") {
		if i := strings.IndexByte(msg, '>'); i > 0 && i <= 4 {
			msg = msg[i+1:]
		}
	}
	msg = strings.Replace(msg, "\ufeff", "", 1)
	return strings.TrimRight(msg, "\r\n\x00")
}
