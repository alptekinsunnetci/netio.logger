// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package dhcp

import (
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	cases := []struct {
		line                         string
		format, event, ip, mac, host string
	}{
		// ISC dhcpd
		{"<30>Mar  6 10:00:01 dhcp1 dhcpd[812]: DHCPACK on 10.20.0.15 to 00:11:22:aa:bb:cc (laptop-01) via eth1",
			"isc", "lease", "10.20.0.15", "00:11:22:aa:bb:cc", "laptop-01"},
		{"dhcpd[812]: DHCPACK on 10.20.0.16 to 00:11:22:aa:bb:cd via 10.20.0.1",
			"isc", "lease", "10.20.0.16", "00:11:22:aa:bb:cd", ""},
		{"dhcpd: DHCPRELEASE of 10.20.0.15 from 00:11:22:AA:BB:CC (laptop-01) via eth1 (found)",
			"isc", "release", "10.20.0.15", "00:11:22:aa:bb:cc", "laptop-01"},
		{"dhcpd: DHCPDECLINE of 10.20.0.17 from 00:11:22:aa:bb:ce via eth1: abandoned",
			"isc", "decline", "10.20.0.17", "00:11:22:aa:bb:ce", ""},
		{"dhcpd: Reply NA: address 2001:db8:1::100 to client with duid 00:01:00:01:2b:3c:4d:5e:00:11:22:33:44:55 iaid = 1 valid for 7200 seconds",
			"isc", "lease", "2001:db8:1::100", "00:01:00:01:2b:3c:4d:5e:00:11:22:33:44:55", ""},
		// Kea
		{"kea-dhcp4[99]: INFO  [kea-dhcp4.leases.0x7f] DHCP4_LEASE_ALLOC [hwtype=1 00:0c:01:02:03:04], cid=[no info], tid=0x7d3a: lease 192.0.2.150 has been allocated for 4000 seconds",
			"kea", "lease", "192.0.2.150", "00:0c:01:02:03:04", ""},
		{"DHCP4_RELEASE [hwtype=1 00:0c:01:02:03:04], cid=[no info], tid=0x1: address 192.0.2.150 was released properly.",
			"kea", "release", "192.0.2.150", "00:0c:01:02:03:04", ""},
		{"DHCP6_LEASE_ALLOC duid=[00:03:00:01:08:00:27:25:d3:f4], [no hwaddr info], tid=0x1: lease for address 2001:db8:1::10 and iaid=1 has been allocated for 4000 seconds",
			"kea", "lease", "2001:db8:1::10", "00:03:00:01:08:00:27:25:d3:f4", ""},
		// dnsmasq
		{"<30>Mar  6 10:00:01 dnsmasq-dhcp[412]: DHCPACK(br0) 192.168.1.50 aa-bb-cc-dd-ee-ff phone",
			"dnsmasq", "lease", "192.168.1.50", "aa:bb:cc:dd:ee:ff", "phone"},
		{"dnsmasq-dhcp[412]: 3204721 DHCPRELEASE(br0) 192.168.1.50 aa:bb:cc:dd:ee:ff",
			"dnsmasq", "release", "192.168.1.50", "aa:bb:cc:dd:ee:ff", ""},
		{"dnsmasq-dhcp[412]: DHCPREPLY(br0) 2001:db8::5 00:01:00:01:aa:bb:cc:dd:ee:ff:00:11 tablet",
			"dnsmasq", "lease", "2001:db8::5", "00:01:00:01:aa:bb:cc:dd:ee:ff:00:11", "tablet"},
		// MikroTik
		{"<30>Mar  6 10:00:01 MikroTik dhcp,info defconf assigned 192.168.88.254 to 6C:3B:6B:01:02:03",
			"mikrotik", "lease", "192.168.88.254", "6c:3b:6b:01:02:03", ""},
		{"dhcp,info dhcp1 assigned 192.168.88.10 for 6C:3B:6B:01:02:04 PC-NAME",
			"mikrotik", "lease", "192.168.88.10", "6c:3b:6b:01:02:04", "PC-NAME"},
		{"dhcp,info dhcp1 deassigned 192.168.88.10 for 6C:3B:6B:01:02:04 PC-NAME",
			"mikrotik", "release", "192.168.88.10", "6c:3b:6b:01:02:04", ""},
		// FortiGate
		{`<189>date=2026-03-06 time=10:00:01 devname="FGT60F" devid="FGT60F0000000000" logid="0100026001" type="event" subtype="system" level="information" vd="root" logdesc="DHCP Ack log" interface="port2" dhcp_msg="Ack" mac="AA:BB:CC:00:11:22" ip=192.168.10.20 lease=86400 hostname="pc, ofis" msg="Assigned IP address 192.168.10.20 to MAC AA:BB:CC:00:11:22"`,
			"fortigate", "lease", "192.168.10.20", "aa:bb:cc:00:11:22", "pc, ofis"},
		{`logid="0100026001" logdesc="DHCP Release log" dhcp_msg="Release" mac="AA:BB:CC:00:11:22" ip=192.168.10.20`,
			"fortigate", "release", "192.168.10.20", "aa:bb:cc:00:11:22", ""},
	}
	for _, c := range cases {
		r, format, ok := Parse(StripPriority(c.line))
		if !ok || format != c.format || r.Event != c.event || r.IP.String() != c.ip || r.MAC != c.mac || r.Hostname != c.host {
			t.Errorf("%s\n  got ok=%v %s %+v", c.line, ok, format, r)
		}
	}
	for _, line := range []string{
		"dhcpd: DHCPDISCOVER from 00:11:22:aa:bb:cc via eth1",
		"dhcpd: DHCPOFFER on 10.20.0.15 to 00:11:22:aa:bb:cc (laptop-01) via eth1",
		"dhcpd: DHCPREQUEST for 10.20.0.15 (10.20.0.1) from 00:11:22:aa:bb:cc via eth1",
		"dnsmasq-dhcp[1]: DHCPREPLY(br0) 00:01:00:01:aa:bb:cc:dd:ee:ff:00:11",
		"sshd[1]: Accepted publickey for root from 192.0.2.1",
		"dhcpd: DHCPACK on not-an-ip to 00:11:22:aa:bb:cc via eth1",
		`logdesc="DHCP Offer" dhcp_msg="Offer" mac="AA:BB:CC:00:11:22" ip=192.168.10.20`,
	} {
		if r, _, ok := Parse(line); ok {
			t.Errorf("%s: parsed as %+v", line, r)
		}
	}
}

func TestAppendCSV(t *testing.T) {
	r := Record{
		Time: time.Date(2026, 3, 6, 10, 0, 1, 0, time.Local), Source: netip.MustParseAddr("192.0.2.1"),
		Event: EventLease, IP: netip.MustParseAddr("10.20.0.15"), MAC: "00:11:22:aa:bb:cc",
		Hostname: "pc, \"ofis\"\nevil", Message: "DHCPACK on 10.20.0.15 to 00:11:22:aa:bb:cc (pc) via eth1\r\nfake,line",
	}
	line := string(r.AppendCSV(nil))
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("line break in record: %q", line)
	}
	rec, err := csv.NewReader(strings.NewReader(CSVHeader + "\n" + line + "\n")).ReadAll()
	if err != nil || len(rec) != 2 || len(rec[1]) != Columns {
		t.Fatalf("not valid CSV: %v %q", err, rec)
	}
	want := []string{"2026-03-06 10:00:01", "192.0.2.1", "lease", "10.20.0.15", "00:11:22:aa:bb:cc", `pc, "ofis" evil`,
		"DHCPACK on 10.20.0.15 to 00:11:22:aa:bb:cc (pc) via eth1  fake,line"}
	for i := range want {
		if rec[1][i] != want[i] {
			t.Errorf("column %d: %q, want %q", i, rec[1][i], want[i])
		}
	}
	if NormalizeMAC("0011.22AA.BBCC") != "00:11:22:aa:bb:cc" || NormalizeMAC("x") != "x" {
		t.Error("NormalizeMAC")
	}
}

// loopback is the IPv4 loopback address on the port of a, so that the
// sender is 127.0.0.1 whichever address family the wildcard listener
// prefers (Linux dials [::]:port over ::1, Windows over 127.0.0.1).
func loopback(a net.Addr) string {
	_, port, _ := net.SplitHostPort(a.String())
	return net.JoinHostPort("127.0.0.1", port)
}

func TestReceiver(t *testing.T) {
	var mu sync.Mutex
	var got []Record
	rc := &Receiver{Port: 0, Handle: func(r Record) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
	}, Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}}
	if err := rc.Start(); err != nil {
		t.Fatal(err)
	}
	defer rc.Stop()
	udpAddr, tcpAddr := rc.Addr()

	u, err := net.Dial("udp", loopback(udpAddr))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(u, "<30>Mar  6 10:00:01 dhcp1 dhcpd[1]: DHCPACK on 10.20.0.15 to 00:11:22:aa:bb:cc (a) via eth1")
	fmt.Fprint(u, "<30>Mar  6 10:00:02 dhcp1 dhcpd[1]: DHCPDISCOVER from 00:11:22:aa:bb:cc via eth1")
	u.Close()

	c, err := net.Dial("tcp", loopback(tcpAddr))
	if err != nil {
		t.Fatal(err)
	}
	framed := "<30>1 2026-03-06T10:00:03Z dhcp1 kea-dhcp4 99 - - DHCP4_LEASE_ALLOC [hwtype=1 00:0c:01:02:03:04], cid=[no info], tid=0x1: lease 192.0.2.150 has been allocated for 4000 seconds"
	fmt.Fprintf(c, "%d %s", len(framed), framed)
	fmt.Fprint(c, "<30>Mar  6 10:00:04 MikroTik dhcp,info dhcp1 assigned 192.168.88.10 to 6C:3B:6B:01:02:04\n")
	fmt.Fprint(c, "2026-03-06 plain line that starts with a digit\n")
	fmt.Fprint(c, "<30>Mar  6 10:00:05 dnsmasq-dhcp[2]: DHCPRELEASE(br0) 192.168.1.50 aa:bb:cc:dd:ee:ff\n")
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("records: %+v", got)
	}
	ips := map[string]string{}
	for _, r := range got {
		ips[r.IP.String()] = r.Event
		if r.Source.String() != "127.0.0.1" || r.Time.IsZero() || r.Message == "" {
			t.Errorf("record fields: %+v", r)
		}
	}
	if ips["10.20.0.15"] != "lease" || ips["192.0.2.150"] != "lease" || ips["192.168.88.10"] != "lease" || ips["192.168.1.50"] != "release" {
		t.Errorf("events: %v", ips)
	}
	st := rc.Stats()
	if st.Received != 6 || st.Events != 4 || st.Ignored != 2 || len(st.Sources) != 1 || st.Sources[0].Events != 4 || len(st.Unparsed) != 2 {
		t.Errorf("stats: %+v", st)
	}
}

func TestReceiverRejects(t *testing.T) {
	rc := &Receiver{Port: 0, Allowed: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Handle: func(Record) { t.Error("handled") }}
	if err := rc.Start(); err != nil {
		t.Fatal(err)
	}
	udpAddr, _ := rc.Addr()
	u, err := net.Dial("udp", loopback(udpAddr))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(u, "dhcpd: DHCPACK on 10.20.0.15 to 00:11:22:aa:bb:cc via eth1")
	u.Close()
	deadline := time.Now().Add(5 * time.Second)
	for rc.Stats().Rejected == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	rc.Stop()
	if st := rc.Stats(); st.Rejected != 1 || st.Received != 0 {
		t.Fatalf("stats: %+v", st)
	}
}
