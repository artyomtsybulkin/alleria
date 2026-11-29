package main

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("443,20-22,80,22")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{20, 21, 22, 80, 443}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, bad := range []string{"0", "65536", "30-20", "a", ""} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestParseArgs(t *testing.T) {
	c, err := parseArgs(strings.Fields("--tcp 22,80 --threads 8 --identify 10.0.0.0/30 --json --syn=2.5"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.TCP || c.Threads != 8 || !c.Identify || !c.JSON || !c.Syn || c.SynDelay != 2500*time.Millisecond {
		t.Fatalf("bad config %+v", c)
	}
	if !reflect.DeepEqual(c.Targets, []string{"10.0.0.0/30"}) {
		t.Fatalf("targets %v", c.Targets)
	}
	for _, bad := range []string{"--threads 33", "--threads 0", "--mtu 9217", "--json --csv",
		"--listen --tcp 1,2", "--test --tcp 443", "--bogus", "--syn 1", "--count"} {
		if _, err := parseArgs(strings.Fields(bad)); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
	c, _ = parseArgs([]string{"--ping"})
	if c.Count != 3 || c.Timeout != 250*time.Millisecond || c.Threads != 4 {
		t.Fatalf("defaults %+v", c)
	}
}

func TestExpandTargets(t *testing.T) {
	cases := []struct {
		in          string
		n           int
		first, last string
	}{
		{"192.168.1.0/24", 254, "192.168.1.1", "192.168.1.254"},
		{"192.168.1.77/30", 2, "192.168.1.77", "192.168.1.78"},
		{"10.0.0.1/31", 2, "10.0.0.0", "10.0.0.1"},
		{"10.0.0.1/32", 1, "10.0.0.1", "10.0.0.1"},
		{"192.168.1.2-30", 29, "192.168.1.2", "192.168.1.30"},
		{"192.168.1.250-192.168.2.5", 12, "192.168.1.250", "192.168.2.5"},
		{"2001:db8::/126", 3, "2001:db8::1", "2001:db8::3"},
		{"2001:db8::1-a", 10, "2001:db8::1", "2001:db8::a"},
		{"10.0.0.1,10.0.0.2,10.0.0.1", 2, "10.0.0.1", "10.0.0.2"},
	}
	for _, c := range cases {
		got, err := expandTargets([]string{c.in})
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if len(got) != c.n || got[0].String() != c.first || got[len(got)-1].String() != c.last {
			t.Errorf("%s: got %d hosts %s..%s", c.in, len(got), got[0], got[len(got)-1])
		}
	}
	if _, err := expandTargets([]string{"10.0.0.0/8"}); err == nil {
		t.Error("expected /8 to be rejected")
	}
}

func TestCalc(t *testing.T) {
	a, bits, err := parseCalcInput([]string{"192.168.1.0", "255.255.0.0"})
	if err != nil || bits != 16 {
		t.Fatal(bits, err)
	}
	r := computeCalc("x", a, bits)
	if r.Network != "192.168.0.0/16" || r.Broadcast != "192.168.255.255" || r.FirstHost != "192.168.0.1" ||
		r.LastHost != "192.168.255.254" || r.UsableHost != "65534" || r.Wildcard != "0.0.255.255" {
		t.Fatalf("%+v", r)
	}
	a, bits, _ = parseCalcInput([]string{"10.1.2.3/31"})
	r = computeCalc("x", a, bits)
	if r.Broadcast != "" || r.UsableHost != "2" || r.FirstHost != "10.1.2.2" {
		t.Fatalf("/31: %+v", r)
	}
	if _, _, err := parseCalcInput([]string{"10.0.0.0", "255.0.255.0"}); err == nil {
		t.Error("non-contiguous mask accepted")
	}
	a, bits, _ = parseCalcInput([]string{"2001:db8::5/120"})
	r = computeCalc("x", a, bits)
	if r.LastHost != "2001:db8::ff" || r.TotalAddrs != "256" || r.Type != "documentation" {
		t.Fatalf("v6: %+v", r)
	}
}

func TestParseBanner(t *testing.T) {
	cases := map[string][2]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n":              {"ssh", "OpenSSH_9.6p1"},
		"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n": {"http", "nginx/1.25.3"},
		"220 (vsFTPd 3.0.5)\r\n":                          {"ftp", "vsFTPd 3.0.5"},
		"220 mail.example.com ESMTP Postfix (Debian)\r\n": {"smtp", "Debian"},
		"+OK Dovecot ready.\r\n":                          {"pop3", "Dovecot ready."},
		"RFB 003.008\n":                                   {"vnc", "RFB 003.008"},
		"J\x00\x00\x00\x0a8.0.36\x00rest":                 {"mysql", "8.0.36"},
	}
	for in, want := range cases {
		s, p := parseBanner([]byte(in))
		if s != want[0] || p != want[1] {
			t.Errorf("%q: got %q/%q want %q/%q", in, s, p, want[0], want[1])
		}
	}
}

func TestVendor(t *testing.T) {
	mac, _ := net.ParseMAC("00:00:0C:12:34:56")
	if v := vendorOf(mac); !strings.Contains(strings.ToLower(v), "cisco") {
		t.Errorf("00:00:0C -> %q", v)
	}
	mac, _ = net.ParseMAC("02:00:00:00:00:01")
	if v := vendorOf(mac); v != "(randomized)" {
		t.Errorf("local admin MAC -> %q", v)
	}
	if usableMAC(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) || usableMAC(make(net.HardwareAddr, 6)) {
		t.Error("broadcast/zero MAC accepted")
	}
}

func TestWrapTokens(t *testing.T) {
	got := wrapTokens([]string{"21", "22", "80", "443", "8080"}, 9)
	if want := []string{"21,22,80,", "443,8080"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	got = wrapTokens([]string{"22/ssh (OpenSSH_9.6)", "80/http"}, 40)
	if len(got) != 2 {
		t.Fatalf("identified ports must be one per line: %q", got)
	}
}

func TestTCPChecksumHelpers(t *testing.T) {
	if payloadForMTU(1500, netip.MustParseAddr("1.1.1.1")) != 1472 || payloadForMTU(1500, netip.MustParseAddr("::1")) != 1452 {
		t.Error("payloadForMTU")
	}
	if payloadForMTU(10, netip.MustParseAddr("1.1.1.1")) != 0 {
		t.Error("payloadForMTU must clamp at 0")
	}
}

func TestFmt(t *testing.T) {
	if fmtRTT(0) != "<1ms" || fmtRTT(1500*time.Microsecond) != "1.5ms" || fmtRTT(250*time.Millisecond) != "250ms" {
		t.Error("fmtRTT")
	}
	if fmtRate(1.5e9) != "1.50 Gbit/s" || fmtBytes(2048) != "2.00 KB" {
		t.Error("fmtRate/fmtBytes")
	}
	if visibleLen(cGreen+"abc"+cReset) != 3 {
		t.Error("visibleLen")
	}
}
