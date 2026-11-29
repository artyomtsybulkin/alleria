//go:build !windows && !linux

package main

import (
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// arpTable parses `arp -an` (macOS / BSD): "? (192.168.1.1) at 0:11:22:33:44:55 on en0 ..."
func arpTable() map[netip.Addr]net.HardwareAddr {
	out := map[netip.Addr]net.HardwareAddr{}
	b, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.Index(line, "(")
		r := strings.Index(line, ")")
		at := strings.Index(line, " at ")
		if l < 0 || r < l || at < r {
			continue
		}
		ip, err := netip.ParseAddr(line[l+1 : r])
		if err != nil {
			continue
		}
		fields := strings.Fields(line[at+4:])
		if len(fields) == 0 {
			continue
		}
		parts := strings.Split(fields[0], ":")
		if len(parts) != 6 {
			continue
		}
		mac := make(net.HardwareAddr, 6)
		ok := true
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 16, 8)
			if err != nil {
				ok = false
				break
			}
			mac[i] = byte(v)
		}
		if ok && usableMAC(mac) {
			out[ip] = mac
		}
	}
	return out
}
