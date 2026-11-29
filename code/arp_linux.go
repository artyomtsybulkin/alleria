//go:build linux

package main

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// arpTable reads /proc/net/arp (IPv4) and `ip -6 neigh` (IPv6, if present).
func arpTable() map[netip.Addr]net.HardwareAddr {
	out := map[netip.Addr]net.HardwareAddr{}
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 4 || fl[2] == "0x0" {
				continue
			}
			ip, err1 := netip.ParseAddr(fl[0])
			mac, err2 := net.ParseMAC(fl[3])
			if err1 == nil && err2 == nil && usableMAC(mac) {
				out[ip] = mac
			}
		}
		f.Close()
	}
	if b, err := exec.Command("ip", "-6", "neigh", "show").Output(); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fl := strings.Fields(line)
			for i := 0; i+1 < len(fl); i++ {
				if fl[i] == "lladdr" {
					ip, err1 := netip.ParseAddr(fl[0])
					mac, err2 := net.ParseMAC(fl[i+1])
					if err1 == nil && err2 == nil && usableMAC(mac) && !strings.Contains(line, "FAILED") {
						out[ip.WithZone("")] = mac
					}
				}
			}
		}
	}
	return out
}
