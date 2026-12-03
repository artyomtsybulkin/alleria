//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// osInterfaces: net.Interfaces + /proc/net/route(+ipv6) gateways, DNS from
// resolvectl or /etc/resolv.conf and /sys/class/net details.
func osInterfaces(details bool) ([]*ifaceInfo, error) {
	list := baseInterfaces()
	gw := linuxGateways()
	linkDNS, globalDNS := linuxDNS()
	for _, i := range list {
		i.Gateways = gw[i.Name]
		i.DNS = linkDNS[i.Name]
		if len(i.DNS) == 0 && len(i.Gateways) > 0 {
			i.DNS = globalDNS
		}
		if b, err := os.ReadFile("/sys/class/net/" + i.Name + "/operstate"); err == nil && i.Status == "up" {
			if s := strings.TrimSpace(string(b)); s == "down" || s == "lowerlayerdown" {
				i.Status = "no-carrier"
			}
		}
		if details {
			linuxDetails(i)
		}
	}
	return list, nil
}

func sysRead(iface, file string) string {
	b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, file))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func linuxDetails(i *ifaceInfo) {
	n := i.Name
	i.add("operstate", sysRead(n, "operstate"))
	typ := sysRead(n, "type")
	switch typ {
	case "1":
		typ = "ethernet"
	case "772":
		typ = "loopback"
	case "65534":
		typ = "none (tun)"
	case "776":
		typ = "ipv6-in-ipv4"
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", n, "wireless")); err == nil {
		typ = "wireless"
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", n, "bridge")); err == nil {
		typ = "bridge"
	}
	i.add("type", typ)
	if sp := sysRead(n, "speed"); sp != "" && sp != "-1" {
		i.add("speed", sp+" Mbit/s")
	}
	i.add("duplex", sysRead(n, "duplex"))
	if link, err := os.Readlink(filepath.Join("/sys/class/net", n, "device/driver")); err == nil {
		i.add("driver", filepath.Base(link))
	}
	i.add("tx queue len", sysRead(n, "tx_queue_len"))
	var stats []string
	for _, f := range []string{"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
		v := sysRead(n, "statistics/"+f)
		if v == "" {
			continue
		}
		if strings.HasSuffix(f, "bytes") {
			if x, err := strconv.ParseInt(v, 10, 64); err == nil {
				v = fmtSize(x)
			}
		}
		stats = append(stats, f+" "+v)
	}
	for k := 0; k < len(stats); k += 2 {
		i.add(map[bool]string{true: "statistics", false: ""}[k == 0], strings.Join(stats[k:min(k+2, len(stats))], ", "))
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + n + "/disable_ipv6"); err == nil {
		i.add("ipv6 enabled", map[bool]string{true: "no", false: "yes"}[strings.TrimSpace(string(b)) == "1"])
	}
}

// linuxGateways parses default routes from /proc/net/route and ipv6_route.
func linuxGateways() map[string][]string {
	out := map[string][]string{}
	if f, err := os.Open("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 4 || fl[1] != "00000000" {
				continue
			}
			flags, _ := strconv.ParseUint(fl[3], 16, 32)
			g, err := strconv.ParseUint(fl[2], 16, 32)
			if err != nil || flags&2 == 0 {
				continue
			}
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(g))
			out[fl[0]] = appendUnique(out[fl[0]], netip.AddrFrom4(b).String())
		}
		f.Close()
	}
	if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 || fl[0] != strings.Repeat("0", 32) || fl[1] != "00" || fl[4] == strings.Repeat("0", 32) {
				continue
			}
			b, err := hex.DecodeString(fl[4])
			if err != nil || len(b) != 16 {
				continue
			}
			a := netip.AddrFrom16([16]byte(b))
			out[fl[9]] = appendUnique(out[fl[9]], a.String())
		}
		f.Close()
	}
	return out
}

// linuxDNS asks systemd-resolved for per-link servers, then falls back to
// /etc/resolv.conf for the global list.
func linuxDNS() (map[string][]string, []string) {
	link := map[string][]string{}
	var global []string
	if b, err := exec.Command("resolvectl", "dns").Output(); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			servers := strings.Fields(v)
			if strings.TrimSpace(k) == "Global" {
				global = append(global, servers...)
			} else if l, r := strings.Index(k, "("), strings.Index(k, ")"); l >= 0 && r > l {
				link[k[l+1:r]] = servers
			}
		}
	}
	if len(global) == 0 {
		for _, s := range resolvConf() {
			if s != "127.0.0.53" || len(link) == 0 {
				global = append(global, s)
			}
		}
	}
	return link, global
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
