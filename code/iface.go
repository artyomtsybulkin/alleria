package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

type detail struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ifaceInfo describes one network adapter for --interface.
type ifaceInfo struct {
	Name     string   `json:"name"`
	Alias    string   `json:"alias,omitempty"` // description / friendly name
	Index    int      `json:"index"`
	Status   string   `json:"status"`
	MAC      string   `json:"mac,omitempty"`
	Vendor   string   `json:"vendor,omitempty"`
	MTU      int      `json:"mtu"`
	IPv4     []string `json:"ipv4,omitempty"` // a.b.c.d/nn
	Masks    []string `json:"ipv4_mask,omitempty"`
	IPv6     []string `json:"ipv6,omitempty"`
	Gateways []string `json:"gateways,omitempty"`
	DNS      []string `json:"dns,omitempty"`
	Default  bool     `json:"default_route"`
	Details  []detail `json:"details,omitempty"`

	loopback bool
	hw       net.HardwareAddr
}

func (i *ifaceInfo) add(name, value string) {
	if strings.TrimSpace(value) != "" {
		i.Details = append(i.Details, detail{name, value})
	}
}

// addAddrs fills IPv4/IPv6 lists from a net.Interface.
func (i *ifaceInfo) addPrefix(p netip.Prefix) {
	if p.Addr().Is4() {
		i.IPv4 = append(i.IPv4, p.String())
		i.Masks = append(i.Masks, prefixMask(p.Bits()))
	} else {
		i.IPv6 = append(i.IPv6, p.String())
	}
}

func prefixMask(bits int) string {
	m := uint32(0)
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return u32ToAddr(m).String()
}

// baseInterfaces builds the portable part of the adapter list.
func baseInterfaces() []*ifaceInfo {
	ifs, _ := net.Interfaces()
	var out []*ifaceInfo
	for _, ifc := range ifs {
		i := &ifaceInfo{Name: ifc.Name, Index: ifc.Index, MTU: ifc.MTU, hw: ifc.HardwareAddr,
			loopback: ifc.Flags&net.FlagLoopback != 0, Status: "down"}
		if ifc.Flags&net.FlagUp != 0 {
			i.Status = "up"
		}
		if ifc.Flags&net.FlagRunning == 0 && i.Status == "up" && !i.loopback {
			i.Status = "no-carrier"
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(ipn.IP)
				ones, _ := ipn.Mask.Size()
				i.addPrefix(netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
		i.add("flags", ifc.Flags.String())
		out = append(out, i)
	}
	return out
}

// resolvConf returns the nameservers from /etc/resolv.conf.
func resolvConf() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) >= 2 && fl[0] == "nameserver" {
			out = append(out, fl[1])
		}
	}
	return out
}

func runInterfaces(_ context.Context, cfg *Config, st *style) error {
	list, err := osInterfaces(cfg.IfaceFull)
	if err != nil {
		return err
	}
	var shown []*ifaceInfo
	for _, i := range list {
		if len(i.hw) > 0 {
			i.MAC = formatMAC(i.hw, cfg.MACFormat)
			i.Vendor = vendorOf(i.hw)
		}
		i.Default = len(i.Gateways) > 0
		if !cfg.IfaceFull && (i.loopback || i.Status != "up" || (len(i.IPv4) == 0 && len(i.IPv6) == 0)) {
			continue
		}
		if !cfg.IfaceFull {
			i.Details = nil
		}
		shown = append(shown, i)
	}
	switch {
	case cfg.JSON:
		return emitJSON(os.Stdout, cfg, shown)
	case cfg.CSV:
		w := csv.NewWriter(os.Stdout)
		w.Write([]string{"name", "alias", "status", "mac", "vendor", "mtu", "ipv4", "ipv4_mask", "ipv6", "gateways", "dns"})
		for _, i := range shown {
			w.Write([]string{i.Name, i.Alias, i.Status, i.MAC, i.Vendor, fmt.Sprint(i.MTU), strings.Join(i.IPv4, " "),
				strings.Join(i.Masks, " "), strings.Join(i.IPv6, " "), strings.Join(i.Gateways, " "), strings.Join(i.DNS, " ")})
		}
		w.Flush()
		return w.Error()
	}
	if len(shown) == 0 {
		fmt.Println(st.c(cYellow, "no active interfaces"))
	}
	for _, i := range shown {
		printIface(st, i, cfg.IfaceFull)
	}
	return nil
}

func printIface(st *style, i *ifaceInfo, full bool) {
	title := st.c(cBold+cCyan, i.Name)
	if i.Alias != "" && i.Alias != i.Name {
		title += " " + st.c(cDim, "("+i.Alias+")")
	}
	sc := cGreen
	if i.Status != "up" {
		sc = cRed
	}
	title += "  " + st.c(sc, i.Status)
	if i.Default {
		title += "  " + st.c(cYellow+cBold, "default")
	}
	fmt.Println(title)
	row := func(k, v string) {
		if v != "" {
			fmt.Printf("  %s %s\n", st.c(cDim, fmt.Sprintf("%-16s", k)), v)
		}
	}
	mac := st.c(cYellow, i.MAC)
	if i.Vendor != "" {
		mac += "  " + st.c(cMagenta, i.Vendor)
	}
	row("mac", mac)
	for n, a := range i.IPv4 {
		row(map[bool]string{true: "ipv4", false: ""}[n == 0], st.c(cGreen, a)+st.c(cDim, "  mask ")+i.Masks[n])
	}
	for n, a := range i.IPv6 {
		row(map[bool]string{true: "ipv6", false: ""}[n == 0], st.c(cGreen, a))
	}
	row("gateway", st.c(cBlue, strings.Join(i.Gateways, ", ")))
	row("dns", st.c(cBlue, strings.Join(i.DNS, ", ")))
	if full {
		row("index", fmt.Sprint(i.Index))
		row("mtu", fmt.Sprint(i.MTU))
		for _, d := range i.Details {
			row(d.Name, d.Value)
		}
	}
	fmt.Println()
}

func fmtLinkSpeed(bps uint64) string {
	switch {
	case bps == 0 || bps == ^uint64(0):
		return ""
	case bps >= 1e9:
		return fmt.Sprintf("%g Gbit/s", float64(bps)/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%g Mbit/s", float64(bps)/1e6)
	}
	return fmt.Sprintf("%d bit/s", bps)
}
