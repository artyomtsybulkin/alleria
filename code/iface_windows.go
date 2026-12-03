//go:build windows

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ifTypeNames = map[uint32]string{1: "other", 6: "ethernet", 23: "ppp", 24: "loopback", 71: "wireless (802.11)",
	131: "tunnel", 144: "ieee1394", 53: "virtual", 243: "wwan", 244: "wwan"}

// IP_ADAPTER_ADDRESSES flags (iptypes.h)
const (
	ipAdapter_DDNS_ENABLED = 0x1
	ipAdapter_DHCP_ENABLED = 0x4
	ipAdapter_IPV4_ENABLED = 0x80
	ipAdapter_IPV6_ENABLED = 0x100
)

var operStatusNames = map[uint32]string{1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not-present", 7: "lower-layer-down"}

func sockIP(sa windows.SocketAddress) string {
	if sa.Sockaddr == nil {
		return ""
	}
	ip := sa.IP()
	if ip == nil {
		return ""
	}
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap().String()
}

// osInterfaces uses GetAdaptersAddresses: names, gateways, DNS, DHCP, speed.
func osInterfaces(details bool) ([]*ifaceInfo, error) {
	size := uint32(16 << 10)
	var buf []byte
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_INCLUDE_PREFIX)
	if details {
		flags |= windows.GAA_FLAG_INCLUDE_WINS_INFO
	}
	for i := 0; i < 5; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
	}
	var out []*ifaceInfo
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		i := &ifaceInfo{
			Name:     windows.UTF16PtrToString(a.FriendlyName),
			Alias:    windows.UTF16PtrToString(a.Description),
			Index:    int(a.IfIndex),
			MTU:      int(a.Mtu),
			Status:   operStatusNames[a.OperStatus],
			loopback: a.IfType == 24,
		}
		if a.Mtu == ^uint32(0) {
			i.MTU = 0
		}
		if a.PhysicalAddressLength > 0 {
			i.hw = net.HardwareAddr(append([]byte(nil), a.PhysicalAddress[:a.PhysicalAddressLength]...))
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if s := sockIP(u.Address); s != "" {
				if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", s, u.OnLinkPrefixLength)); err == nil {
					i.addPrefix(p)
				}
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if s := sockIP(g.Address); s != "" {
				i.Gateways = append(i.Gateways, s)
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if s := sockIP(d.Address); s != "" && !strings.HasPrefix(s, "fec0:0:0:ffff:") {
				i.DNS = append(i.DNS, s)
			}
		}
		i.add("adapter id", windows.BytePtrToString(a.AdapterName))
		i.add("type", orDefault(ifTypeNames[a.IfType], fmt.Sprint(a.IfType)))
		i.add("speed tx/rx", strings.Trim(fmtLinkSpeed(a.TransmitLinkSpeed)+" / "+fmtLinkSpeed(a.ReceiveLinkSpeed), " /"))
		dhcp := "disabled"
		if a.Flags&ipAdapter_DHCP_ENABLED != 0 {
			dhcp = "enabled"
			if s := sockIP(a.Dhcpv4Server); s != "" {
				dhcp += ", server " + s
			}
		}
		i.add("dhcp", dhcp)
		if s := sockIP(a.Dhcpv6Server); s != "" {
			i.add("dhcpv6 server", s)
		}
		i.add("dns suffix", windows.UTF16PtrToString(a.DnsSuffix))
		var suffixes []string
		for s := a.FirstDnsSuffix; s != nil; s = s.Next {
			suffixes = append(suffixes, windows.UTF16ToString(s.String[:]))
		}
		i.add("dns search", strings.Join(suffixes, ", "))
		ddns := "no"
		if a.Flags&ipAdapter_DDNS_ENABLED != 0 {
			ddns = "yes"
		}
		i.add("dynamic dns", ddns)
		var wins []string
		for w := a.FirstWinsServerAddress; w != nil; w = w.Next {
			if s := sockIP(w.Address); s != "" {
				wins = append(wins, s)
			}
		}
		i.add("wins", strings.Join(wins, ", "))
		i.add("metric v4/v6", fmt.Sprintf("%d / %d", a.Ipv4Metric, a.Ipv6Metric))
		var stacks []string
		if a.Flags&ipAdapter_IPV4_ENABLED != 0 {
			stacks = append(stacks, "IPv4")
		}
		if a.Flags&ipAdapter_IPV6_ENABLED != 0 {
			stacks = append(stacks, "IPv6")
		}
		i.add("protocols", strings.Join(stacks, ", "))
		i.add("luid", fmt.Sprintf("0x%x", a.Luid))
		i.add("network guid", a.NetworkGuid.String())
		out = append(out, i)
	}
	return out, nil
}
