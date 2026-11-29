package main

import (
	"fmt"
	"net"
	"net/netip"
)

// localPrefixes returns the subnets directly attached to this machine.
func localPrefixes() []netip.Prefix {
	var out []netip.Prefix
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ones, _ := ipn.Mask.Size()
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
		}
	}
	return out
}

// localAddrs returns all IP addresses configured on this machine.
func localAddrs() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				m[ip.Unmap()] = true
			}
		}
	}
	return m
}

func isLocalSubnet(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Bits() > 0 && p.Contains(a) && !a.IsLoopback() {
			return true
		}
	}
	return false
}

// defaultNetwork finds the subnet of the interface that holds the default
// route (the one with a gateway). Networks larger than /24 are narrowed to
// the /24 around the local address to keep the scan reasonable.
func defaultNetwork() (netip.Prefix, string, error) {
	conn, err := net.Dial("udp4", "8.8.8.8:53") // no packet is sent
	if err != nil {
		return netip.Prefix{}, "", fmt.Errorf("no default route found; please specify a target")
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	conn.Close()
	ip, _ := netip.AddrFromSlice(local.IP)
	ip = ip.Unmap()

	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			x, _ := netip.AddrFromSlice(ipn.IP)
			if x.Unmap() != ip {
				continue
			}
			ones, _ := ipn.Mask.Size()
			note := fmt.Sprintf("default network via %s", ifc.Name)
			if ones < 24 {
				note = fmt.Sprintf("interface %s is /%d, scanning the /24 around %s", ifc.Name, ones, ip)
				ones = 24
			}
			return netip.PrefixFrom(ip, ones).Masked(), note, nil
		}
	}
	return netip.PrefixFrom(ip, 24).Masked(), "", nil
}
