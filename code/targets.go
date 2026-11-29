package main

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maxHosts = 1 << 20

// expandTargets turns target specifications into a de-duplicated, ordered
// list of host addresses.
func expandTargets(specs []string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) error {
		a = a.Unmap()
		if seen[a] {
			return nil
		}
		if len(out) >= maxHosts {
			return fmt.Errorf("too many targets (limit %d)", maxHosts)
		}
		seen[a] = true
		out = append(out, a)
		return nil
	}
	for _, raw := range specs {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			addrs, err := expandOne(s)
			if err != nil {
				return nil, err
			}
			for _, a := range addrs {
				if err := add(a); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func expandOne(s string) ([]netip.Addr, error) {
	switch {
	case strings.Contains(s, "/"):
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid subnet %q", s)
		}
		return expandPrefix(p.Masked())
	case strings.Contains(s, "-") && !strings.Contains(s, ":") && looksLikeIPRange(s):
		return expandRange(s)
	case strings.Contains(s, "-") && strings.Contains(s, ":"):
		return expandRange(s)
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return []netip.Addr{a}, nil
	}
	// hostname
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", s)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("cannot resolve %q", s)
	}
	for _, ip := range ips { // prefer IPv4
		if ip.Unmap().Is4() {
			return []netip.Addr{ip.Unmap()}, nil
		}
	}
	return []netip.Addr{ips[0]}, nil
}

func looksLikeIPRange(s string) bool {
	left := s[:strings.IndexByte(s, '-')]
	_, err := netip.ParseAddr(left)
	return err == nil
}

// expandPrefix lists the usable hosts of a subnet. For IPv4 the network and
// broadcast addresses are skipped (except /31 and /32); for IPv6 the
// subnet-router anycast (all zeros) address is skipped (except /127, /128).
func expandPrefix(p netip.Prefix) ([]netip.Addr, error) {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits > 20 {
		return nil, fmt.Errorf("subnet %s is too large (max %d hosts)", p, maxHosts)
	}
	n := 1 << hostBits
	out := make([]netip.Addr, 0, n)
	a := p.Addr()
	for i := 0; i < n; i++ {
		out = append(out, a)
		a = a.Next()
	}
	if p.Addr().Is4() && hostBits >= 2 {
		out = out[1 : len(out)-1]
	} else if p.Addr().Is6() && hostBits >= 2 {
		out = out[1:]
	}
	return out, nil
}

// expandRange handles "192.168.1.2-30", "192.168.1.10-192.168.2.10",
// "2001:db8::1-ff" and "2001:db8::1-2001:db8::ff".
func expandRange(s string) ([]netip.Addr, error) {
	i := strings.IndexByte(s, '-')
	left, right := strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
	start, err := netip.ParseAddr(left)
	if err != nil {
		return nil, fmt.Errorf("invalid range start in %q", s)
	}
	end, err := netip.ParseAddr(right)
	if err != nil {
		// short form: replace the last octet / hextet
		if start.Is4() {
			n, err := strconv.Atoi(right)
			if err != nil || n < 0 || n > 255 {
				return nil, fmt.Errorf("invalid range end in %q", s)
			}
			b := start.As4()
			b[3] = byte(n)
			end = netip.AddrFrom4(b)
		} else {
			n, err := strconv.ParseUint(right, 16, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q", s)
			}
			b := start.As16()
			b[14], b[15] = byte(n>>8), byte(n)
			end = netip.AddrFrom16(b).WithZone(start.Zone())
		}
	}
	if start.Is4() != end.Is4() {
		return nil, fmt.Errorf("range %q mixes IPv4 and IPv6", s)
	}
	if end.Less(start) {
		start, end = end, start
	}
	size := new(big.Int).Sub(new(big.Int).SetBytes(end.AsSlice()), new(big.Int).SetBytes(start.AsSlice()))
	if size.Cmp(big.NewInt(maxHosts)) >= 0 {
		return nil, fmt.Errorf("range %q is too large (max %d hosts)", s, maxHosts)
	}
	var out []netip.Addr
	for a := start; ; a = a.Next() {
		out = append(out, a)
		if a == end {
			break
		}
	}
	return out, nil
}
