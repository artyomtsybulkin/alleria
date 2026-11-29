package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type calcResult struct {
	Input      string `json:"input"`
	Address    string `json:"address"`
	Network    string `json:"network"`
	Prefix     int    `json:"prefix"`
	Netmask    string `json:"netmask,omitempty"`
	Wildcard   string `json:"wildcard,omitempty"`
	Broadcast  string `json:"broadcast,omitempty"`
	FirstHost  string `json:"first_host"`
	LastHost   string `json:"last_host"`
	TotalAddrs string `json:"total_addresses"`
	UsableHost string `json:"usable_hosts"`
	Class      string `json:"class,omitempty"`
	Type       string `json:"type"`
	Binary     string `json:"netmask_binary,omitempty"`
}

// parseCalcInput accepts "a.b.c.d/nn", "a.b.c.d m.m.m.m", "a.b.c.d/m.m.m.m",
// "a.b.c.d nn" or a bare address (classful mask for IPv4, /64 for IPv6).
func parseCalcInput(args []string) (netip.Addr, int, error) {
	s := strings.Join(args, " ")
	s = strings.TrimSpace(strings.ReplaceAll(s, "/", " "))
	f := strings.Fields(s)
	if len(f) == 0 || len(f) > 2 {
		return netip.Addr{}, 0, fmt.Errorf("--calc: expected <address>[/prefix] or <address> <mask>")
	}
	addr, err := netip.ParseAddr(f[0])
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("--calc: invalid address %q", f[0])
	}
	addr = addr.Unmap()
	if len(f) == 1 {
		if addr.Is6() {
			return addr, 64, nil
		}
		b := addr.As4()[0]
		switch {
		case b < 128:
			return addr, 8, nil
		case b < 192:
			return addr, 16, nil
		default:
			return addr, 24, nil
		}
	}
	if n, err := strconv.Atoi(f[1]); err == nil {
		if n < 0 || n > addr.BitLen() {
			return netip.Addr{}, 0, fmt.Errorf("--calc: prefix length %d out of range", n)
		}
		return addr, n, nil
	}
	m, err := netip.ParseAddr(f[1])
	if err != nil || !m.Is4() || !addr.Is4() {
		return netip.Addr{}, 0, fmt.Errorf("--calc: invalid mask %q", f[1])
	}
	v := binary.BigEndian.Uint32(m.AsSlice())
	ones := 0
	for v&0x80000000 != 0 {
		ones++
		v <<= 1
	}
	if v != 0 {
		return netip.Addr{}, 0, fmt.Errorf("--calc: mask %s is not contiguous", f[1])
	}
	return addr, ones, nil
}

func computeCalc(input string, addr netip.Addr, bits int) calcResult {
	p := netip.PrefixFrom(addr, bits).Masked()
	total := new(big.Int).Lsh(big.NewInt(1), uint(addr.BitLen()-bits))
	r := calcResult{Input: input, Address: addr.String(), Network: p.String(), Prefix: bits,
		TotalAddrs: total.String(), Type: addrType(addr)}

	first := p.Addr()
	last := lastAddr(p)
	if addr.Is4() {
		mask := uint32(0)
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		r.Netmask = u32ToAddr(mask).String()
		r.Wildcard = u32ToAddr(^mask).String()
		r.Binary = fmt.Sprintf("%08b.%08b.%08b.%08b", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
		r.Class = ipv4Class(addr)
		usable := new(big.Int).Set(total)
		if bits <= 30 {
			r.Broadcast = last.String()
			usable.Sub(usable, big.NewInt(2))
			r.FirstHost, r.LastHost = first.Next().String(), last.Prev().String()
		} else {
			r.FirstHost, r.LastHost = first.String(), last.String()
		}
		r.UsableHost = usable.String()
	} else {
		r.FirstHost, r.LastHost = first.String(), last.String()
		r.UsableHost = total.String()
	}
	return r
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	hostBits := len(b)*8 - p.Bits()
	for i := len(b) - 1; i >= 0 && hostBits > 0; i-- {
		n := min(hostBits, 8)
		b[i] |= byte(1<<n - 1)
		hostBits -= n
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func u32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func ipv4Class(a netip.Addr) string {
	b := a.As4()[0]
	switch {
	case b < 128:
		return "A"
	case b < 192:
		return "B"
	case b < 224:
		return "C"
	case b < 240:
		return "D (multicast)"
	default:
		return "E (reserved)"
	}
}

func addrType(a netip.Addr) string {
	switch {
	case a.IsLoopback():
		return "loopback"
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsMulticast():
		return "multicast"
	case a.IsPrivate():
		return "private"
	case a.IsUnspecified():
		return "unspecified"
	case a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a):
		return "shared (CGNAT)"
	case netip.MustParsePrefix("2001:db8::/32").Contains(a), netip.MustParsePrefix("192.0.2.0/24").Contains(a),
		netip.MustParsePrefix("198.51.100.0/24").Contains(a), netip.MustParsePrefix("203.0.113.0/24").Contains(a):
		return "documentation"
	case a.IsGlobalUnicast():
		return "public"
	}
	return "reserved"
}

func runCalc(cfg *Config, st *style) error {
	addr, bits, err := parseCalcInput(cfg.Targets)
	if err != nil {
		return err
	}
	r := computeCalc(strings.Join(cfg.Targets, " "), addr, bits)
	if cfg.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if cfg.CSV {
		fmt.Println("address,network,prefix,netmask,wildcard,broadcast,first_host,last_host,total_addresses,usable_hosts,class,type")
		fmt.Printf("%s,%s,%d,%s,%s,%s,%s,%s,%s,%s,%s,%s\n", r.Address, r.Network, r.Prefix, r.Netmask, r.Wildcard,
			r.Broadcast, r.FirstHost, r.LastHost, r.TotalAddrs, r.UsableHost, r.Class, r.Type)
		return nil
	}
	row := func(k, v, color string) {
		if v == "" {
			return
		}
		fmt.Printf("  %s %s\n", st.c(cDim, fmt.Sprintf("%-14s", k)), st.c(color, v))
	}
	row("address", r.Address, cCyan)
	row("network", r.Network, cGreen)
	row("netmask", r.Netmask, cYellow)
	row("wildcard", r.Wildcard, cYellow)
	row("mask (bin)", r.Binary, cDim)
	row("broadcast", r.Broadcast, cMagenta)
	row("first host", r.FirstHost, cBlue)
	row("last host", r.LastHost, cBlue)
	row("addresses", r.TotalAddrs, cBold)
	row("usable hosts", r.UsableHost, cBold)
	row("class", r.Class, "")
	row("type", r.Type, "")
	return nil
}
