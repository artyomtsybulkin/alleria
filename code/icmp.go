package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

type replyKind int

const (
	replyTimeout replyKind = iota
	replyEcho
	replyTTLExceeded
	replyUnreachable
	replyTooBig
)

func (k replyKind) String() string {
	switch k {
	case replyEcho:
		return "reply"
	case replyTTLExceeded:
		return "ttl-exceeded"
	case replyUnreachable:
		return "unreachable"
	case replyTooBig:
		return "fragmentation-needed"
	}
	return "timeout"
}

type icmpReply struct {
	From netip.Addr
	RTT  time.Duration
	Kind replyKind
}

type pingOpts struct {
	TTL     int // 0 = system default
	Payload int // bytes of ICMP payload
	DF      bool
	Timeout time.Duration
	Seq     int
}

// payloadForMTU converts an IP MTU to an ICMP echo payload size.
func payloadForMTU(mtu int, dst netip.Addr) int {
	hdr := 28 // IPv4 20 + ICMP 8
	if dst.Is6() {
		hdr = 48 // IPv6 40 + ICMPv6 8
	}
	return max(mtu-hdr, 0)
}

func makePayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = "alleria-network-scanner "[i%24]
	}
	return b
}

func netInterfaceIndex(zone string) (int, error) {
	if n, err := strconv.Atoi(zone); err == nil {
		return n, nil
	}
	ifc, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, err
	}
	return ifc.Index, nil
}

func errNoICMP(err error) error {
	return fmt.Errorf("ICMP not available (%v); run as administrator/root or allow unprivileged ping (sysctl net.ipv4.ping_group_range)", err)
}
