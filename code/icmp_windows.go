//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = modIphlpapi.NewProc("Icmp6CreateFile")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIphlpapi.NewProc("IcmpSendEcho")
	procIcmp6SendEcho2  = modIphlpapi.NewProc("Icmp6SendEcho2")
)

// IP_OPTION_INFORMATION
type ipOptionInfo struct {
	TTL         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

const (
	ipFlagDF            = 0x2
	ipSuccess           = 0
	ipDestNetUnreach    = 11002
	ipDestHostUnreach   = 11003
	ipDestProtUnreach   = 11004
	ipDestPortUnreach   = 11005
	ipPacketTooBig      = 11009
	ipReqTimedOut       = 11010
	ipTTLExpiredTransit = 11013
	ipTTLExpiredReassem = 11014
	ipDestUnreachable   = 11040
)

func statusKind(st uint32) replyKind {
	switch st {
	case ipSuccess:
		return replyEcho
	case ipTTLExpiredTransit, ipTTLExpiredReassem:
		return replyTTLExceeded
	case ipPacketTooBig:
		return replyTooBig
	case ipDestNetUnreach, ipDestHostUnreach, ipDestProtUnreach, ipDestPortUnreach, ipDestUnreachable:
		return replyUnreachable
	}
	return replyTimeout
}

// localFailure maps the error of a call that produced no reply.
func localFailure(err error) replyKind {
	if errno, ok := err.(windows.Errno); ok {
		switch uint32(errno) {
		case ipPacketTooBig, 11050: // IP_PACKET_TOO_BIG, IP_GENERAL_FAILURE (DF + oversize)
			return replyTooBig
		case ipDestNetUnreach, ipDestHostUnreach, ipDestUnreachable:
			return replyUnreachable
		}
	}
	return replyTimeout
}

// icmpCheck verifies that ICMP can be used (always true on Windows).
func icmpCheck(netip.Addr) error { return nil }

// pingOnce sends one ICMP echo using the Windows ICMP helper API, which
// works without administrator rights and supports TTL and the DF flag.
func pingOnce(ctx context.Context, dst netip.Addr, o pingOpts) (icmpReply, error) {
	if dst.Is4() {
		return ping4(dst, o)
	}
	return ping6(dst, o)
}

func ping4(dst netip.Addr, o pingOpts) (icmpReply, error) {
	h, _, err := procIcmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return icmpReply{}, errNoICMP(err)
	}
	defer procIcmpCloseHandle.Call(h)

	data := makePayload(o.Payload)
	opt := ipOptionInfo{TTL: 128}
	if o.TTL > 0 {
		opt.TTL = uint8(o.TTL)
	}
	if o.DF {
		opt.Flags = ipFlagDF
	}
	reply := make([]byte, 64+len(data)+8+64)
	a := dst.As4()
	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	start := startWatch()
	_, _, callErr := procIcmpSendEcho.Call(h,
		uintptr(*(*uint32)(unsafe.Pointer(&a[0]))),
		dataPtr, uintptr(len(data)),
		uintptr(unsafe.Pointer(&opt)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
		uintptr(max(o.Timeout.Milliseconds(), 1)))
	elapsed := start.elapsed()
	// ICMP_ECHO_REPLY: Address(4) Status(4) RoundTripTime(4) ...
	from := netip.AddrFrom4([4]byte{reply[0], reply[1], reply[2], reply[3]})
	status := binary.LittleEndian.Uint32(reply[4:8])
	rtt := time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond
	if from == netip.IPv4Unspecified() {
		return icmpReply{Kind: localFailure(callErr)}, nil
	}
	k := statusKind(status)
	if k == replyEcho {
		// The helper API only has millisecond resolution; use our own
		// clock when it is more precise.
		if rtt == 0 || elapsed < rtt+time.Millisecond {
			rtt = elapsed
		}
	} else {
		rtt = elapsed
	}
	return icmpReply{From: from, RTT: rtt, Kind: k}, nil
}

// sockaddr_in6
type sockaddrIn6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

func ping6(dst netip.Addr, o pingOpts) (icmpReply, error) {
	h, _, err := procIcmp6CreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return icmpReply{}, errNoICMP(err)
	}
	defer procIcmpCloseHandle.Call(h)

	data := makePayload(o.Payload)
	opt := ipOptionInfo{TTL: 128}
	if o.TTL > 0 {
		opt.TTL = uint8(o.TTL)
	}
	if o.DF {
		opt.Flags = ipFlagDF
	}
	src := sockaddrIn6{Family: windows.AF_INET6}
	dsa := sockaddrIn6{Family: windows.AF_INET6, Addr: dst.As16()}
	if z := dst.Zone(); z != "" {
		if ifc, err := netInterfaceIndex(z); err == nil {
			dsa.ScopeID = uint32(ifc)
		}
	}
	reply := make([]byte, 64+len(data)+8+64)
	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	start := startWatch()
	procIcmp6SendEcho2.Call(h, 0, 0, 0,
		uintptr(unsafe.Pointer(&src)), uintptr(unsafe.Pointer(&dsa)),
		dataPtr, uintptr(len(data)),
		uintptr(unsafe.Pointer(&opt)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
		uintptr(max(o.Timeout.Milliseconds(), 1)))
	elapsed := start.elapsed()
	// ICMPV6_ECHO_REPLY: IPV6_ADDRESS_EX (packed, 26 bytes: port 2, flow 4,
	// addr 16, scope 4), Status @28, RoundTripTime @32
	var a16 [16]byte
	copy(a16[:], reply[6:22])
	from := netip.AddrFrom16(a16)
	status := binary.LittleEndian.Uint32(reply[28:32])
	if from == netip.IPv6Unspecified() {
		return icmpReply{Kind: replyTimeout}, nil
	}
	return icmpReply{From: from, RTT: elapsed, Kind: statusKind(status)}, nil
}
