//go:build !windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type icmpSock struct {
	pc    net.PacketConn
	dgram bool
	v6    bool
}

var (
	icmpModeMu sync.Mutex
	icmpMode   = map[bool]int{} // v6 -> 0 unknown, 1 dgram, 2 raw
)

// openICMP opens an ICMP socket. Unprivileged datagram sockets are preferred
// (Linux ping_group_range, macOS); raw sockets are used as fallback or when
// preferRaw is set (needed on Linux to receive TTL-exceeded for --trace).
func openICMP(v6, preferRaw bool) (*icmpSock, error) {
	fam, proto := unix.AF_INET, unix.IPPROTO_ICMP
	if v6 {
		fam, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	order := []int{unix.SOCK_DGRAM, unix.SOCK_RAW}
	if preferRaw {
		order = []int{unix.SOCK_RAW, unix.SOCK_DGRAM}
	}
	var lastErr error
	for _, typ := range order {
		fd, err := unix.Socket(fam, typ, proto)
		if err != nil {
			lastErr = err
			continue
		}
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), "icmp")
		pc, err := net.FilePacketConn(f)
		f.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return &icmpSock{pc: pc, dgram: typ == unix.SOCK_DGRAM, v6: v6}, nil
	}
	return nil, errNoICMP(lastErr)
}

func (s *icmpSock) control(fn func(fd int)) {
	if sc, ok := s.pc.(syscall.Conn); ok {
		if rc, err := sc.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) { fn(int(fd)) })
		}
	}
}

func (s *icmpSock) setTTL(ttl int) {
	s.control(func(fd int) {
		if s.v6 {
			unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		} else {
			unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	})
}

func (s *icmpSock) setDF() { s.control(func(fd int) { setDontFragment(fd, s.v6) }) }

func icmpCheck(dst netip.Addr) error {
	s, err := openICMP(dst.Is6(), false)
	if err != nil {
		return err
	}
	s.pc.Close()
	return nil
}

func pingOnce(ctx context.Context, dst netip.Addr, o pingOpts) (icmpReply, error) {
	v6 := dst.Is6()
	s, err := openICMP(v6, o.TTL > 0 && o.TTL < 64)
	if err != nil {
		return icmpReply{}, err
	}
	defer s.pc.Close()
	if o.TTL > 0 {
		s.setTTL(o.TTL)
	}
	if o.DF {
		s.setDF()
	}

	id := rand.IntN(0xffff) + 1
	seq := o.Seq & 0xffff
	var typ icmp.Type = ipv4.ICMPTypeEcho
	proto := 1
	if v6 {
		typ, proto = ipv6.ICMPTypeEchoRequest, 58
	}
	msg := icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: makePayload(o.Payload)}}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return icmpReply{}, err
	}
	var addr net.Addr
	ua := &net.UDPAddr{IP: dst.AsSlice(), Zone: dst.Zone()}
	if s.dgram {
		addr = ua
	} else {
		addr = &net.IPAddr{IP: ua.IP, Zone: ua.Zone}
	}

	deadline := time.Now().Add(o.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.pc.SetDeadline(deadline)
	start := time.Now()
	if _, err := s.pc.WriteTo(wb, addr); err != nil {
		if errors.Is(err, unix.EMSGSIZE) {
			return icmpReply{From: dst, Kind: replyTooBig, RTT: time.Since(start)}, nil
		}
		if errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENETUNREACH) {
			return icmpReply{Kind: replyUnreachable}, nil
		}
		return icmpReply{}, err
	}
	buf := make([]byte, 1500+o.Payload)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, unix.EMSGSIZE) {
				return icmpReply{From: dst, Kind: replyTooBig, RTT: time.Since(start)}, nil
			}
			return icmpReply{Kind: replyTimeout}, nil
		}
		rtt := time.Since(start)
		data := buf[:n]
		if !v6 && n >= 20 && data[0]>>4 == 4 { // raw/macOS: strip IPv4 header
			ihl := int(data[0]&0x0f) * 4
			if ihl > n {
				continue
			}
			data = data[ihl:]
		}
		m, err := icmp.ParseMessage(proto, data)
		if err != nil {
			continue
		}
		fromAddr := addrOf(from)
		switch b := m.Body.(type) {
		case *icmp.Echo:
			if (m.Type == ipv4.ICMPTypeEchoReply || m.Type == ipv6.ICMPTypeEchoReply) &&
				b.Seq == seq && (s.dgram || b.ID == id) && fromAddr.Unmap() == dst.WithZone("").Unmap() {
				return icmpReply{From: fromAddr, RTT: rtt, Kind: replyEcho}, nil
			}
		case *icmp.TimeExceeded:
			if matchInner(b.Data, v6, id, seq, s.dgram) {
				return icmpReply{From: fromAddr, RTT: rtt, Kind: replyTTLExceeded}, nil
			}
		case *icmp.DstUnreach:
			if matchInner(b.Data, v6, id, seq, s.dgram) {
				k := replyUnreachable
				if !v6 && m.Code == 4 {
					k = replyTooBig
				}
				return icmpReply{From: fromAddr, RTT: rtt, Kind: k}, nil
			}
		case *icmp.PacketTooBig:
			if matchInner(b.Data, v6, id, seq, s.dgram) {
				return icmpReply{From: fromAddr, RTT: rtt, Kind: replyTooBig}, nil
			}
		}
	}
}

// matchInner checks that the quoted packet inside an ICMP error is our echo.
func matchInner(d []byte, v6 bool, id, seq int, dgram bool) bool {
	off := 40
	if !v6 {
		if len(d) < 20 {
			return false
		}
		off = int(d[0]&0x0f) * 4
	}
	if len(d) < off+8 {
		return false
	}
	e := d[off:]
	gotID := int(binary.BigEndian.Uint16(e[4:6]))
	gotSeq := int(binary.BigEndian.Uint16(e[6:8]))
	return gotSeq == seq && (dgram || gotID == id)
}

func addrOf(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		x, _ := netip.AddrFromSlice(v.IP)
		return x.Unmap()
	case *net.IPAddr:
		x, _ := netip.AddrFromSlice(v.IP)
		return x.Unmap()
	}
	return netip.Addr{}
}
