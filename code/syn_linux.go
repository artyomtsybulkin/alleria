//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type synKey struct {
	ip   netip.Addr
	port uint16
}

// synScanner sends raw TCP SYN segments and listens for SYN/ACK or RST.
// The kernel answers SYN/ACKs with RST itself (no socket owns the port),
// so connections are never completed: a classic half-open scan.
type synScanner struct {
	fd      int
	srcPort uint16
	mu      sync.Mutex
	waiters map[synKey]chan portState
	srcs    map[netip.Addr]netip.Addr
	stop    atomic.Bool
	done    chan struct{}
}

func newSynScanner() (*synScanner, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval(int64(200 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	s := &synScanner{fd: fd, srcPort: uint16(40000 + rand.IntN(20000)),
		waiters: map[synKey]chan portState{}, srcs: map[netip.Addr]netip.Addr{}, done: make(chan struct{})}
	go s.recvLoop()
	return s, nil
}

func (s *synScanner) close() {
	s.stop.Store(true)
	<-s.done
	unix.Close(s.fd)
}

func (s *synScanner) recvLoop() {
	defer close(s.done)
	buf := make([]byte, 1500)
	for !s.stop.Load() {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil || n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+14 {
			continue
		}
		tcp := buf[ihl:n]
		if binary.BigEndian.Uint16(tcp[2:4]) != s.srcPort {
			continue
		}
		src := netip.AddrFrom4([4]byte{buf[12], buf[13], buf[14], buf[15]})
		key := synKey{src, binary.BigEndian.Uint16(tcp[0:2])}
		flags := tcp[13]
		var st portState
		switch {
		case flags&0x12 == 0x12:
			st = stateOpen
		case flags&0x04 != 0:
			st = stateClosed
		default:
			continue
		}
		s.mu.Lock()
		if ch, ok := s.waiters[key]; ok {
			select {
			case ch <- st:
			default:
			}
		}
		s.mu.Unlock()
	}
}

func (s *synScanner) source(dst netip.Addr) (netip.Addr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.srcs[dst]; ok {
		return a, true
	}
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return netip.Addr{}, false
	}
	a, _ := netip.AddrFromSlice(c.LocalAddr().(*net.UDPAddr).IP)
	c.Close()
	s.srcs[dst] = a.Unmap()
	return a.Unmap(), true
}

// probe returns ok=false when the target cannot be SYN-scanned (IPv6).
func (s *synScanner) probe(ctx context.Context, dst netip.Addr, port int, timeout time.Duration) (PortResult, bool) {
	if !dst.Is4() {
		return PortResult{}, false
	}
	src, ok := s.source(dst)
	if !ok {
		return PortResult{Port: port, state: stateUnreachable, State: stateUnreachable.String()}, true
	}
	key := synKey{dst, uint16(port)}
	ch := make(chan portState, 1)
	s.mu.Lock()
	s.waiters[key] = ch
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.waiters, key); s.mu.Unlock() }()

	pkt := make([]byte, 24)
	binary.BigEndian.PutUint16(pkt[0:], s.srcPort)
	binary.BigEndian.PutUint16(pkt[2:], uint16(port))
	binary.BigEndian.PutUint32(pkt[4:], rand.Uint32())
	pkt[12] = 6 << 4 // data offset: 6 words
	pkt[13] = 0x02   // SYN
	binary.BigEndian.PutUint16(pkt[14:], 1024)
	copy(pkt[20:], []byte{2, 4, 0x05, 0xb4}) // MSS 1460
	binary.BigEndian.PutUint16(pkt[16:], tcpChecksum(src, dst, pkt))

	r := PortResult{Port: port, state: stateFiltered}
	start := time.Now()
	sa := &unix.SockaddrInet4{Addr: dst.As4()}
attempts:
	for attempt := 0; attempt < 2; attempt++ {
		if err := unix.Sendto(s.fd, pkt, 0, sa); err != nil {
			r.state = stateUnreachable
			break
		}
		select {
		case st := <-ch:
			r.state, r.RTT = st, time.Since(start)
			break attempts
		case <-time.After(timeout):
		case <-ctx.Done():
			break attempts
		}
	}
	r.State = r.state.String()
	return r, true
}

func tcpChecksum(src, dst netip.Addr, seg []byte) uint16 {
	var sum uint32
	s4, d4 := src.As4(), dst.As4()
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(s4[:])
	add(d4[:])
	sum += 6 + uint32(len(seg))
	add(seg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
