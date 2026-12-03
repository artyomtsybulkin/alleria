package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

type portState int

const (
	stateFiltered portState = iota // no answer
	stateOpen
	stateClosed       // RST / ICMP port unreachable: host is alive
	stateOpenFiltered // UDP: no answer, cannot tell
	stateUnreachable  // host/net unreachable
)

func (s portState) String() string {
	return [...]string{"filtered", "open", "closed", "open|filtered", "unreachable"}[s]
}

type PortResult struct {
	Port    int           `json:"port"`
	State   string        `json:"state"`
	Service string        `json:"service,omitempty"`
	Product string        `json:"product,omitempty"`
	RTT     time.Duration `json:"-"`
	state   portState
}

func isRefused(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.ECONNREFUSED || errno == syscall.ECONNRESET || isRefusedErrno(uintptr(errno))
	}
	return false
}

func isUnreachable(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch uintptr(errno) {
		case 10065, 10051: // WSAEHOSTUNREACH, WSAENETUNREACH
			return true
		}
		return errno == syscall.EHOSTUNREACH || errno == syscall.ENETUNREACH
	}
	return false
}

func hostPort(a netip.Addr, port int) string {
	return net.JoinHostPort(a.String(), strconv.Itoa(port))
}

func tcpDialer(cfg *Config, dst netip.Addr) *net.Dialer {
	d := &net.Dialer{Timeout: cfg.Timeout}
	if cfg.MTU > 0 {
		mss := cfg.MTU - 40
		if dst.Is6() {
			mss = cfg.MTU - 60
		}
		mss = max(mss, 88)
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) { setMSS(fd, mss) })
		}
	}
	return d
}

// probeTCP performs a full connect() probe. With abortive set the socket is
// closed with RST instead of FIN (used as SYN-scan fallback).
func probeTCP(ctx context.Context, cfg *Config, dst netip.Addr, port int, abortive bool) PortResult {
	r := PortResult{Port: port}
	start := startWatch()
	c, err := tcpDialer(cfg, dst).DialContext(ctx, "tcp", hostPort(dst, port))
	r.RTT = start.elapsed()
	switch {
	case err == nil:
		r.state = stateOpen
		if tc, ok := c.(*net.TCPConn); ok && abortive {
			tc.SetLinger(0)
		}
		c.Close()
	case isRefused(err):
		r.state = stateClosed
	case isUnreachable(err):
		r.state = stateUnreachable
	default:
		r.state = stateFiltered
	}
	r.State = r.state.String()
	return r
}

// probeUDP sends a protocol-specific payload and waits for an answer.
// A reply means open, an ICMP port-unreachable (reported as connection
// refused/reset on a connected socket) means closed.
func probeUDP(ctx context.Context, cfg *Config, dst netip.Addr, port int) PortResult {
	r := PortResult{Port: port, state: stateOpenFiltered}
	timeout := max(cfg.Timeout, 500*time.Millisecond)
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		d := net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "udp", hostPort(dst, port))
		if err != nil {
			r.state = stateUnreachable
			break
		}
		start := startWatch()
		c.SetDeadline(time.Now().Add(timeout))
		_, err = c.Write(udpPayload(port))
		if err == nil {
			buf := make([]byte, 2048)
			var n int
			n, err = c.Read(buf)
			if err == nil && n > 0 {
				r.state = stateOpen
				r.RTT = start.elapsed()
				r.Service = udpService(port, buf[:n])
			}
		}
		c.Close()
		if err != nil && isRefused(err) {
			r.state = stateClosed
			r.RTT = start.elapsed()
		}
		if r.state != stateOpenFiltered {
			break
		}
	}
	if r.Service == "" && r.state != stateClosed {
		r.Service = wellKnownUDP[port]
	}
	r.State = r.state.String()
	return r
}

func udpPayload(port int) []byte {
	switch port {
	case 53, 5353: // DNS query: version.bind CH TXT is noisy, use ". IN NS"
		b := []byte{0x13, 0x37, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
		return b
	case 123: // NTP v3 client request
		b := make([]byte, 48)
		b[0] = 0x1b
		return b
	case 161: // SNMPv1 get sysDescr.0, community "public"
		return []byte{0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
			0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
			0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00}
	case 137: // NetBIOS node status request
		b := []byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 'C', 'K'}
		for i := 0; i < 30; i++ {
			b = append(b, 'A')
		}
		return append(b, 0x00, 0x00, 0x21, 0x00, 0x01)
	case 1900:
		return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	case 443, 4433, 8443: // QUIC long header with a reserved version -> Version Negotiation
		b := make([]byte, 1200)
		b[0] = 0xc0
		binary.BigEndian.PutUint32(b[1:5], 0x1a2a3a4a)
		b[5] = 8
		rand.Read(b[6:14])
		b[14] = 8
		rand.Read(b[15:23])
		return b
	case 67: // DHCP discover (replies normally go to port 68, so expect open|filtered)
		b := make([]byte, 240)
		b[0], b[1], b[2] = 1, 1, 6
		rand.Read(b[4:8])
		copy(b[236:], []byte{99, 130, 83, 99})
		return append(b, 53, 1, 1, 255)
	case 69: // TFTP read request
		return []byte("\x00\x01alleria\x00octet\x00")
	case 500: // IKE: minimal header, responders usually answer with notify
		b := make([]byte, 28)
		rand.Read(b[:8])
		b[16], b[17], b[18] = 0x01, 0x10, 0x02
		binary.BigEndian.PutUint32(b[24:], 28)
		return b
	case 3478, 3479, 19302: // STUN Binding Request (RFC 5389)
		b := make([]byte, 20)
		b[1] = 0x01
		binary.BigEndian.PutUint32(b[4:], 0x2112A442)
		rand.Read(b[8:20])
		return b
	case 111, 2049: // ONC RPC NULL call to portmapper (100000) / NFS (100003)
		b := make([]byte, 40)
		rand.Read(b[:4])
		binary.BigEndian.PutUint32(b[8:], 2) // RPC version
		prog, vers := uint32(100000), uint32(2)
		if port == 2049 {
			prog, vers = 100003, 3
		}
		binary.BigEndian.PutUint32(b[12:], prog)
		binary.BigEndian.PutUint32(b[16:], vers)
		return b // procedure 0, AUTH_NULL credentials and verifier
	case 389: // CLDAP rootDSE search (objectClass=*)
		return []byte{0x30, 0x25, 0x02, 0x01, 0x01, 0x63, 0x20, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00,
			0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00, 0x87, 0x0b,
			'o', 'b', 'j', 'e', 'c', 't', 'c', 'l', 'a', 's', 's', 0x30, 0x00}
	case 520: // RIPv2 request for the whole routing table
		b := make([]byte, 24)
		b[0], b[1] = 1, 2
		b[23] = 16
		return b
	case 521: // RIPng request for the whole routing table
		b := make([]byte, 24)
		b[0], b[1] = 1, 1
		b[23] = 16
		return b
	case 1194: // OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 (no tls-auth)
		b := make([]byte, 14)
		b[0] = 0x38
		rand.Read(b[1:9])
		return b
	case 5060:
		return []byte("OPTIONS sip:alleria SIP/2.0\r\nVia: SIP/2.0/UDP 0.0.0.0:5060\r\nFrom: <sip:a@a>;tag=1\r\nTo: <sip:a@a>\r\nCall-ID: 1@alleria\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	}
	return []byte("\r\n\r\n")
}

func udpService(port int, resp []byte) string {
	switch {
	case port == 443 || port == 4433 || port == 8443:
		if len(resp) > 5 && resp[0]&0x80 != 0 && binary.BigEndian.Uint32(resp[1:5]) == 0 {
			return "quic"
		}
	case len(resp) >= 20 && resp[0] == 0x01 && (resp[1] == 0x01 || resp[1] == 0x11) &&
		binary.BigEndian.Uint32(resp[4:8]) == 0x2112A442:
		return "stun"
	case port == 1194 && len(resp) > 0 && resp[0]>>3 == 8:
		return "openvpn"
	case len(resp) > 8 && string(resp[:8]) == "SIP/2.0 ":
		return "sip"
	case len(resp) > 9 && string(resp[:9]) == "HTTP/1.1 " && port == 1900:
		return "ssdp"
	}
	return wellKnownUDP[port]
}
