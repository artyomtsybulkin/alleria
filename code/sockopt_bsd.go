//go:build !linux && !windows

package main

import "golang.org/x/sys/unix"

const (
	ipDontFrag   = 28 // IP_DONTFRAG (darwin, freebsd)
	ipv6DontFrag = 62 // IPV6_DONTFRAG
)

func setDontFragment(fd int, v6 bool) {
	if v6 {
		unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, ipv6DontFrag, 1)
		return
	}
	unix.SetsockoptInt(fd, unix.IPPROTO_IP, ipDontFrag, 1)
}

func setMSS(fd uintptr, mss int) {
	unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
}
