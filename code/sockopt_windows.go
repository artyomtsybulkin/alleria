//go:build windows

package main

import "golang.org/x/sys/windows"

const tcpMaxSeg = 4 // TCP_MAXSEG (ws2ipdef.h)

func setMSS(fd uintptr, mss int) {
	windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, tcpMaxSeg, mss)
}

func isRefusedErrno(n uintptr) bool {
	return n == 10061 || n == 10054 // WSAECONNREFUSED, WSAECONNRESET
}
