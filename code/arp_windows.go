//go:build windows

package main

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetIpNetTable = modIphlpapi.NewProc("GetIpNetTable")

// arpTable reads the IPv4 neighbour cache (GetIpNetTable).
func arpTable() map[netip.Addr]net.HardwareAddr {
	out := map[netip.Addr]net.HardwareAddr{}
	var size uint32
	r, _, _ := procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size == 0 {
		return out
	}
	buf := make([]byte, size)
	r, _, _ = procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return out
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = 24 // MIB_IPNETROW
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		macLen := *(*uint32)(unsafe.Pointer(&row[4]))
		typ := *(*uint32)(unsafe.Pointer(&row[20]))
		if typ != 3 && typ != 4 || macLen != 6 { // dynamic or static only
			continue
		}
		mac := net.HardwareAddr(append([]byte(nil), row[8:14]...))
		ip := netip.AddrFrom4([4]byte{row[16], row[17], row[18], row[19]})
		if usableMAC(mac) {
			out[ip] = mac
		}
	}
	return out
}
