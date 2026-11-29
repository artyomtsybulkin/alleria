//go:build !windows

package main

func isRefusedErrno(uintptr) bool { return false }
