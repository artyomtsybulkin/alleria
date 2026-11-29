//go:build !linux

package main

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

type synScanner struct{}

func newSynScanner() (*synScanner, error) {
	return nil, errors.New("raw SYN packets are only supported on Linux")
}

func (s *synScanner) close() {}

func (s *synScanner) probe(context.Context, netip.Addr, int, time.Duration) (PortResult, bool) {
	return PortResult{}, false
}
