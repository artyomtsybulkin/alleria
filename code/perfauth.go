package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const keyAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// generateKey returns a random 32-character key for --listen --key.
func generateKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	for i := range b {
		b[i] = keyAlphabet[int(b[i])%len(keyAlphabet)]
	}
	return string(b)
}

func mac256(key string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, []byte(key))
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// tcpHeader builds the 56-byte TCP test header, authenticated when key != "".
func tcpHeader(key string, sid uint64) []byte {
	h := make([]byte, tcpHdrLen)
	copy(h, tcpMagic)
	h[4] = 2 // protocol version
	binary.BigEndian.PutUint64(h[8:], sid)
	binary.BigEndian.PutUint64(h[16:], uint64(time.Now().UnixNano()))
	if key != "" {
		h[5] = 1
		copy(h[24:], mac256(key, h[:24]))
	}
	return h
}

// tcpHeaderValid checks a client header against the listener key: the HMAC
// must match and the timestamp must be within 5 minutes.
func tcpHeaderValid(key string, h []byte) bool {
	if len(h) != tcpHdrLen || h[4] != 2 {
		return false
	}
	if key == "" {
		return true
	}
	ts := time.Unix(0, int64(binary.BigEndian.Uint64(h[16:])))
	if d := time.Since(ts); d > 5*time.Minute || d < -5*time.Minute {
		return false
	}
	return h[5] == 1 && hmac.Equal(h[24:56], mac256(key, h[:24]))
}

// udpToken is the per-session authenticator carried by every UDP packet.
func udpToken(key string, sid uint64) [16]byte {
	var t [16]byte
	if key == "" {
		return t
	}
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], sid)
	copy(t[:], mac256(key, []byte("alleria-udp"), s[:]))
	return t
}

// udpHello registers the session with the listener and checks the key.
func udpHello(c *net.UDPConn, sid uint64, token [16]byte) error {
	hello := make([]byte, udpHdrLen)
	copy(hello, udpMagic)
	hello[4] = pktHello
	binary.BigEndian.PutUint64(hello[8:], sid)
	copy(hello[32:48], token[:])
	buf := make([]byte, 2048)
	for i := 0; i < 6; i++ {
		if _, err := c.Write(hello); err != nil {
			return err
		}
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		for {
			n, err := c.Read(buf)
			if err != nil {
				if isRefused(err) {
					return errors.New("port closed: no listener (start alleria --listen --udp)")
				}
				break
			}
			if n < udpHdrLen || string(buf[:4]) != udpMagic || binary.BigEndian.Uint64(buf[8:]) != sid {
				continue
			}
			c.SetReadDeadline(time.Time{})
			switch buf[4] {
			case pktHelloOK:
				return nil
			case pktAuthNo:
				return fmt.Errorf("listener requires a matching --key (the key is shown by alleria --listen)")
			}
		}
	}
	return errors.New("no answer from listener (is it alleria --listen --udp, firewall?)")
}
