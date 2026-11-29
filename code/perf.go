package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Performance test protocol.
//
// TCP: the client opens --threads connections, each starting with a 16-byte
// header ("ALRT", version, 3 reserved, 8-byte session id), streams data for
// --time seconds and half-closes. The listener answers with the number of
// bytes it received and the receive duration (2 x uint64), then closes.
//
// UDP: 32-byte header ("ALRU", type, reserved, stream id, session, per-stream
// seq, send time ns) followed by padding. A fin carries the total number of
// packets sent in the seq field. type 1 = data, 2 = fin, 3 = report. The listener
// answers a fin with a report: packets, bytes, duration ns, jitter ns,
// out-of-order packets.

const (
	tcpMagic  = "ALRT"
	udpMagic  = "ALRU"
	udpHdrLen = 32
	pktData   = 1
	pktFin    = 2
	pktReport = 3
)

func perfPort(cfg *Config) int {
	if cfg.TCP {
		return cfg.TCPPorts[0]
	}
	return cfg.UDPPorts[0]
}

func fmtRate(bitsPerSec float64) string {
	switch {
	case bitsPerSec >= 1e9:
		return fmt.Sprintf("%.2f Gbit/s", bitsPerSec/1e9)
	case bitsPerSec >= 1e6:
		return fmt.Sprintf("%.2f Mbit/s", bitsPerSec/1e6)
	case bitsPerSec >= 1e3:
		return fmt.Sprintf("%.2f Kbit/s", bitsPerSec/1e3)
	}
	return fmt.Sprintf("%.0f bit/s", bitsPerSec)
}

func fmtBytes(b float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for b >= 1024 && i < len(units)-1 {
		b /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", b, units[i])
}

func rate(bytes uint64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds()
}

func stamp() string { return time.Now().Format("15:04:05") }

// ===================== listener =====================

func runListen(ctx context.Context, cfg *Config, st *style) error {
	port := perfPort(cfg)
	if cfg.TCP {
		return listenTCP(ctx, cfg, st, port)
	}
	return listenUDP(ctx, cfg, st, port)
}

type tcpSession struct {
	peer    string
	active  int
	streams int
	bytes   uint64
	start   time.Time
	end     time.Time
}

func listenTCP(ctx context.Context, cfg *Config, st *style, port int) error {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s on tcp port %s %s\n", st.e(cBold, "listening"), st.e(cCyan, strconv.Itoa(port)), st.e(cDim, "(Ctrl+C to stop)"))
	go func() { <-ctx.Done(); ln.Close() }()

	var mu sync.Mutex
	sessions := map[uint64]*tcpSession{}
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			peer, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			hdr := make([]byte, 16)
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, hdr); err != nil || string(hdr[:4]) != tcpMagic {
				n, _ := io.Copy(io.Discard, c)
				fmt.Printf("%s %s raw connection, %s received\n", st.c(cDim, stamp()), st.c(cCyan, peer), fmtBytes(float64(n)))
				return
			}
			c.SetReadDeadline(time.Time{})
			sid := binary.BigEndian.Uint64(hdr[8:])
			mu.Lock()
			s := sessions[sid]
			if s == nil {
				s = &tcpSession{peer: peer, start: time.Now()}
				sessions[sid] = s
				fmt.Printf("%s %s test started\n", st.c(cDim, stamp()), st.c(cCyan, peer))
			}
			s.active++
			s.streams++
			mu.Unlock()

			start := time.Now()
			buf := make([]byte, 128<<10)
			var n uint64
			for {
				k, err := c.Read(buf)
				n += uint64(k)
				if err != nil {
					break
				}
			}
			d := time.Since(start)
			resp := make([]byte, 16)
			binary.BigEndian.PutUint64(resp, n)
			binary.BigEndian.PutUint64(resp[8:], uint64(d))
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			c.Write(resp)

			mu.Lock()
			s.active--
			s.bytes += n
			s.end = time.Now()
			if s.active == 0 {
				delete(sessions, sid)
				dur := s.end.Sub(s.start)
				fmt.Printf("%s %s %d stream(s): %s in %s = %s\n", st.c(cDim, stamp()), st.c(cCyan, s.peer), s.streams,
					fmtBytes(float64(s.bytes)), dur.Round(time.Millisecond), st.c(cGreen+cBold, fmtRate(rate(s.bytes, dur))))
			}
			mu.Unlock()
		}(c)
	}
}

type udpSession struct {
	peer        string
	packets     uint64
	bytes       uint64
	first, last time.Time
	maxSeq      map[uint16]uint64 // per client stream
	ooo         uint64
	jitter      float64 // ns
	prevTransit float64
	hasPrev     bool
	reported    []byte
	finAt       time.Time
}

func listenUDP(ctx context.Context, cfg *Config, st *style, port int) error {
	pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		uc.SetReadBuffer(8 << 20)
	}
	fmt.Fprintf(os.Stderr, "%s on udp port %s %s\n", st.e(cBold, "listening"), st.e(cCyan, strconv.Itoa(port)), st.e(cDim, "(Ctrl+C to stop)"))
	go func() { <-ctx.Done(); pc.Close() }()

	var mu sync.Mutex
	sessions := map[uint64]*udpSession{}
	var wg sync.WaitGroup
	for i := 0; i < cfg.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 65536)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				now := time.Now()
				if n < udpHdrLen || string(buf[:4]) != udpMagic {
					continue
				}
				typ := buf[4]
				sid := binary.BigEndian.Uint64(buf[8:])
				seq := binary.BigEndian.Uint64(buf[16:])
				sent := int64(binary.BigEndian.Uint64(buf[24:]))
				mu.Lock()
				s := sessions[sid]
				if s == nil {
					if typ != pktData {
						mu.Unlock()
						continue
					}
					peer, _, _ := net.SplitHostPort(from.String())
					s = &udpSession{peer: peer, first: now, maxSeq: map[uint16]uint64{}}
					sessions[sid] = s
					fmt.Printf("%s %s test started\n", st.c(cDim, stamp()), st.c(cCyan, peer))
				}
				switch typ {
				case pktData:
					if s.reported != nil {
						break
					}
					s.packets++
					s.bytes += uint64(n)
					s.last = now
					stream := binary.BigEndian.Uint16(buf[6:])
					if seq < s.maxSeq[stream] {
						s.ooo++
					} else {
						s.maxSeq[stream] = seq
					}
					transit := float64(now.UnixNano() - sent)
					if s.hasPrev {
						d := math.Abs(transit - s.prevTransit)
						s.jitter += (d - s.jitter) / 16
					}
					s.prevTransit, s.hasPrev = transit, true
				case pktFin:
					if s.reported == nil {
						dur := s.last.Sub(s.first)
						r := make([]byte, udpHdrLen+40)
						copy(r, udpMagic)
						r[4] = pktReport
						binary.BigEndian.PutUint64(r[8:], sid)
						binary.BigEndian.PutUint64(r[32:], s.packets)
						binary.BigEndian.PutUint64(r[40:], s.bytes)
						binary.BigEndian.PutUint64(r[48:], uint64(dur))
						binary.BigEndian.PutUint64(r[56:], uint64(s.jitter))
						binary.BigEndian.PutUint64(r[64:], s.ooo)
						s.reported, s.finAt = r, now
						sentPkts := seq // fin carries the total number of packets sent
						loss := 0.0
						if sentPkts > 0 && sentPkts >= s.packets {
							loss = 100 * float64(sentPkts-s.packets) / float64(sentPkts)
						}
						fmt.Printf("%s %s %s in %s = %s  loss %.2f%% (%d/%d)  jitter %s\n", st.c(cDim, stamp()), st.c(cCyan, s.peer),
							fmtBytes(float64(s.bytes)), dur.Round(time.Millisecond), st.c(cGreen+cBold, fmtRate(rate(s.bytes, dur))),
							loss, sentPkts-min(sentPkts, s.packets), sentPkts, fmtRTT(time.Duration(s.jitter)))
					}
					pc.WriteTo(s.reported, from)
				}
				// forget finished sessions after a while
				for k, v := range sessions {
					if v.reported != nil && now.Sub(v.finAt) > 30*time.Second {
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return nil
}

// ===================== client =====================

func runTest(ctx context.Context, cfg *Config, st *style) error {
	addrs, err := expandTargets(cfg.Targets)
	if err != nil {
		return err
	}
	dst := addrs[0]
	port := perfPort(cfg)
	var sidb [8]byte
	rand.Read(sidb[:])
	sid := binary.BigEndian.Uint64(sidb[:])
	proto := "tcp"
	if cfg.UDP {
		proto = "udp"
	}
	fmt.Fprintf(os.Stderr, "%s %s %s port %d, %d stream(s), %s\n", st.e(cBold, "testing"), proto,
		st.e(cCyan, dst.String()), port, cfg.Threads, cfg.Duration)
	if cfg.TCP {
		return testTCP(ctx, cfg, st, dst, port, sid)
	}
	return testUDP(ctx, cfg, st, hostPort(dst, port), sid, dst.Is6())
}

// ticker prints per-second throughput while a test is running.
func intervalReporter(ctx context.Context, st *style, counter *atomic.Uint64, label string) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		var prev uint64
		sec := 0
		for {
			select {
			case <-t.C:
				sec++
				cur := counter.Load()
				fmt.Printf("%s %s %s\n", st.c(cDim, fmt.Sprintf("[%3ds]", sec)), label, st.c(cGreen, fmtRate(float64(cur-prev)*8)))
				prev = cur
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() { close(done); <-finished }
}

func testTCP(ctx context.Context, cfg *Config, st *style, dst netip.Addr, port int, sid uint64) error {
	var sent atomic.Uint64
	var recvTotal atomic.Uint64
	var dialSum atomic.Int64
	var maxRecvDur atomic.Int64
	errs := make(chan error, cfg.Threads)
	conns := make([]net.Conn, 0, cfg.Threads)
	for i := 0; i < cfg.Threads; i++ {
		start := time.Now()
		c, err := tcpDialer(&Config{Timeout: 5 * time.Second, MTU: cfg.MTU}, dst).DialContext(ctx, "tcp", hostPort(dst, port))
		if err != nil {
			for _, c := range conns {
				c.Close()
			}
			return fmt.Errorf("connect: %w", err)
		}
		dialSum.Add(int64(time.Since(start)))
		conns = append(conns, c)
	}
	fmt.Printf("connected, avg connect time %s\n", st.c(cYellow, fmtRTT(time.Duration(dialSum.Load()/int64(cfg.Threads)))))

	tctx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	stopTicker := intervalReporter(tctx, st, &sent, "sent")
	start := time.Now()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			hdr := make([]byte, 16)
			copy(hdr, tcpMagic)
			hdr[4] = 1
			binary.BigEndian.PutUint64(hdr[8:], sid)
			if _, err := c.Write(hdr); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, 128<<10)
			rand.Read(buf)
			go func() { <-tctx.Done(); c.SetWriteDeadline(time.Now()) }()
			for tctx.Err() == nil {
				n, err := c.Write(buf)
				sent.Add(uint64(n))
				if err != nil {
					break
				}
			}
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetWriteDeadline(time.Time{})
				tc.CloseWrite()
			}
			resp := make([]byte, 16)
			c.SetReadDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.ReadFull(c, resp); err == nil {
				recvTotal.Add(binary.BigEndian.Uint64(resp))
				d := int64(binary.BigEndian.Uint64(resp[8:]))
				for {
					cur := maxRecvDur.Load()
					if d <= cur || maxRecvDur.CompareAndSwap(cur, d) {
						break
					}
				}
			}
		}(c)
	}
	wg.Wait()
	stopTicker()
	elapsed := time.Since(start)
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	s := sent.Load()
	fmt.Println()
	fmt.Printf("%s %s in %s = %s\n", st.c(cBold, "sent    "), fmtBytes(float64(s)), elapsed.Round(time.Millisecond), st.c(cGreen+cBold, fmtRate(rate(s, elapsed))))
	if r := recvTotal.Load(); r > 0 {
		d := time.Duration(maxRecvDur.Load())
		fmt.Printf("%s %s in %s = %s\n", st.c(cBold, "received"), fmtBytes(float64(r)), d.Round(time.Millisecond), st.c(cGreen+cBold, fmtRate(rate(r, d))))
	} else {
		fmt.Println(st.c(cYellow, "no report from listener (is it alleria --listen?)"))
	}
	return nil
}

func testUDP(ctx context.Context, cfg *Config, st *style, addr string, sid uint64, v6 bool) error {
	size := 1472
	if v6 {
		size = 1452
	}
	if cfg.MTU > 0 {
		size = cfg.MTU - 28
		if v6 {
			size = cfg.MTU - 48
		}
	}
	size = max(size, udpHdrLen)

	conns := make([]*net.UDPConn, cfg.Threads)
	for i := range conns {
		c, err := net.Dial("udp", addr)
		if err != nil {
			return err
		}
		conns[i] = c.(*net.UDPConn)
		conns[i].SetWriteBuffer(4 << 20)
		defer c.Close()
	}
	var packets atomic.Uint64
	var sent atomic.Uint64
	tctx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	stopTicker := intervalReporter(tctx, st, &sent, "sent")
	start := time.Now()
	perStream := 0.0
	if cfg.RateMbps > 0 {
		perStream = cfg.RateMbps * 1e6 / 8 / float64(cfg.Threads) // bytes/s
	}
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func(stream int, c *net.UDPConn) {
			defer wg.Done()
			pkt := make([]byte, size)
			rand.Read(pkt)
			copy(pkt, udpMagic)
			pkt[4], pkt[5] = pktData, 0
			binary.BigEndian.PutUint16(pkt[6:], uint16(stream))
			binary.BigEndian.PutUint64(pkt[8:], sid)
			var mine, seq uint64
			for tctx.Err() == nil {
				binary.BigEndian.PutUint64(pkt[16:], seq+1)
				binary.BigEndian.PutUint64(pkt[24:], uint64(time.Now().UnixNano()))
				n, err := c.Write(pkt)
				if err != nil {
					time.Sleep(time.Millisecond) // e.g. ENOBUFS / refused
					continue
				}
				seq++
				packets.Add(1)
				mine += uint64(n)
				sent.Add(uint64(n))
				if perStream > 0 {
					ahead := time.Duration(float64(mine)/perStream*1e9) - time.Since(start)
					if ahead > time.Millisecond {
						time.Sleep(ahead)
					}
				}
			}
		}(i, c)
	}
	wg.Wait()
	stopTicker()
	elapsed := time.Since(start)
	total := packets.Load()

	// fin / report exchange
	fin := make([]byte, udpHdrLen)
	copy(fin, udpMagic)
	fin[4] = pktFin
	binary.BigEndian.PutUint64(fin[8:], sid)
	binary.BigEndian.PutUint64(fin[16:], total)
	c := conns[0]
	var report []byte
	buf := make([]byte, 2048)
	for i := 0; i < 10 && report == nil; i++ {
		c.Write(fin)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if n >= udpHdrLen+40 && string(buf[:4]) == udpMagic && buf[4] == pktReport && binary.BigEndian.Uint64(buf[8:]) == sid {
				report = buf[:n]
				break
			}
		}
	}
	s := sent.Load()
	fmt.Println()
	fmt.Printf("%s %s, %d packets of %d bytes in %s = %s\n", st.c(cBold, "sent    "), fmtBytes(float64(s)), total, size,
		elapsed.Round(time.Millisecond), st.c(cGreen+cBold, fmtRate(rate(s, elapsed))))
	if report == nil {
		fmt.Println(st.c(cYellow, "no report from listener (is it alleria --listen --udp?)"))
		return nil
	}
	pk := binary.BigEndian.Uint64(report[32:])
	by := binary.BigEndian.Uint64(report[40:])
	d := time.Duration(binary.BigEndian.Uint64(report[48:]))
	jit := time.Duration(binary.BigEndian.Uint64(report[56:]))
	ooo := binary.BigEndian.Uint64(report[64:])
	lost := total - min(total, pk)
	loss := 0.0
	if total > 0 {
		loss = 100 * float64(lost) / float64(total)
	}
	lossColor := cGreen
	if loss > 1 {
		lossColor = cRed
	} else if loss > 0 {
		lossColor = cYellow
	}
	fmt.Printf("%s %s, %d packets in %s = %s\n", st.c(cBold, "received"), fmtBytes(float64(by)), pk, d.Round(time.Millisecond),
		st.c(cGreen+cBold, fmtRate(rate(by, d))))
	fmt.Printf("%s %s (%d lost), jitter %s, out-of-order %d\n", st.c(cBold, "loss    "), st.c(lossColor, fmt.Sprintf("%.2f%%", loss)), lost,
		fmtRTT(jit), ooo)
	return nil
}
