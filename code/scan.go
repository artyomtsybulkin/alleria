package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HostResult collects everything learned about one target.
type HostResult struct {
	mu sync.Mutex

	Addr   netip.Addr
	FQDN   string
	MAC    string
	Vendor string
	Alive  bool
	Via    string // what proved the host alive

	Sent, Recv     int
	rttSum, rttMin time.Duration
	rttMax         time.Duration
	pingNote       string // e.g. "fragmentation-needed"

	probeRTTSum time.Duration
	probeRTTN   int

	TCP []PortResult
	UDP []PortResult

	order int
}

func (h *HostResult) avgRTT() (time.Duration, bool) {
	if h.Recv > 0 {
		return h.rttSum / time.Duration(h.Recv), true
	}
	if h.probeRTTN > 0 {
		return h.probeRTTSum / time.Duration(h.probeRTTN), true
	}
	return 0, false
}

func (h *HostResult) loss() float64 {
	if h.Sent == 0 {
		return 0
	}
	return 100 * float64(h.Sent-h.Recv) / float64(h.Sent)
}

func (h *HostResult) markAlive(via string) {
	if !h.Alive {
		h.Alive, h.Via = true, via
	}
}

type scanner struct {
	cfg      *Config
	st       *style
	hosts    []*HostResult
	sem      chan struct{}
	syn      *synScanner
	pingOpt  pingOpts
	interval time.Duration
	prog     *progress
	recentMu sync.Mutex
	recent   []*HostResult
	seq      atomic.Uint32
	ifMACs   map[netip.Addr]net.HardwareAddr
	icmpOK   bool // ICMP usable for host discovery
}

func runScan(ctx context.Context, cfg *Config, st *style) error {
	targets := cfg.Targets
	if len(targets) == 0 {
		p, note, err := defaultNetwork()
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, st.e(cDim, fmt.Sprintf("no target given, scanning %s (%s)", p, note)))
		targets = []string{p.String()}
	}
	addrs, err := expandTargets(targets)
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no hosts to scan")
	}
	if !cfg.Ping && !cfg.TCP && !cfg.UDP {
		cfg.Ping = true
	}
	if cfg.Ping {
		if err := icmpCheck(addrs[0]); err != nil {
			if !cfg.TCP && !cfg.UDP {
				return err
			}
			fmt.Fprintln(os.Stderr, st.e(cYellow, "warning: "+err.Error()+"; continuing without ping"))
			cfg.Ping = false
		}
	}

	s := &scanner{cfg: cfg, st: st, ifMACs: interfaceMACs()}
	s.icmpOK = cfg.Ping || icmpCheck(addrs[0]) == nil
	for i, a := range addrs {
		s.hosts = append(s.hosts, &HostResult{Addr: a, order: i})
	}

	threads := cfg.Threads
	conc := threads * 16
	if cfg.Syn {
		conc = threads
		syn, err := newSynScanner()
		if err != nil {
			fmt.Fprintln(os.Stderr, st.e(cYellow, fmt.Sprintf(
				"note: %v; using connect scan with abortive (RST) close instead", err)))
		} else {
			s.syn = syn
			defer syn.close()
		}
	}
	s.sem = make(chan struct{}, conc)

	s.pingOpt = pingOpts{Payload: 32, Timeout: cfg.Timeout}
	if cfg.MTU > 0 {
		s.pingOpt.DF = true
		s.pingOpt.Payload = -1 // per destination, see pingHost
	}
	s.interval = cfg.Interval
	infinite := cfg.Ping && cfg.Count == 0
	if !cfg.intervalSet {
		s.interval = 100 * time.Millisecond
		if infinite || len(addrs) == 1 {
			s.interval = time.Second
		}
	}

	hostWorkers := conc
	switch {
	case infinite:
		if len(addrs) > 4096 {
			return fmt.Errorf("--count 0 (infinite) supports at most 4096 hosts")
		}
		hostWorkers = len(addrs)
		s.sem = make(chan struct{}, max(conc, len(addrs)))
	case cfg.Sync:
		hostWorkers = 1
	}

	s.prog = newProgress(st, len(addrs), infinite, s.liveLines)
	s.prog.run()
	start := time.Now()

	jobs := make(chan *HostResult)
	var wg sync.WaitGroup
	for i := 0; i < min(hostWorkers, len(addrs)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				s.scanHost(ctx, h)
			}
		}()
	}
feed:
	for _, h := range s.hosts {
		select {
		case jobs <- h:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	s.applyARP()
	s.prog.finish()
	elapsed := time.Since(start)

	var up []*HostResult
	for _, h := range s.hosts {
		// hosts that only answered "fragmentation needed" are listed too:
		// that is the result an --mtu test is looking for
		if h.Alive || h.pingNote != "" {
			up = append(up, h)
		}
	}
	if !cfg.NoDNS {
		resolveNames(up, 64)
	}
	sort.SliceStable(up, func(i, j int) bool { return up[i].order < up[j].order })

	switch {
	case cfg.JSON:
		return writeJSON(os.Stdout, cfg, up)
	case cfg.CSV:
		return writeCSV(os.Stdout, cfg, up)
	}
	writeTable(os.Stdout, cfg, st, up)
	alive := 0
	for _, h := range up {
		if h.Alive {
			alive++
		}
	}
	summary := fmt.Sprintf("%d of %d hosts up, scanned in %s", alive, len(addrs), elapsed.Round(10*time.Millisecond))
	if ctx.Err() != nil {
		summary += " (interrupted)"
	}
	fmt.Println(st.c(cDim, summary))
	return nil
}

func (s *scanner) acquire(ctx context.Context) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *scanner) release() { <-s.sem }

func (s *scanner) scanHost(ctx context.Context, h *HostResult) {
	if ctx.Err() != nil {
		return
	}
	var wg sync.WaitGroup
	if s.cfg.Ping {
		wg.Add(1)
		go func() { defer wg.Done(); s.pingHost(ctx, h) }()
	}
	if s.cfg.TCP {
		for _, port := range s.cfg.TCPPorts {
			wg.Add(1)
			go func() { defer wg.Done(); s.tcpPort(ctx, h, port) }()
		}
	}
	if s.cfg.UDP {
		for _, port := range s.cfg.UDPPorts {
			wg.Add(1)
			go func() { defer wg.Done(); s.udpPort(ctx, h, port) }()
		}
	}
	wg.Wait()
	s.discover(ctx, h)

	h.mu.Lock()
	sort.Slice(h.TCP, func(i, j int) bool { return h.TCP[i].Port < h.TCP[j].Port })
	sort.Slice(h.UDP, func(i, j int) bool { return h.UDP[i].Port < h.UDP[j].Port })
	alive := h.Alive
	h.mu.Unlock()
	if ctx.Err() == nil || s.cfg.Count == 0 {
		s.prog.done.Add(1)
	}
	if alive {
		s.addRecent(h)
	}
}

// discover runs nmap-style host discovery (one ICMP echo, TCP 443 and 80)
// for hosts that port probes alone could not prove alive, e.g. when every
// UDP port stayed open|filtered. Skipped when --ping already did the job.
func (s *scanner) discover(ctx context.Context, h *HostResult) {
	h.mu.Lock()
	done := h.Alive
	scanned := map[int]bool{}
	for _, p := range h.TCP {
		scanned[p.Port] = true
	}
	h.mu.Unlock()
	if done || s.cfg.Ping || ctx.Err() != nil {
		return
	}
	var wg sync.WaitGroup
	if s.icmpOK {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !s.acquire(ctx) {
				return
			}
			o := s.pingOpt
			o.Payload, o.DF = 32, false
			o.Seq = int(s.seq.Add(1))
			r, err := pingOnce(ctx, h.Addr, o)
			s.release()
			if err == nil && r.Kind == replyEcho {
				h.mu.Lock()
				h.markAlive("icmp")
				h.probeRTTSum += r.RTT
				h.probeRTTN++
				h.mu.Unlock()
			}
		}()
	}
	for _, port := range []int{443, 80} {
		if scanned[port] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !s.acquire(ctx) {
				return
			}
			r := probeTCP(ctx, s.cfg, h.Addr, port, true)
			s.release()
			if r.state == stateOpen || r.state == stateClosed {
				h.mu.Lock()
				h.markAlive("tcp-discovery")
				h.probeRTTSum += r.RTT
				h.probeRTTN++
				h.mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

func (s *scanner) addRecent(h *HostResult) {
	s.recentMu.Lock()
	defer s.recentMu.Unlock()
	for _, r := range s.recent {
		if r == h {
			return
		}
	}
	s.recent = append(s.recent, h)
	s.prog.found.Add(1)
}

func (s *scanner) pingHost(ctx context.Context, h *HostResult) {
	o := s.pingOpt
	if o.Payload < 0 {
		o.Payload = payloadForMTU(s.cfg.MTU, h.Addr)
	}
	for i := 0; s.cfg.Count == 0 || i < s.cfg.Count; i++ {
		if i > 0 && s.interval > 0 {
			select {
			case <-time.After(s.interval):
			case <-ctx.Done():
				return
			}
		}
		if !s.acquire(ctx) {
			return
		}
		o.Seq = int(s.seq.Add(1))
		r, err := pingOnce(ctx, h.Addr, o)
		s.release()
		if ctx.Err() != nil {
			return
		}
		h.mu.Lock()
		h.Sent++
		if err == nil && r.Kind == replyEcho {
			h.Recv++
			h.rttSum += r.RTT
			if h.rttMin == 0 || r.RTT < h.rttMin {
				h.rttMin = r.RTT
			}
			h.rttMax = max(h.rttMax, r.RTT)
			h.markAlive("icmp")
		} else if err == nil && r.Kind == replyTooBig {
			h.pingNote = "frag-needed"
		}
		alive := h.Alive
		h.mu.Unlock()
		if alive && s.cfg.Count == 0 {
			s.addRecent(h)
		}
	}
}

func (s *scanner) tcpPort(ctx context.Context, h *HostResult, port int) {
	if !s.acquire(ctx) {
		return
	}
	defer s.release()
	var r PortResult
	handled := false
	if s.syn != nil {
		r, handled = s.syn.probe(ctx, h.Addr, port, s.cfg.Timeout)
	}
	if !handled {
		r = probeTCP(ctx, s.cfg, h.Addr, port, s.cfg.Syn)
	}
	if r.state == stateOpen {
		r.Service = wellKnownTCP[port]
		if s.cfg.Identify && ctx.Err() == nil {
			r.Service, r.Product = identify(ctx, s.cfg, h.Addr, port)
		}
	}
	h.mu.Lock()
	h.TCP = append(h.TCP, r)
	if r.state == stateOpen || r.state == stateClosed {
		h.markAlive("tcp")
		h.probeRTTSum += r.RTT
		h.probeRTTN++
	}
	h.mu.Unlock()
	if s.cfg.Syn && s.cfg.SynDelay > 0 {
		select {
		case <-time.After(s.cfg.SynDelay):
		case <-ctx.Done():
		}
	}
}

func (s *scanner) udpPort(ctx context.Context, h *HostResult, port int) {
	if !s.acquire(ctx) {
		return
	}
	defer s.release()
	r := probeUDP(ctx, s.cfg, h.Addr, port)
	h.mu.Lock()
	h.UDP = append(h.UDP, r)
	if r.state == stateOpen || r.state == stateClosed {
		h.markAlive("udp")
		h.probeRTTSum += r.RTT
		h.probeRTTN++
	}
	h.mu.Unlock()
}

// applyARP fills MAC/vendor for hosts on directly attached subnets and marks
// hosts that answered ARP (but nothing else) as alive.
func (s *scanner) applyARP() {
	prefixes := localPrefixes()
	arp := arpTable()
	for _, h := range s.hosts {
		if !isLocalSubnet(h.Addr, prefixes) {
			continue
		}
		mac, ok := arp[h.Addr]
		if !ok {
			mac, ok = s.ifMACs[h.Addr]
			if ok {
				h.markAlive("self")
			}
		}
		if !ok {
			continue
		}
		h.MAC = formatMAC(mac, s.cfg.MACFormat)
		h.Vendor = vendorOf(mac)
		h.markAlive("arp")
	}
}

func interfaceMACs() map[netip.Addr]net.HardwareAddr {
	m := map[netip.Addr]net.HardwareAddr{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if len(ifc.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					m[ip.Unmap()] = ifc.HardwareAddr
				}
			}
		}
	}
	return m
}

func resolveNames(hosts []*HostResult, parallel int) {
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, h := range hosts {
		if h.FQDN != "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			names, err := net.DefaultResolver.LookupAddr(ctx, h.Addr.String())
			if err == nil && len(names) > 0 {
				h.FQDN = strings.TrimSuffix(names[0], ".")
			}
		}()
	}
	wg.Wait()
}

// liveLines renders the most recently discovered hosts for the progress area.
func (s *scanner) liveLines(maxN int) []string {
	s.recentMu.Lock()
	rec := s.recent
	if len(rec) > maxN {
		rec = rec[len(rec)-maxN:]
	}
	rec = append([]*HostResult(nil), rec...)
	s.recentMu.Unlock()
	st := s.st
	var out []string
	for _, h := range rec {
		h.mu.Lock()
		line := " " + st.e(cCyan, fmt.Sprintf("%-16s", h.Addr))
		if rtt, ok := h.avgRTT(); ok {
			line += " " + st.e(rttColor(rtt), fmt.Sprintf("%9s", fmtRTT(rtt)))
		}
		if h.Sent > 0 {
			line += st.e(cDim, fmt.Sprintf("  %d/%d", h.Recv, h.Sent))
		}
		if ports := openPorts(h.TCP, false); ports != "" {
			line += "  tcp " + st.e(cGreen, ports)
		}
		if ports := openPorts(h.UDP, false); ports != "" {
			line += "  udp " + st.e(cBlue, ports)
		}
		h.mu.Unlock()
		out = append(out, line)
	}
	return out
}

func openPorts(ps []PortResult, withUncertain bool) string {
	var parts []string
	for _, p := range ps {
		switch {
		case p.state == stateOpen:
			parts = append(parts, fmt.Sprint(p.Port))
		case withUncertain && p.state == stateOpenFiltered:
			parts = append(parts, fmt.Sprintf("%d?", p.Port))
		}
	}
	return strings.Join(parts, ",")
}

func fmtRTT(d time.Duration) string {
	switch {
	case d <= 0:
		return "<1ms" // below the clock resolution
	case d < time.Millisecond:
		return fmt.Sprintf("%.2fms", float64(d)/1e6)
	case d < 100*time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(d)/1e6)
	default:
		return fmt.Sprintf("%.0fms", float64(d)/1e6)
	}
}

func rttColor(d time.Duration) string {
	switch {
	case d < 20*time.Millisecond:
		return cGreen
	case d < 100*time.Millisecond:
		return cYellow
	}
	return cRed
}
