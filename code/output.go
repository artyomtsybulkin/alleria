package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
)

type jsonPorts struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
}

type jsonPing struct {
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	MaxMs    float64 `json:"max_ms"`
	Note     string  `json:"note,omitempty"`
}

type jsonHost struct {
	Target       string      `json:"target"`
	FQDN         string      `json:"fqdn"`
	MAC          string      `json:"mac"`
	Vendor       string      `json:"vendor"`
	ResponseTime *float64    `json:"response_time_ms"`
	DetectedBy   string      `json:"detected_by"`
	Ping         *jsonPing   `json:"ping,omitempty"`
	TCPPorts     []jsonPorts `json:"tcp_ports,omitempty"`
	UDPPorts     []jsonPorts `json:"udp_ports,omitempty"`
}

func ms(d interface{ Seconds() float64 }) float64 {
	return math.Round(d.Seconds()*1e6) / 1e3
}

func reportedPorts(ps []PortResult, udp bool) []jsonPorts {
	out := []jsonPorts{}
	for _, p := range ps {
		if p.state == stateOpen || (udp && p.state == stateOpenFiltered) {
			out = append(out, jsonPorts{p.Port, p.State, p.Service, p.Product})
		}
	}
	return out
}

func writeJSON(w io.Writer, cfg *Config, hosts []*HostResult) error {
	out := make([]jsonHost, 0, len(hosts))
	for _, h := range hosts {
		j := jsonHost{Target: h.Addr.String(), FQDN: h.FQDN, MAC: h.MAC, Vendor: h.Vendor, DetectedBy: h.Via}
		if rtt, ok := h.avgRTT(); ok {
			v := ms(rtt)
			j.ResponseTime = &v
		}
		if cfg.Ping {
			j.Ping = &jsonPing{Sent: h.Sent, Received: h.Recv, LossPct: math.Round(h.loss()*10) / 10,
				MinMs: ms(h.rttMin), MaxMs: ms(h.rttMax), Note: h.pingNote}
		}
		if cfg.TCP {
			j.TCPPorts = reportedPorts(h.TCP, false)
		}
		if cfg.UDP {
			j.UDPPorts = reportedPorts(h.UDP, true)
		}
		out = append(out, j)
	}
	return emitJSON(w, cfg, out)
}

// emitJSON writes v as indented JSON, or as one line with --json compact.
func emitJSON(w io.Writer, cfg *Config, v any) error {
	enc := json.NewEncoder(w)
	if !cfg.JSONCompact {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

// formatMAC renders a MAC address in the style chosen with --mac.
func formatMAC(mac net.HardwareAddr, format string) string {
	if len(mac) == 0 {
		return ""
	}
	h := fmt.Sprintf("%x", []byte(mac))
	switch format {
	case "cisco":
		var parts []string
		for i := 0; i < len(h); i += 4 {
			parts = append(parts, h[i:min(i+4, len(h))])
		}
		return strings.Join(parts, ".")
	case "win":
		return strings.ToUpper(strings.ReplaceAll(mac.String(), ":", "-"))
	}
	return strings.ToUpper(mac.String())
}

func writeCSV(w io.Writer, cfg *Config, hosts []*HostResult) error {
	cw := csv.NewWriter(w)
	header := []string{"target", "fqdn", "mac", "vendor", "response_time_ms"}
	if cfg.Ping {
		header = append(header, "sent", "received", "loss_pct")
	}
	if cfg.TCP {
		header = append(header, "tcp_ports")
	}
	if cfg.UDP {
		header = append(header, "udp_ports")
	}
	cw.Write(header)
	for _, h := range hosts {
		rt := ""
		if rtt, ok := h.avgRTT(); ok {
			rt = fmt.Sprint(ms(rtt))
		}
		row := []string{h.Addr.String(), h.FQDN, h.MAC, h.Vendor, rt}
		if cfg.Ping {
			row = append(row, fmt.Sprint(h.Sent), fmt.Sprint(h.Recv), fmt.Sprintf("%.1f", h.loss()))
		}
		if cfg.TCP {
			row = append(row, portList(h.TCP, false, cfg.Identify, " "))
		}
		if cfg.UDP {
			row = append(row, portList(h.UDP, true, false, " "))
		}
		cw.Write(row)
	}
	cw.Flush()
	return cw.Error()
}

func portList(ps []PortResult, udp, detailed bool, sep string) string {
	var parts []string
	for _, p := range ps {
		switch {
		case p.state == stateOpen && detailed:
			parts = append(parts, describePort(p))
		case p.state == stateOpen:
			parts = append(parts, fmt.Sprint(p.Port))
		case udp && p.state == stateOpenFiltered:
			parts = append(parts, fmt.Sprintf("%d?", p.Port))
		}
	}
	return strings.Join(parts, sep)
}

// ---- borderless table ----

type column struct {
	title    string
	color    func(h *HostResult, line string) string
	cells    [][]string // per row: lines
	width    int
	minWidth int
	wrap     bool // port lists wrap on ","; others truncate
}

func writeTable(w io.Writer, cfg *Config, st *style, hosts []*HostResult) {
	if len(hosts) == 0 {
		fmt.Fprintln(w, st.c(cYellow, "no hosts up"))
		return
	}
	plain := func(code string) func(*HostResult, string) string {
		return func(_ *HostResult, s string) string { return st.c(code, s) }
	}
	cols := []*column{
		{title: "target", color: plain(cCyan + cBold), minWidth: 7},
	}
	if !cfg.NoDNS {
		cols = append(cols, &column{title: "fqdn", color: plain(""), minWidth: 8})
	}
	cols = append(cols,
		&column{title: "mac", color: plain(cYellow), minWidth: 3},
		&column{title: "vendor", color: plain(cMagenta), minWidth: 8},
		&column{title: "response_time", minWidth: 6, color: func(h *HostResult, s string) string {
			if rtt, ok := h.avgRTT(); ok {
				return st.c(rttColor(rtt), s)
			}
			return st.c(cGray, s)
		}},
	)
	if cfg.Ping {
		cols = append(cols, &column{title: "loss", minWidth: 4, color: func(h *HostResult, s string) string {
			switch l := h.loss(); {
			case l == 0:
				return st.c(cGreen, s)
			case l < 100:
				return st.c(cYellow, s)
			}
			return st.c(cRed, s)
		}})
	}
	if cfg.TCP {
		cols = append(cols, &column{title: "tcp_ports", color: plain(cGreen), minWidth: 9, wrap: true})
	}
	if cfg.UDP {
		cols = append(cols, &column{title: "udp_ports", minWidth: 9, wrap: true, color: func(_ *HostResult, s string) string {
			if strings.HasSuffix(strings.TrimSpace(s), "?") {
				return st.c(cGray, s)
			}
			return st.c(cBlue, s)
		}})
	}

	for _, h := range hosts {
		i := 0
		set := func(lines ...string) {
			cols[i].cells = append(cols[i].cells, lines)
			i++
		}
		set(h.Addr.String())
		if !cfg.NoDNS {
			set(orDefault(h.FQDN, "-"))
		}
		set(orDefault(h.MAC, "-"))
		set(orDefault(h.Vendor, "-"))
		if rtt, ok := h.avgRTT(); ok {
			set(fmtRTT(rtt))
		} else {
			set("-")
		}
		if cfg.Ping {
			l := fmt.Sprintf("%.0f%%", h.loss())
			if h.pingNote != "" && h.Recv == 0 {
				l += " " + h.pingNote
			}
			set(l)
		}
		if cfg.TCP {
			set(portTokens(h.TCP, false, cfg.Identify)...)
		}
		if cfg.UDP {
			set(portTokens(h.UDP, true, false)...)
		}
	}

	const gap = 2
	total := 0
	for _, c := range cols {
		c.width = len([]rune(c.title))
		for _, cell := range c.cells {
			if c.wrap {
				c.width = max(c.width, len([]rune(strings.Join(cell, ","))))
			} else {
				for _, l := range cell {
					c.width = max(c.width, len([]rune(l)))
				}
			}
		}
		total += c.width
	}
	total += gap * (len(cols) - 1)
	avail := max(st.width-1, 40)
	shrinkOrder := []string{"tcp_ports", "udp_ports", "vendor", "fqdn"}
	for total > avail {
		var best *column
		for _, name := range shrinkOrder {
			for _, c := range cols {
				if c.title == name && c.width > c.minWidth && (best == nil || c.width-c.minWidth > best.width-best.minWidth) {
					best = c
				}
			}
		}
		if best == nil {
			break
		}
		best.width--
		total--
	}

	// header
	var hdr []string
	for i, c := range cols {
		t := strings.ToUpper(c.title)
		if i < len(cols)-1 {
			t = pad(t, c.width)
		}
		hdr = append(hdr, st.c(cBold+cDim, t))
	}
	fmt.Fprintln(w, strings.Join(hdr, strings.Repeat(" ", gap)))

	for r, h := range hosts {
		// lay out every cell to its lines
		lines := make([][]string, len(cols))
		height := 1
		for i, c := range cols {
			if c.wrap {
				lines[i] = wrapTokens(c.cells[r], c.width)
			} else {
				for _, l := range c.cells[r] {
					lines[i] = append(lines[i], truncate(l, c.width))
				}
			}
			height = max(height, len(lines[i]))
		}
		for ln := 0; ln < height; ln++ {
			var parts []string
			for i, c := range cols {
				txt := ""
				if ln < len(lines[i]) {
					txt = lines[i][ln]
				}
				last := i == len(cols)-1
				padded := txt
				if !last {
					padded = pad(txt, c.width)
				}
				if txt != "" {
					padded = c.color(h, txt) + padded[len(txt):]
				}
				parts = append(parts, padded)
			}
			fmt.Fprintln(w, strings.TrimRight(strings.Join(parts, strings.Repeat(" ", gap)), " "))
		}
	}
}

func portTokens(ps []PortResult, udp, detailed bool) []string {
	var out, uncertain []string
	for _, p := range ps {
		switch {
		case p.state == stateOpen && detailed:
			out = append(out, describePort(p))
		case p.state == stateOpen:
			out = append(out, fmt.Sprint(p.Port))
		case udp && p.state == stateOpenFiltered:
			uncertain = append(uncertain, fmt.Sprintf("%d?", p.Port))
		}
	}
	// a firewalled host leaves every UDP port open|filtered: summarise
	if len(uncertain) > maxUncertainShown {
		out = append(out, fmt.Sprintf("+%d open|filtered", len(uncertain)))
	} else {
		out = append(out, uncertain...)
	}
	if len(out) == 0 {
		return []string{"-"}
	}
	return out
}

// maxUncertainShown is how many open|filtered UDP ports the table lists
// before collapsing them into a count (JSON/CSV always list all).
const maxUncertainShown = 6

// wrapTokens joins tokens with "," and wraps them into lines of width w.
// Detailed tokens (containing spaces) are always one per line.
func wrapTokens(tokens []string, w int) []string {
	var lines []string
	cur := ""
	for i, t := range tokens {
		sep := ","
		if i == len(tokens)-1 {
			sep = ""
		}
		piece := t + sep
		if strings.Contains(t, "/") { // identified service: one per line
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			lines = append(lines, truncate(t, w))
			continue
		}
		if cur != "" && len([]rune(cur+piece)) > w {
			lines = append(lines, cur)
			cur = ""
		}
		cur += piece
	}
	if cur != "" {
		lines = append(lines, truncate(cur, w))
	}
	return lines
}

func truncate(s string, w int) string {
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return string(r[:w])
	}
	return string(r[:w-1]) + "…"
}

func pad(s string, w int) string {
	n := len([]rune(s))
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}
