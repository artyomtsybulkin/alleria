package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

type traceHop struct {
	TTL    int        `json:"ttl"`
	Addr   string     `json:"address"`
	FQDN   string     `json:"fqdn"`
	RTTs   []*float64 `json:"rtt_ms"`
	Status string     `json:"status"`
}

func runTrace(ctx context.Context, cfg *Config, st *style) error {
	addrs, err := expandTargets(cfg.Targets)
	if err != nil {
		return err
	}
	if len(addrs) != 1 {
		return fmt.Errorf("--trace needs a single host, got %d", len(addrs))
	}
	dst := addrs[0]
	if err := icmpCheck(dst); err != nil {
		return err
	}
	probes := cfg.Count
	if !cfg.countSet || probes == 0 {
		probes = 3
	}
	timeout := cfg.Timeout
	if !cfg.timeoutSet {
		timeout = time.Second
	}
	payload := 32
	if cfg.MTU > 0 {
		payload = payloadForMTU(cfg.MTU, dst)
	}
	const maxHops = 30
	human := !cfg.JSON && !cfg.CSV
	if human {
		fmt.Printf("%s %s, %d hops max, %d probes per hop\n", st.c(cBold, "trace to"), st.c(cCyan+cBold, dst.String()), maxHops, probes)
	}
	var hops []traceHop
	seq := 1
	for ttl := 1; ttl <= maxHops && ctx.Err() == nil; ttl++ {
		hop := traceHop{TTL: ttl}
		var from netip.Addr
		reached := false
		for p := 0; p < probes && ctx.Err() == nil; p++ {
			r, err := pingOnce(ctx, dst, pingOpts{TTL: ttl, Payload: payload, DF: cfg.MTU > 0, Timeout: timeout, Seq: seq})
			seq++
			if err != nil {
				return err
			}
			if r.Kind == replyTimeout {
				hop.RTTs = append(hop.RTTs, nil)
				continue
			}
			v := ms(r.RTT)
			hop.RTTs = append(hop.RTTs, &v)
			if !from.IsValid() {
				from = r.From
			}
			hop.Status = r.Kind.String()
			if r.Kind == replyEcho || r.Kind == replyUnreachable {
				reached = true
			}
		}
		if from.IsValid() {
			hop.Addr = from.String()
			if !cfg.NoDNS {
				hop.FQDN = reverseName(from)
			}
		} else {
			hop.Status = "timeout"
		}
		hops = append(hops, hop)
		if human {
			printHop(st, hop)
		}
		if reached {
			break
		}
	}
	switch {
	case cfg.JSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(hops)
	case cfg.CSV:
		w := csv.NewWriter(os.Stdout)
		w.Write([]string{"ttl", "address", "fqdn", "rtt_ms", "status"})
		for _, h := range hops {
			w.Write([]string{fmt.Sprint(h.TTL), h.Addr, h.FQDN, rttList(h.RTTs, " "), h.Status})
		}
		w.Flush()
		return w.Error()
	}
	return nil
}

func reverseName(a netip.Addr) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, a.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func rttList(r []*float64, sep string) string {
	var parts []string
	for _, v := range r {
		if v == nil {
			parts = append(parts, "*")
		} else {
			parts = append(parts, fmt.Sprintf("%.2f", *v))
		}
	}
	return strings.Join(parts, sep)
}

func printHop(st *style, h traceHop) {
	addr := st.c(cCyan, h.Addr)
	if h.Addr == "" {
		addr = st.c(cGray, "no reply")
	}
	var rtts []string
	for _, v := range h.RTTs {
		if v == nil {
			rtts = append(rtts, st.c(cGray, fmt.Sprintf("%9s", "*")))
		} else {
			d := time.Duration(*v * 1e6)
			rtts = append(rtts, st.c(rttColor(d), fmt.Sprintf("%9s", fmtRTT(d))))
		}
	}
	name := ""
	if h.FQDN != "" {
		name = " " + st.c(cDim, "("+h.FQDN+")")
	}
	fmt.Printf("%3d  %s %s%s\n", h.TTL, strings.Join(rtts, " "), addr, name)
}
