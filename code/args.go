package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Config holds everything parsed from the command line.
type Config struct {
	TCPPorts []int
	UDPPorts []int
	TCP      bool
	UDP      bool

	Threads  int
	Identify bool

	Ping     bool
	Count    int // 0 = infinite
	countSet bool

	MTU int // 0 = not set

	Syn      bool
	SynDelay time.Duration

	JSON bool
	CSV  bool

	Listen   bool
	Test     bool
	Duration time.Duration // --time for --test
	RateMbps float64       // --rate for --test (0 = unlimited)

	Sync  bool
	Trace bool
	Calc  bool

	Timeout     time.Duration
	timeoutSet  bool
	Interval    time.Duration
	intervalSet bool

	NoColor bool
	NoDNS   bool
	Help    bool
	Version bool

	Targets []string
}

// flagSpec describes how a flag consumes its value.
type flagSpec struct {
	needsValue bool
	apply      func(c *Config, v string) error
}

func intRange(name string, v string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("--%s: %q is not a number", name, v)
	}
	if n < lo || n > hi {
		return 0, fmt.Errorf("--%s: %d out of range [%d..%d]", name, n, lo, hi)
	}
	return n, nil
}

var flags = map[string]flagSpec{
	"tcp": {true, func(c *Config, v string) (err error) {
		c.TCP = true
		c.TCPPorts, err = parsePorts(v)
		return
	}},
	"udp": {true, func(c *Config, v string) (err error) {
		c.UDP = true
		c.UDPPorts, err = parsePorts(v)
		return
	}},
	"threads": {true, func(c *Config, v string) (err error) {
		c.Threads, err = intRange("threads", v, 1, 32)
		return
	}},
	"identify": {false, func(c *Config, _ string) error { c.Identify = true; return nil }},
	"ping":     {false, func(c *Config, _ string) error { c.Ping = true; return nil }},
	"count": {true, func(c *Config, v string) (err error) {
		c.Count, err = intRange("count", v, 0, 1<<31-1)
		c.countSet = true
		return
	}},
	"mtu": {true, func(c *Config, v string) (err error) {
		c.MTU, err = intRange("mtu", v, 1, 9216)
		return
	}},
	"syn": {true, func(c *Config, v string) error {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 || f > 3600 {
			return fmt.Errorf("--syn: delay must be seconds between 0 and 3600, got %q", v)
		}
		c.Syn = true
		c.SynDelay = time.Duration(f * float64(time.Second))
		return nil
	}},
	"json":   {false, func(c *Config, _ string) error { c.JSON = true; return nil }},
	"csv":    {false, func(c *Config, _ string) error { c.CSV = true; return nil }},
	"listen": {false, func(c *Config, _ string) error { c.Listen = true; return nil }},
	"test":   {false, func(c *Config, _ string) error { c.Test = true; return nil }},
	"time": {true, func(c *Config, v string) error {
		n, err := intRange("time", v, 1, 86400)
		c.Duration = time.Duration(n) * time.Second
		return err
	}},
	"rate": {true, func(c *Config, v string) error {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 {
			return fmt.Errorf("--rate: expected Mbit/s >= 0, got %q", v)
		}
		c.RateMbps = f
		return nil
	}},
	"sync":  {false, func(c *Config, _ string) error { c.Sync = true; return nil }},
	"trace": {false, func(c *Config, _ string) error { c.Trace = true; return nil }},
	"calc":  {false, func(c *Config, _ string) error { c.Calc = true; return nil }},
	"timeout": {true, func(c *Config, v string) error {
		n, err := intRange("timeout", v, 1, 600000)
		c.Timeout = time.Duration(n) * time.Millisecond
		c.timeoutSet = true
		return err
	}},
	"interval": {true, func(c *Config, v string) error {
		n, err := intRange("interval", v, 0, 3600000)
		c.Interval = time.Duration(n) * time.Millisecond
		c.intervalSet = true
		return err
	}},
	"no-color": {false, func(c *Config, _ string) error { c.NoColor = true; return nil }},
	"no-dns":   {false, func(c *Config, _ string) error { c.NoDNS = true; return nil }},
	"help":     {false, func(c *Config, _ string) error { c.Help = true; return nil }},
	"h":        {false, func(c *Config, _ string) error { c.Help = true; return nil }},
	"version":  {false, func(c *Config, _ string) error { c.Version = true; return nil }},
	"v":        {false, func(c *Config, _ string) error { c.Version = true; return nil }},
}

// parseArgs is a small GNU-style parser: flags may appear anywhere (before or
// after targets), values may be given as "--flag value" or "--flag=value".
func parseArgs(args []string) (*Config, error) {
	c := &Config{Threads: 4, Count: 3, Timeout: 250 * time.Millisecond, Duration: 10 * time.Second}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			c.Targets = append(c.Targets, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" || isNegativeNumber(a) {
			c.Targets = append(c.Targets, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		val, hasVal := "", false
		if j := strings.IndexByte(name, '='); j >= 0 {
			name, val, hasVal = name[:j], name[j+1:], true
		}
		spec, ok := flags[strings.ToLower(name)]
		if !ok {
			return nil, fmt.Errorf("unknown option %q (see --help)", a)
		}
		if spec.needsValue && !hasVal {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("option --%s requires a value", name)
			}
			i++
			val = args[i]
		} else if !spec.needsValue && hasVal {
			return nil, fmt.Errorf("option --%s does not take a value", name)
		}
		if err := spec.apply(c, val); err != nil {
			return nil, err
		}
	}
	return c, c.validate()
}

func isNegativeNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func (c *Config) validate() error {
	if c.Help || c.Version {
		return nil
	}
	modes := 0
	for _, b := range []bool{c.Listen, c.Test, c.Trace, c.Calc} {
		if b {
			modes++
		}
	}
	if modes > 1 {
		return fmt.Errorf("--listen, --test, --trace and --calc are mutually exclusive")
	}
	if c.JSON && c.CSV {
		return fmt.Errorf("--json and --csv are mutually exclusive")
	}
	if c.Listen || c.Test {
		if c.TCP == c.UDP {
			return fmt.Errorf("--listen/--test need exactly one of --tcp <port> or --udp <port>")
		}
		ports := c.TCPPorts
		if c.UDP {
			ports = c.UDPPorts
		}
		if len(ports) != 1 {
			return fmt.Errorf("--listen/--test take a single port")
		}
		if c.Test && len(c.Targets) != 1 {
			return fmt.Errorf("--test needs exactly one target host")
		}
	}
	if c.Calc && len(c.Targets) == 0 {
		return fmt.Errorf("--calc needs an address, e.g. 192.168.1.0/24 or 192.168.1.0 255.255.0.0")
	}
	if c.Trace && len(c.Targets) != 1 {
		return fmt.Errorf("--trace needs exactly one target")
	}
	if c.Syn && !c.TCP {
		return fmt.Errorf("--syn requires --tcp <ports>")
	}
	return nil
}

// parsePorts parses "22,80,8000-8010".
func parsePorts(s string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if j := strings.IndexByte(part, '-'); j > 0 {
			lo, hi = part[:j], part[j+1:]
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port or range %q (1-65535)", part)
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port list")
	}
	sort.Ints(out)
	return out, nil
}

const usage = `alleria %s - fast and light network scanner

Usage:
  alleria [mode] [options] [targets...]

Scan modes (combinable):
  --ping                 ICMP echo (default when no other mode is given)
  --tcp <ports>          TCP ports to check, e.g. 22,80,443 or 8000-8100
  --udp <ports>          UDP ports to check
  --identify             identify the service/application behind open TCP ports
  --syn <seconds>        half-open (SYN) scan with the given delay between probes
                         (raw SYN on Linux as root, abortive connect elsewhere)

Other modes:
  --trace <target>       trace route to the target
  --calc <addr> [mask]   subnet calculator (192.168.1.0/24 or 192.168.1.0 255.255.0.0)
  --listen --tcp|--udp <port>        start a performance-test listener
  --test --tcp|--udp <port> <host>   run a performance test against a listener

Options:
  --threads <1-32>       worker threads (default 4)
  --count <n>            ICMP echoes per host, 0 = infinite (default 3)
  --mtu <1-9216>         packet size; sets ping size with DF bit, TCP MSS, UDP test payload
  --timeout <ms>         probe timeout in milliseconds (default 250)
  --interval <ms>        delay between ICMP echoes to the same host
  --sync                 scan hosts one by one instead of in parallel
  --time <s>             --test duration in seconds (default 10)
  --rate <mbit/s>        --test UDP send rate limit (default unlimited)
  --json | --csv         machine-readable output
  --no-dns               skip reverse DNS lookups
  --no-color             disable colors
  -h, --help             this help
  -v, --version          print version

Targets:
  192.168.1.10   10.0.0.0/24   192.168.1.2-30   192.168.1.10-192.168.2.10
  fe80::1   2001:db8::/120   host.example.com   (comma separated lists allowed)
  Without targets the local network behind the default gateway is scanned.

Examples:
  alleria --tcp 20,21,22,80,443 --threads 4 --identify 192.168.1.0/24
  alleria --ping --count 5 192.168.1.0/24
  alleria --mtu 1500 --ping --count 5 192.168.1.0/24
  alleria --ping --count 2 192.168.1.0/24 --json
  alleria --listen --tcp 443          alleria --test --tcp 443 192.168.1.1
`
