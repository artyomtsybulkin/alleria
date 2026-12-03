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

	JSONCompact bool
	MACFormat   string // "", "cisco", "win"
	WK          bool   // well-known ports
	Loop        time.Duration

	Key       string // --key value for --listen / --test
	KeySet    bool   // --key given (with or without value)
	SSL       string // --ssl target(s)
	Stats     string // --stats URL
	Iface     bool   // --interface
	IfaceFull bool   // --interface details
	VT        bool
	VTKey     string

	Targets []string
}

// flagSpec describes how a flag consumes its value. Flags with an optional
// value consume the next argument only when optional(next) reports true.
type flagSpec struct {
	needsValue bool
	apply      func(c *Config, v string) error
	optional   func(next string) bool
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
	}, nil},
	"udp": {true, func(c *Config, v string) (err error) {
		c.UDP = true
		c.UDPPorts, err = parsePorts(v)
		return
	}, nil},
	"threads": {true, func(c *Config, v string) (err error) {
		c.Threads, err = intRange("threads", v, 1, 32)
		return
	}, nil},
	"identify": {false, func(c *Config, _ string) error { c.Identify = true; return nil }, nil},
	"ping":     {false, func(c *Config, _ string) error { c.Ping = true; return nil }, nil},
	"count": {true, func(c *Config, v string) (err error) {
		c.Count, err = intRange("count", v, 0, 1<<31-1)
		c.countSet = true
		return
	}, nil},
	"mtu": {true, func(c *Config, v string) (err error) {
		c.MTU, err = intRange("mtu", v, 1, 9216)
		return
	}, nil},
	"syn": {true, func(c *Config, v string) error {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 || f > 3600 {
			return fmt.Errorf("--syn: delay must be seconds between 0 and 3600, got %q", v)
		}
		c.Syn = true
		c.SynDelay = time.Duration(f * float64(time.Second))
		return nil
	}, nil},
	"json": {false, func(c *Config, v string) error {
		c.JSON = true
		switch strings.ToLower(v) {
		case "":
		case "compact":
			c.JSONCompact = true
		default:
			return fmt.Errorf("--json: unknown format %q (only \"compact\")", v)
		}
		return nil
	}, func(n string) bool { return strings.EqualFold(n, "compact") }},
	"mac": {true, func(c *Config, v string) error {
		switch v = strings.ToLower(v); v {
		case "cisco", "win":
			c.MACFormat = v
		case "unix", "default", "linux":
			c.MACFormat = ""
		default:
			return fmt.Errorf("--mac: expected cisco or win, got %q", v)
		}
		return nil
	}, nil},
	"wk": {false, func(c *Config, _ string) error { c.WK = true; return nil }, nil},
	"loop": {true, func(c *Config, v string) error {
		n, err := intRange("loop", v, 1, 86400)
		c.Loop = time.Duration(n) * time.Second
		return err
	}, nil},
	"key": {false, func(c *Config, v string) error {
		c.KeySet, c.Key = true, v
		return nil
	}, looksLikeKey},
	"ssl":   {true, func(c *Config, v string) error { c.SSL = v; return nil }, nil},
	"stats": {true, func(c *Config, v string) error { c.Stats = v; return nil }, nil},
	"interface": {false, func(c *Config, v string) error {
		c.Iface = true
		switch strings.ToLower(v) {
		case "":
		case "details", "detail":
			c.IfaceFull = true
		default:
			return fmt.Errorf("--interface: unknown argument %q (only \"details\")", v)
		}
		return nil
	}, func(n string) bool { return strings.EqualFold(n, "details") || strings.EqualFold(n, "detail") }},
	"vt":     {true, func(c *Config, v string) error { c.VT, c.VTKey = true, v; return nil }, nil},
	"csv":    {false, func(c *Config, _ string) error { c.CSV = true; return nil }, nil},
	"listen": {false, func(c *Config, _ string) error { c.Listen = true; return nil }, nil},
	"test":   {false, func(c *Config, _ string) error { c.Test = true; return nil }, nil},
	"time": {true, func(c *Config, v string) error {
		n, err := intRange("time", v, 1, 86400)
		c.Duration = time.Duration(n) * time.Second
		return err
	}, nil},
	"rate": {true, func(c *Config, v string) error {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 {
			return fmt.Errorf("--rate: expected Mbit/s >= 0, got %q", v)
		}
		c.RateMbps = f
		return nil
	}, nil},
	"sync":  {false, func(c *Config, _ string) error { c.Sync = true; return nil }, nil},
	"trace": {false, func(c *Config, _ string) error { c.Trace = true; return nil }, nil},
	"calc":  {false, func(c *Config, _ string) error { c.Calc = true; return nil }, nil},
	"timeout": {true, func(c *Config, v string) error {
		n, err := intRange("timeout", v, 1, 600000)
		c.Timeout = time.Duration(n) * time.Millisecond
		c.timeoutSet = true
		return err
	}, nil},
	"interval": {true, func(c *Config, v string) error {
		n, err := intRange("interval", v, 0, 3600000)
		c.Interval = time.Duration(n) * time.Millisecond
		c.intervalSet = true
		return err
	}, nil},
	"no-color": {false, func(c *Config, _ string) error { c.NoColor = true; return nil }, nil},
	"no-dns":   {false, func(c *Config, _ string) error { c.NoDNS = true; return nil }, nil},
	"help":     {false, func(c *Config, _ string) error { c.Help = true; return nil }, nil},
	"h":        {false, func(c *Config, _ string) error { c.Help = true; return nil }, nil},
	"version":  {false, func(c *Config, _ string) error { c.Version = true; return nil }, nil},
	"v":        {false, func(c *Config, _ string) error { c.Version = true; return nil }, nil},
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
		switch {
		case spec.needsValue && !hasVal:
			if i+1 >= len(args) {
				return nil, fmt.Errorf("option --%s requires a value", name)
			}
			i++
			val = args[i]
		case !spec.needsValue && hasVal && spec.optional == nil:
			return nil, fmt.Errorf("option --%s does not take a value", name)
		case spec.optional != nil && !hasVal && i+1 < len(args) && spec.optional(args[i+1]):
			i++
			val = args[i]
		}
		if err := spec.apply(c, val); err != nil {
			return nil, err
		}
	}
	if c.WK {
		c.TCP, c.UDP = true, true
		c.TCPPorts = mergePorts(c.TCPPorts, wkTCP)
		c.UDPPorts = mergePorts(c.UDPPorts, wkUDP)
	}
	return c, c.validate()
}

// Well-known ports scanned by --wk.
var (
	wkTCP = []int{20, 21, 22, 23, 25, 49, 53, 80, 88, 110, 111, 119, 135, 139, 143, 179, 389, 443, 445, 464,
		465, 514, 587, 636, 993, 995, 1433, 1521, 1723, 1883, 2049, 2379, 2380, 3128, 3268, 3269, 3306, 3370,
		3371, 3389, 3478, 5060, 5061, 5432, 5672, 5900, 5985, 5986, 6379, 6443, 6514, 8006, 8080, 8123, 8443,
		8883, 9000, 9092, 9200, 9300, 27017}
	wkUDP = []int{53, 67, 68, 69, 88, 111, 123, 137, 138, 161, 162, 389, 443, 464, 500, 514, 520, 521, 1194,
		1701, 1812, 1813, 1900, 2049, 2055, 3389, 3478, 4500, 4739, 5060, 5353, 5404, 5405, 51820}
)

func mergePorts(a, b []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range append(append([]int{}, a...), b...) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// looksLikeKey decides whether the argument after a bare --key is its value:
// 16-64 characters that are not an option and not an IP address/subnet/range.
func looksLikeKey(s string) bool {
	if strings.HasPrefix(s, "-") || len(s) < 16 || len(s) > 64 {
		return false
	}
	if _, err := expandOne(s); err == nil && (strings.ContainsAny(s, "/:") || isIPLike(s)) {
		return false
	}
	return true
}

func isIPLike(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789.-", r) {
			return false
		}
	}
	return true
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
	for _, b := range []bool{c.Listen, c.Test, c.Trace, c.Calc, c.SSL != "", c.Stats != "", c.Iface, c.VT} {
		if b {
			modes++
		}
	}
	if modes > 1 {
		return fmt.Errorf("--listen, --test, --trace, --calc, --ssl, --stats, --interface and --vt are mutually exclusive")
	}
	if c.KeySet {
		if !c.Listen && !c.Test {
			return fmt.Errorf("--key is only used with --listen / --test")
		}
		if c.Key == "" && c.Test {
			return fmt.Errorf("--test needs the key value: --key <KEY> (shown by the listener)")
		}
		if c.Key != "" && (len(c.Key) < 16 || len(c.Key) > 64) {
			return fmt.Errorf("--key must be 16 to 64 characters long, got %d", len(c.Key))
		}
	}
	if c.Loop > 0 && (c.Listen || c.Test || c.VT || c.Calc) {
		return fmt.Errorf("--loop cannot be used with --listen, --test, --calc or --vt")
	}
	if c.Loop > 0 && c.Ping && c.countSet && c.Count == 0 {
		return fmt.Errorf("--loop cannot be combined with --count 0")
	}
	if c.VT && len(c.Targets) != 1 {
		return fmt.Errorf("--vt needs an API key and exactly one URL, domain or IP: --vt <KEY> <URL>")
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
		if c.Listen && len(c.Targets) > 0 {
			return fmt.Errorf("--listen takes no target, got %q (a --key must be 16-64 characters)", c.Targets[0])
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

  --wk                   well-known TCP and UDP ports (adds to --tcp/--udp lists)

Other modes:
  --trace <target>       trace route to the target
  --calc <addr> [mask]   subnet calculator (192.168.1.0/24 or 192.168.1.0 255.255.0.0)
  --ssl <host[:port]>    check a TLS certificate (issuer, validity, chain, protocols...)
  --stats <url>          page load statistics (timings, html head/body, images, css, js)
  --interface [details]  local network settings (adapter, MAC, IP, mask, gateway, DNS)
  --vt <KEY> <url|host>  VirusTotal report for a URL, domain or IP
  --listen --tcp|--udp <port> [--key [KEY]]       start a performance-test listener
  --test --tcp|--udp <port> <host> [--key KEY]    run a performance test against a listener

Options:
  --threads <1-32>       worker threads (default 4)
  --count <n>            ICMP echoes per host, 0 = infinite (default 3)
  --mtu <1-9216>         packet size; sets ping size with DF bit, TCP MSS, UDP test payload
  --timeout <ms>         probe timeout in milliseconds (default 250)
  --interval <ms>        delay between ICMP echoes to the same host
  --sync                 scan hosts one by one instead of in parallel
  --time <s>             --test duration in seconds (default 10)
  --rate <mbit/s>        --test UDP send rate limit (default unlimited)
  --key [KEY]            shared key (16-64 chars) for --listen/--test; bare --key generates one
  --loop <s>             repeat the scan every <s> seconds, keeping previous output
  --json [compact] | --csv   machine-readable output
  --mac cisco|win        MAC format xxxx.xxxx.xxxx or XX-XX-XX-XX-XX-XX (default XX:XX:XX:XX:XX:XX)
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
  alleria --wk --identify 192.168.1.0/24 --loop 60
  alleria --ssl example.com:443       alleria --stats https://example.com --threads 8
`
