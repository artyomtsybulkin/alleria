package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFormatMAC(t *testing.T) {
	mac, _ := net.ParseMAC("00:1a:2b:3c:4d:5e")
	for format, want := range map[string]string{"": "00:1A:2B:3C:4D:5E", "cisco": "001a.2b3c.4d5e", "win": "00-1A-2B-3C-4D-5E"} {
		if got := formatMAC(mac, format); got != want {
			t.Errorf("%q: got %s want %s", format, got, want)
		}
	}
}

func TestNewArgs(t *testing.T) {
	c, err := parseArgs(strings.Fields("--ping 10.0.0.1 --json compact --mac cisco --loop 30"))
	if err != nil || !c.JSONCompact || c.MACFormat != "cisco" || c.Loop != 30*time.Second || len(c.Targets) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	c, _ = parseArgs(strings.Fields("--ping --json 10.0.0.1"))
	if c.JSONCompact || len(c.Targets) != 1 {
		t.Fatalf("--json must not eat the target: %+v", c)
	}
	c, err = parseArgs(strings.Fields("--listen --tcp 443 --key"))
	if err != nil || !c.KeySet || c.Key != "" {
		t.Fatalf("bare key: %+v %v", c, err)
	}
	c, err = parseArgs(strings.Fields("--test --tcp 443 --key 0123456789abcdefXYZ 192.168.1.1"))
	if err != nil || c.Key != "0123456789abcdefXYZ" || c.Targets[0] != "192.168.1.1" {
		t.Fatalf("key with value: %+v %v", c, err)
	}
	c, err = parseArgs(strings.Fields("--test --tcp 443 --key 192.168.100.100"))
	if err == nil {
		t.Fatalf("an IP must not be taken as key: %+v", c)
	}
	c, err = parseArgs(strings.Fields("--interface details"))
	if err != nil || !c.Iface || !c.IfaceFull {
		t.Fatalf("interface details: %+v %v", c, err)
	}
	c, _ = parseArgs(strings.Fields("--wk --tcp 8081 10.0.0.1"))
	if !c.TCP || !c.UDP || len(c.TCPPorts) != len(wkTCP)+1 || len(c.UDPPorts) != len(wkUDP) {
		t.Fatalf("wk: %d tcp %d udp", len(c.TCPPorts), len(c.UDPPorts))
	}
	for _, bad := range []string{"--mac foo", "--listen --tcp 1 --key short", "--vt KEY",
		"--ssl a --stats b", "--listen --tcp 1 --loop 5", "--key abcdefghijklmnopq"} {
		if _, err := parseArgs(strings.Fields(bad)); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestParseEndpoint(t *testing.T) {
	cases := map[string]string{
		"example.com":                "https://example.com/",
		"example.com:8443":           "https://example.com:8443/",
		"example.com:80":             "http://example.com/",
		"http://example.com/a?b=1":   "http://example.com/a?b=1",
		"https://[2001:db8::1]:4443": "https://[2001:db8::1]:4443/",
	}
	for in, want := range cases {
		ep, err := parseEndpoint(in, 443)
		if err != nil || ep.URL() != want {
			t.Errorf("%s: got %s %v want %s", in, ep.URL(), err, want)
		}
	}
}

func TestPerfAuth(t *testing.T) {
	h := tcpHeader("0123456789abcdef", 42)
	if !tcpHeaderValid("0123456789abcdef", h) || tcpHeaderValid("0123456789abcdeX", h) {
		t.Fatal("hmac check")
	}
	if !tcpHeaderValid("", h) || !tcpHeaderValid("", tcpHeader("", 1)) || tcpHeaderValid("0123456789abcdef", tcpHeader("", 1)) {
		t.Fatal("no-key handling")
	}
	old := tcpHeader("0123456789abcdef", 42)
	binary.BigEndian.PutUint64(old[16:], uint64(time.Now().Add(-time.Hour).UnixNano()))
	copy(old[24:], mac256("0123456789abcdef", old[:24]))
	if tcpHeaderValid("0123456789abcdef", old) {
		t.Fatal("stale header accepted")
	}
	if udpToken("", 1) != [16]byte{} || udpToken("0123456789abcdef", 1) == udpToken("0123456789abcdef", 2) {
		t.Fatal("udp token")
	}
	if k := generateKey(); len(k) != 32 || !looksLikeKey(k) {
		t.Fatalf("generated key %q", k)
	}
}

func TestPerfKeyEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := &style{width: 100}
	ln, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := ln.LocalAddr().(*net.UDPAddr).Port
	ln.Close()
	srv := &Config{UDP: true, UDPPorts: []int{port}, Threads: 1, KeySet: true, Key: "0123456789abcdef"}
	null, _ := os.Open(os.DevNull)
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = null, null
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	go runListen(ctx, srv, st)
	time.Sleep(200 * time.Millisecond)
	c, _ := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	defer c.Close()
	if err := udpHello(c.(*net.UDPConn), 7, udpToken("wrongwrongwrong!", 7)); err == nil || !strings.Contains(err.Error(), "requires a matching --key") {
		t.Fatalf("wrong key: %v", err)
	}
	if err := udpHello(c.(*net.UDPConn), 8, udpToken("0123456789abcdef", 8)); err != nil {
		t.Fatalf("right key: %v", err)
	}
}

func TestUDPPayloads(t *testing.T) {
	stun := udpPayload(3478)
	if len(stun) != 20 || binary.BigEndian.Uint32(stun[4:]) != 0x2112A442 {
		t.Fatal("stun payload")
	}
	resp := make([]byte, 32)
	resp[0], resp[1] = 1, 1
	binary.BigEndian.PutUint32(resp[4:], 0x2112A442)
	if udpService(3478, resp) != "stun" {
		t.Fatal("stun response not recognised")
	}
	if p := udpPayload(389); int(p[1])+2 != len(p) {
		t.Fatal("cldap length")
	}
	if len(udpPayload(111)) != 40 || len(udpPayload(520)) != 24 {
		t.Fatal("rpc/rip payload")
	}
}

func TestParseHTMLStats(t *testing.T) {
	page := `<!doctype html><html><head><title>Hi &amp; bye</title><link rel="stylesheet" href="/a.css">
<link rel="icon" href="fav.ico"><script>var x=1;</script><style>b{}</style></head>
<body><img src="x.png"><img srcset="y.png 1x, y2.png 2x"><img src="data:image/png;base64,AA">
<script src="https://cdn.example.net/app.js"></script><img src="x.png"></body></html>`
	base, _ := url.Parse("https://example.com/dir/page.html")
	var rep statsReport
	refs := parseHTMLStats([]byte(page), base, &rep)
	want := []string{"css https://example.com/a.css", "icon https://example.com/dir/fav.ico", "img https://example.com/dir/x.png",
		"img https://example.com/dir/y.png", "js https://cdn.example.net/app.js"}
	if len(refs) != len(want) {
		t.Fatalf("got %d refs: %+v", len(refs), refs)
	}
	for i, r := range refs {
		if r.Type+" "+r.URL != want[i] {
			t.Errorf("%d: %s %s", i, r.Type, r.URL)
		}
	}
	if rep.Title != "Hi & bye" || rep.HeadBytes == 0 || rep.BodyBytes == 0 || rep.InlineJS != 8 || rep.InlineCSS != 3 {
		t.Errorf("report %+v", rep)
	}
}

func TestStatsAgainstLocalServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<html><head><link rel=stylesheet href=/s.css></head><body><img src=/i.png><img src=/missing.png></body></html>`)
	})
	mux.HandleFunc("/s.css", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body{}") })
	mux.HandleFunc("/i.png", func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 2048)) })
	mux.HandleFunc("/missing.png", http.NotFound)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := &Config{Stats: srv.URL, Threads: 2, JSON: true, JSONCompact: true}
	out := captureStdout(t, func() error { return runStats(context.Background(), cfg, &style{width: 100}) })
	for _, want := range []string{`"requests":4`, `"type":"img","count":2,"failed":1`, `"type":"css","count":1,"failed":0,"bytes":6`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
}

func TestVTMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "k" {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"code":"WrongCredentialsError","message":"bad"}}`)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/urls/"):
			io.WriteString(w, `{"data":{"id":"x","attributes":{"last_analysis_stats":{"malicious":2,"harmless":60,"undetected":20},
				"last_analysis_results":{"EngA":{"category":"malicious","result":"phishing"}},"reputation":-5}}}`)
		case strings.HasPrefix(r.URL.Path, "/domains/"):
			io.WriteString(w, `{"data":{"id":"example.com","attributes":{"last_analysis_stats":{"harmless":70},"registrar":"R"}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	vtBase = srv.URL
	cfg := &Config{VT: true, VTKey: "k", Targets: []string{"example.com"}, JSON: true, JSONCompact: true}
	out := captureStdout(t, func() error { return runVT(context.Background(), cfg, &style{width: 100}) })
	if !strings.Contains(out, `"malicious":2`) || !strings.Contains(out, `"registrar":"R"`) || !strings.Contains(out, `"id":"http://example.com/"`) {
		t.Errorf("unexpected output %s", out)
	}
	cfg.VTKey = "bad"
	if err := runVT(context.Background(), cfg, &style{}); err == nil || !strings.Contains(err.Error(), "wrong API key") {
		t.Errorf("bad key: %v", err)
	}
}

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := fn()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
