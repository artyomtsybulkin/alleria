package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// endpoint is a parsed "scheme://host:port/path" or "host:port" argument.
type endpoint struct {
	Scheme string
	Host   string
	Port   int
	Path   string
	Query  string
}

func (e endpoint) addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

func (e endpoint) URL() string {
	u := url.URL{Scheme: e.Scheme, Host: e.Host, Path: e.Path, RawQuery: e.Query}
	if !(e.Scheme == "https" && e.Port == 443) && !(e.Scheme == "http" && e.Port == 80) {
		u.Host = e.addr()
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// parseEndpoint accepts "https://host[:port]/path", "host:port", "host" and
// "[v6]:port". Without a scheme, port 80/8080/8000 means http, else https.
func parseEndpoint(s string, defPort int) (endpoint, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return endpoint{}, fmt.Errorf("empty address")
	}
	if !strings.Contains(s, "://") {
		scheme := "https"
		if h, p, err := net.SplitHostPort(strings.SplitN(s, "/", 2)[0]); err == nil && h != "" {
			if p == "80" || p == "8080" || p == "8000" {
				scheme = "http"
			}
		}
		s = scheme + "://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		// bare IPv6 without brackets
		if a, err2 := netip.ParseAddr(strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")); err2 == nil {
			return endpoint{Scheme: "https", Host: a.String(), Port: defPort}, nil
		}
		return endpoint{}, fmt.Errorf("invalid address %q", s)
	}
	e := endpoint{Scheme: strings.ToLower(u.Scheme), Host: u.Hostname(), Path: u.Path, Query: u.RawQuery}
	if e.Path == "/" {
		e.Path = ""
	}
	if p := u.Port(); p != "" {
		e.Port, err = strconv.Atoi(p)
		if err != nil || e.Port < 1 || e.Port > 65535 {
			return endpoint{}, fmt.Errorf("invalid port in %q", s)
		}
	} else if e.Scheme == "http" {
		e.Port = 80
	} else {
		e.Port = defPort
	}
	return e, nil
}

type certInfo struct {
	Subject      string   `json:"subject"`
	Issuer       string   `json:"issuer"`
	SANs         []string `json:"san,omitempty"`
	Serial       string   `json:"serial"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	DaysLeft     int      `json:"days_left"`
	SigAlg       string   `json:"signature_algorithm"`
	PublicKey    string   `json:"public_key"`
	SHA256       string   `json:"sha256_fingerprint"`
	IsCA         bool     `json:"is_ca"`
	SelfSigned   bool     `json:"self_signed"`
	OCSPServers  []string `json:"ocsp,omitempty"`
	IssuerCAURLs []string `json:"issuer_url,omitempty"`
}

type sslReport struct {
	Target       string          `json:"target"`
	Address      string          `json:"address"`
	SNI          string          `json:"sni,omitempty"`
	TLSVersion   string          `json:"tls_version"`
	CipherSuite  string          `json:"cipher_suite"`
	ALPN         string          `json:"alpn,omitempty"`
	OCSPStapled  bool            `json:"ocsp_stapled"`
	HandshakeMs  float64         `json:"handshake_ms"`
	Trusted      bool            `json:"trusted"`
	VerifyError  string          `json:"verify_error,omitempty"`
	HostnameOK   bool            `json:"hostname_match"`
	Protocols    map[string]bool `json:"protocols"`
	Certificate  certInfo        `json:"certificate"`
	Chain        []certInfo      `json:"chain"`
	VerifiedPath []string        `json:"verified_chain,omitempty"`
}

var tlsVersionNames = map[uint16]string{tls.VersionTLS10: "TLS1.0", tls.VersionTLS11: "TLS1.1",
	tls.VersionTLS12: "TLS1.2", tls.VersionTLS13: "TLS1.3"}

func runSSL(ctx context.Context, cfg *Config, st *style) error {
	var reports []sslReport
	var firstErr error
	for _, t := range strings.Split(cfg.SSL, ",") {
		if strings.TrimSpace(t) == "" {
			continue
		}
		r, err := checkSSL(ctx, cfg, t)
		if err != nil {
			fmt.Fprintln(os.Stderr, st.e(cRed, fmt.Sprintf("%s: %v", strings.TrimSpace(t), err)))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		reports = append(reports, r)
		if !cfg.JSON && !cfg.CSV {
			printSSL(st, r)
		}
	}
	switch {
	case cfg.JSON:
		if len(reports) == 1 {
			return emitJSON(os.Stdout, cfg, reports[0])
		}
		return emitJSON(os.Stdout, cfg, reports)
	case cfg.CSV:
		fmt.Println("target,address,tls_version,cipher_suite,trusted,hostname_match,subject,issuer,not_before,not_after,days_left,public_key,signature_algorithm,verify_error")
		for _, r := range reports {
			c := r.Certificate
			fmt.Println(csvLine(r.Target, r.Address, r.TLSVersion, r.CipherSuite, fmt.Sprint(r.Trusted), fmt.Sprint(r.HostnameOK),
				c.Subject, c.Issuer, c.NotBefore, c.NotAfter, fmt.Sprint(c.DaysLeft), c.PublicKey, c.SigAlg, r.VerifyError))
		}
	}
	if len(reports) == 0 {
		return firstErr
	}
	return nil
}

func csvLine(fields ...string) string {
	for i, f := range fields {
		if strings.ContainsAny(f, ",\"\n") {
			fields[i] = `"` + strings.ReplaceAll(f, `"`, `""`) + `"`
		}
	}
	return strings.Join(fields, ",")
}

func checkSSL(ctx context.Context, cfg *Config, target string) (sslReport, error) {
	ep, err := parseEndpoint(target, 443)
	if err != nil {
		return sslReport{}, err
	}
	timeout := cfg.Timeout
	if !cfg.timeoutSet {
		timeout = 5 * time.Second
	}
	sni := ep.Host
	if _, err := netip.ParseAddr(sni); err == nil {
		sni = ""
	}
	d := &net.Dialer{Timeout: timeout}
	conf := &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}
	cctx, cancel := context.WithTimeout(ctx, timeout*2)
	defer cancel()
	raw, err := d.DialContext(cctx, "tcp", ep.addr())
	if err != nil {
		return sslReport{}, err
	}
	defer raw.Close()
	tconn := tls.Client(raw, conf)
	hsStart := time.Now()
	if err := tconn.HandshakeContext(cctx); err != nil {
		return sslReport{}, fmt.Errorf("TLS handshake failed: %w", err)
	}
	hs := time.Since(hsStart)
	cs := tconn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return sslReport{}, fmt.Errorf("server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	r := sslReport{
		Target: strings.TrimSpace(target), Address: raw.RemoteAddr().String(), SNI: sni,
		TLSVersion: tlsVersionNames[cs.Version], CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
		ALPN: cs.NegotiatedProtocol, OCSPStapled: len(cs.OCSPResponse) > 0, HandshakeMs: ms(hs),
		Certificate: describeCert(leaf),
	}
	for _, c := range cs.PeerCertificates[1:] {
		r.Chain = append(r.Chain, describeCert(c))
	}
	r.HostnameOK = leaf.VerifyHostname(ep.Host) == nil
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: sni, Intermediates: inter})
	if err != nil {
		r.VerifyError = err.Error()
	} else {
		r.Trusted = true
		for _, c := range chains[0] {
			r.VerifiedPath = append(r.VerifiedPath, certName(c.Subject.CommonName, c.Subject.Organization))
		}
	}
	r.Protocols = probeProtocols(ctx, ep, sni, timeout)
	return r, nil
}

// probeProtocols checks which TLS versions the server accepts.
func probeProtocols(ctx context.Context, ep endpoint, sni string, timeout time.Duration) map[string]bool {
	out := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for v, name := range tlsVersionNames {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout},
				Config: &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: v, MaxVersion: v}}
			cctx, cancel := context.WithTimeout(ctx, timeout*2)
			defer cancel()
			c, err := d.DialContext(cctx, "tcp", ep.addr())
			if err == nil {
				c.Close()
			}
			mu.Lock()
			out[name] = err == nil
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func certName(cn string, org []string) string {
	if cn == "" && len(org) > 0 {
		return org[0]
	}
	if len(org) > 0 && org[0] != cn {
		return cn + " (" + org[0] + ")"
	}
	return cn
}

func describeCert(c *x509.Certificate) certInfo {
	fp := sha256.Sum256(c.Raw)
	ci := certInfo{
		Subject:      certName(c.Subject.CommonName, c.Subject.Organization),
		Issuer:       certName(c.Issuer.CommonName, c.Issuer.Organization),
		Serial:       strings.ToUpper(c.SerialNumber.Text(16)),
		NotBefore:    c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     c.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:     int(time.Until(c.NotAfter).Hours() / 24),
		SigAlg:       c.SignatureAlgorithm.String(),
		PublicKey:    publicKeyDesc(c),
		SHA256:       strings.ToUpper(hex.EncodeToString(fp[:])),
		IsCA:         c.IsCA,
		SelfSigned:   c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil,
		OCSPServers:  c.OCSPServer,
		IssuerCAURLs: c.IssuingCertificateURL,
	}
	ci.SANs = append(ci.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		ci.SANs = append(ci.SANs, ip.String())
	}
	return ci
}

func publicKeyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func printSSL(st *style, r sslReport) {
	row := func(k, v string) {
		if v != "" {
			fmt.Printf("  %s %s\n", st.c(cDim, fmt.Sprintf("%-14s", k)), v)
		}
	}
	c := r.Certificate
	fmt.Printf("%s %s %s\n", st.c(cBold, "TLS"), st.c(cCyan+cBold, r.Target), st.c(cDim, "("+r.Address+")"))
	trust := st.c(cGreen+cBold, "trusted")
	if !r.Trusted {
		trust = st.c(cRed+cBold, "NOT trusted") + st.c(cDim, " – "+r.VerifyError)
	}
	row("status", trust)
	host := st.c(cGreen, "yes")
	if !r.HostnameOK {
		host = st.c(cRed, "no")
	}
	row("hostname match", host)
	days := fmt.Sprintf("%d days left", c.DaysLeft)
	switch {
	case c.DaysLeft < 0:
		days = st.c(cRed+cBold, fmt.Sprintf("EXPIRED %d days ago", -c.DaysLeft))
	case c.DaysLeft < 30:
		days = st.c(cYellow+cBold, days)
	default:
		days = st.c(cGreen, days)
	}
	row("subject", st.c(cCyan, c.Subject))
	if len(c.SANs) > 0 {
		sans := c.SANs
		more := ""
		if len(sans) > 8 {
			more = st.c(cDim, fmt.Sprintf(" (+%d more)", len(sans)-8))
			sans = sans[:8]
		}
		row("alt names", strings.Join(sans, ", ")+more)
	}
	row("issuer", st.c(cMagenta, c.Issuer))
	row("issued", c.NotBefore)
	row("expires", c.NotAfter+"  "+days)
	row("public key", c.PublicKey)
	row("signature", c.SigAlg)
	row("serial", c.Serial)
	row("sha256", c.SHA256)
	if c.SelfSigned {
		row("self-signed", st.c(cYellow, "yes"))
	}
	row("protocol", st.c(cBold, r.TLSVersion)+"  "+r.CipherSuite)
	var protos []string
	for _, v := range []string{"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"} {
		switch {
		case r.Protocols[v] && (v == "TLS1.0" || v == "TLS1.1"):
			protos = append(protos, st.c(cYellow, v+" yes"))
		case r.Protocols[v]:
			protos = append(protos, st.c(cGreen, v+" yes"))
		default:
			protos = append(protos, st.c(cGray, v+" no"))
		}
	}
	row("supported", strings.Join(protos, "  "))
	row("alpn", r.ALPN)
	stapled := "no"
	if r.OCSPStapled {
		stapled = "yes"
	}
	row("ocsp stapling", stapled)
	if len(c.OCSPServers) > 0 {
		row("ocsp", strings.Join(c.OCSPServers, ", "))
	}
	row("handshake", fmtRTT(time.Duration(r.HandshakeMs*1e6)))
	if len(r.VerifiedPath) > 0 {
		row("chain", strings.Join(r.VerifiedPath, st.c(cDim, " → ")))
	} else {
		var names []string
		for _, x := range append([]certInfo{c}, r.Chain...) {
			names = append(names, x.Subject)
		}
		row("sent chain", strings.Join(names, st.c(cDim, " → ")))
	}
	fmt.Println()
}
