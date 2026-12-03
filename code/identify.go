package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var wellKnownTCP = map[int]string{
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
	88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
	179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "rsh", 515: "printer",
	548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 853: "dns-tls",
	873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql",
	1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
	3000: "http-alt", 3128: "squid", 3306: "mysql", 3389: "rdp", 4369: "epmd", 5000: "upnp",
	5060: "sip", 5222: "xmpp", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "winrm",
	5986: "winrm-tls", 6379: "redis", 6443: "kube-api", 8000: "http-alt", 8080: "http-proxy",
	8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9100: "jetdirect",
	9200: "elasticsearch", 9443: "https-alt", 10250: "kubelet", 11211: "memcached", 27017: "mongodb",
	49: "tacacs", 119: "nntp", 464: "kpasswd", 2379: "etcd", 2380: "etcd-peer", 3268: "ldap-gc",
	3269: "ldaps-gc", 3478: "stun", 5061: "sips", 6514: "syslog-tls", 8006: "proxmox", 8123: "home-assistant",
	8883: "mqtts", 9092: "kafka", 9300: "elasticsearch-node",
}

var wellKnownUDP = map[int]string{
	53: "dns", 67: "dhcp", 68: "dhcp-client", 69: "tftp", 123: "ntp", 137: "netbios-ns",
	138: "netbios-dgm", 161: "snmp", 162: "snmp-trap", 443: "quic", 500: "ike", 514: "syslog",
	520: "rip", 1194: "openvpn", 1812: "radius", 1900: "ssdp", 4500: "ipsec-nat", 5060: "sip",
	5353: "mdns", 51820: "wireguard",
	88: "kerberos", 111: "rpcbind", 389: "cldap", 464: "kpasswd", 521: "ripng", 1701: "l2tp",
	1813: "radius-acct", 2049: "nfs", 2055: "netflow", 3389: "rdp-udp", 3478: "stun", 3479: "stun",
	4739: "ipfix", 5404: "corosync", 5405: "corosync",
}

var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 853: true, 993: true, 995: true,
	2376: true, 5986: true, 6443: true, 8443: true, 9443: true, 10250: true}

var (
	reServer = regexp.MustCompile(`(?im)^server:\s*(.+?)\s*$`)
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)
	rePrint  = regexp.MustCompile(`[^\x20-\x7e]+`)
)

// identify connects to an open TCP port and tries to name the service and
// the product behind it (banner grabbing, HTTP and TLS probes).
func identify(ctx context.Context, cfg *Config, dst netip.Addr, port int) (service, product string) {
	wait := max(cfg.Timeout*2, 600*time.Millisecond)
	service = wellKnownTCP[port]

	if tlsPorts[port] {
		if s, p, ok := probeTLS(ctx, cfg, dst, port, wait); ok {
			return s, p
		}
	}

	c, err := tcpDialer(cfg, dst).DialContext(ctx, "tcp", hostPort(dst, port))
	if err != nil {
		return service, ""
	}
	defer c.Close()

	// 1. passive banner
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	if n > 0 {
		if s, p := parseBanner(buf[:n]); s != "" {
			return s, p
		}
		return orDefault(service, "unknown"), clean(string(buf[:n]), 40)
	}

	// 2. active probe
	probe := []byte("HEAD / HTTP/1.0\r\nHost: " + dst.String() + "\r\nUser-Agent: alleria\r\n\r\n")
	if port == 3389 { // RDP X.224 connection request
		probe = []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	}
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(probe); err != nil {
		return service, ""
	}
	n, _ = readAtLeast(c, buf, wait)
	if n == 0 {
		// silent after HTTP: maybe TLS on a non-standard port
		if !tlsPorts[port] {
			if s, p, ok := probeTLS(ctx, cfg, dst, port, wait); ok {
				return s, p
			}
		}
		return service, ""
	}
	if s, p := parseBanner(buf[:n]); s != "" {
		return s, p
	}
	return service, ""
}

func readAtLeast(c net.Conn, buf []byte, wait time.Duration) (int, error) {
	total := 0
	deadline := time.Now().Add(wait)
	for total < len(buf) {
		c.SetReadDeadline(deadline)
		n, err := c.Read(buf[total:])
		total += n
		if err != nil || bytes.Contains(buf[:total], []byte("\r\n\r\n")) {
			return total, err
		}
	}
	return total, nil
}

func probeTLS(ctx context.Context, cfg *Config, dst netip.Addr, port int, wait time.Duration) (string, string, bool) {
	d := tcpDialer(cfg, dst)
	d.Timeout = wait
	td := tls.Dialer{NetDialer: d, Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}}
	cctx, cancel := context.WithTimeout(ctx, wait*2)
	defer cancel()
	c, err := td.DialContext(cctx, "tcp", hostPort(dst, port))
	if err != nil {
		return "", "", false
	}
	defer c.Close()
	tc := c.(*tls.Conn)
	st := tc.ConnectionState()
	ver := map[uint16]string{tls.VersionTLS10: "TLS1.0", tls.VersionTLS11: "TLS1.1", tls.VersionTLS12: "TLS1.2", tls.VersionTLS13: "TLS1.3"}[st.Version]
	var parts []string
	svc := orDefault(wellKnownTCP[port], "tls")
	if st.NegotiatedProtocol == "h2" || st.NegotiatedProtocol == "http/1.1" || svc == "tls" || strings.HasPrefix(svc, "http") {
		// ask for the Server header over TLS
		c.SetDeadline(time.Now().Add(wait))
		if st.NegotiatedProtocol != "h2" {
			c.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + dst.String() + "\r\nUser-Agent: alleria\r\n\r\n"))
			buf := make([]byte, 4096)
			n, _ := readAtLeast(c, buf, wait)
			if m := reServer.FindSubmatch(buf[:n]); m != nil {
				parts = append(parts, clean(string(m[1]), 30))
			}
			if bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
				svc = "https"
			}
		} else {
			svc = "https"
		}
	}
	parts = append(parts, ver)
	if len(st.PeerCertificates) > 0 {
		if cn := st.PeerCertificates[0].Subject.CommonName; cn != "" {
			parts = append(parts, "CN="+clean(cn, 30))
		}
	}
	return svc, strings.Join(parts, " "), true
}

var (
	reSSH   = regexp.MustCompile(`^SSH-[\d.]+-(\S+)`)
	reFTP   = regexp.MustCompile(`(?i)^220[ -](.*ftp.*)`)
	reSMTP  = regexp.MustCompile(`(?i)^220[ -](.*(smtp|mail|postfix|exim|sendmail).*)`)
	reVer   = regexp.MustCompile(`\(([^)]+)\)`)
	reMySQL = regexp.MustCompile(`^.\x00\x00\x00\x0a([\d.]+[\w.-]*)\x00`)
)

func parseBanner(b []byte) (service, product string) {
	s := string(b)
	first := strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	switch {
	case reSSH.MatchString(s):
		return "ssh", reSSH.FindStringSubmatch(s)[1]
	case strings.HasPrefix(s, "HTTP/"):
		p := ""
		if m := reServer.FindStringSubmatch(s); m != nil {
			p = clean(m[1], 40)
		} else if m := reTitle.FindStringSubmatch(s); m != nil {
			p = clean(m[1], 40)
		}
		return "http", p
	case reFTP.MatchString(first):
		return "ftp", productFrom(reFTP.FindStringSubmatch(first)[1])
	case reSMTP.MatchString(first):
		return "smtp", productFrom(reSMTP.FindStringSubmatch(first)[1])
	case strings.HasPrefix(first, "220"):
		return "ftp/smtp", clean(first[3:], 40)
	case strings.HasPrefix(first, "+OK"):
		return "pop3", clean(first[3:], 40)
	case strings.HasPrefix(first, "* OK"):
		return "imap", clean(first[4:], 40)
	case strings.HasPrefix(s, "RFB "):
		return "vnc", "RFB " + clean(s[4:], 10)
	case reMySQL.MatchString(s):
		return "mysql", reMySQL.FindStringSubmatch(s)[1]
	case len(b) >= 4 && b[0] == 0x03 && b[1] == 0x00:
		return "rdp", ""
	case len(b) >= 3 && b[0] == 0x15 && b[1] == 0x03:
		return "tls", "alert"
	case strings.HasPrefix(s, "-ERR") || strings.HasPrefix(s, "+PONG"):
		return "redis", ""
	case strings.Contains(s, "AMQP"):
		return "amqp", ""
	case strings.HasPrefix(first, "SSH-"):
		return "ssh", clean(first, 40)
	}
	return "", ""
}

func productFrom(s string) string {
	if m := reVer.FindStringSubmatch(s); m != nil {
		return clean(m[1], 40)
	}
	return clean(s, 40)
}

func clean(s string, n int) string {
	s = strings.TrimSpace(rePrint.ReplaceAllString(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func describePort(p PortResult) string {
	s := fmt.Sprint(p.Port)
	if p.Service != "" {
		s += "/" + p.Service
	}
	if p.Product != "" {
		s += " (" + p.Product + ")"
	}
	return s
}
