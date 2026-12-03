# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-03

### Added

- `--mac cisco|win`: show MAC addresses as `xxxx.xxxx.xxxx` or `XX-XX-XX-XX-XX-XX`.
- `--json compact`: one-line JSON output.
- `--ssl <host[:port]>`: TLS certificate check. Shows trust and chain verification, hostname match, issuer, issue and expiry dates with days left, key, signature, fingerprint, the TLS 1.0–1.3 versions the server supports, cipher, ALPN and OCSP stapling.
- `--key [KEY]` for `--listen` / `--test`: an optional shared key (16–64 characters). A bare `--key` on the listener generates a key and prints it. Clients prove they know the key with HMAC-SHA256, and the key itself is never sent.
- `--loop <s>`: repeat a scan (or `--stats`, `--ssl`, `--trace`, `--interface`) every `s` seconds, keeping earlier output.
- `--wk`: scan the well-known TCP and UDP ports.
- `--stats <url>`: web page load statistics. Covers DNS, connect, TLS and header timings, HTML head/body and inline sizes, and parallel (`--threads`) download of images, CSS, JS, fonts and icons with sizes and times per type.
- `--interface [details]`: local adapter settings (name/alias, MAC, IP, mask, gateway, DNS), with advanced properties when `details` is given.
- `--vt <KEY> <url|host>`: VirusTotal URL and domain/IP report. Unknown URLs are submitted automatically.
- New UDP probes: STUN, ONC RPC (portmapper, NFS), CLDAP, RIP, RIPng, OpenVPN.

### Fixed

- UDP scans missed live hosts. For example, `--udp 3478` on a STUN server reported "no hosts up" while nmap found the port open. alleria now sends a real STUN Binding Request, so the port answers `open (stun)`. Without `--ping`, it also runs nmap-style host discovery (ICMP echo, TCP 443/80) for hosts that port probes could not prove alive, so hosts with only open-or-filtered UDP ports are listed.

### Changed

- The `--listen` / `--test` wire protocol was extended (TCP: 56-byte header with a status byte; UDP: 48-byte header and a hello handshake). 0.1.0 clients and listeners are not compatible with 0.2.0.
- In the table, more than 6 open-or-filtered UDP ports on one host are shown as a count.

## [0.1.0] - 2026-11-29

### Added

- First release: one static executable for Windows, Linux and macOS (amd64 and arm64).
- Host discovery with ICMP echo (`--ping`, `--count`, where `0` pings until Ctrl+C). On Windows this needs no admin rights.
- TCP connect scan (`--tcp`) and UDP scan with protocol-aware probes (`--udp`).
- Service and application identification (`--identify`): banners, the HTTP `Server` header, TLS version and certificate CN, and RDP.
- Half-open SYN scan with a delay between probes (`--syn`). It sends raw packets on Linux as root and falls back to connect() + RST elsewhere.
- MTU testing (`--mtu`): ICMP sized to the MTU with Don't Fragment set, and a TCP MSS derived from it.
- Targets can be IPv4/IPv6 addresses, CIDR subnets, ranges, hostnames or lists. Network and broadcast addresses are skipped automatically.
- With no target, the network behind the default gateway is scanned.
- MAC address and vendor for hosts on local subnets, using a built-in OUI database. Hosts that only answer ARP are discovered too.
- Reverse DNS names (`fqdn`).
- Coloured borderless table that fits the terminal width, a live progress area, and `--json` / `--csv` output.
- Traceroute (`--trace`).
- Subnet calculator (`--calc`).
- TCP/UDP throughput tests (`--listen` / `--test`) with parallel streams, per-second rates, and loss, jitter and reordering for UDP.
- Options `--threads`, `--timeout`, `--interval`, `--sync`, `--no-dns`, `--no-color`.
