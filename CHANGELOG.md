# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/).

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
