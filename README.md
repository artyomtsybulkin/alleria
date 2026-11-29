# alleria

Special network tool for admins (part of Windrunner family).

A fast, light network scanner shipped as one static executable with no runtime dependencies. It runs on Windows, Linux and macOS. In one tool it does host discovery, TCP/UDP port checks, service identification, MTU tests, tracing, subnet math and throughput tests.

## Quick start

```bash
alleria                                   # ping-sweep the local network behind the default gateway
alleria --tcp 22,80,443 --identify 192.168.1.0/24
alleria --ping --count 5 192.168.1.0/24
```

## Usage

```bash
alleria --tcp 20,21,22,80,443 --threads 4 --identify 192.168.1.0/24
alleria --ping --count 5 192.168.1.0/24
alleria --udp 67,443 192.168.1.0/24
alleria --mtu 1500 --ping --count 5 192.168.1.0/24
alleria --tcp 20,21,22,80,443 --threads 2 --mtu 1280 192.168.1.0/24
alleria --tcp 20,21,22,80,443 --threads 1 --syn 5 192.168.1.0/24
alleria --ping --count 2 192.168.1.0/24 --json
alleria --ping --count 2 192.168.1.0/24 --csv
alleria --listen --tcp 443
alleria --listen --udp 443
alleria --test --tcp 443 192.168.1.1
alleria --test --udp 443 192.168.1.1
alleria --tcp 20,21,22,80,443 --threads 4 --identify 192.168.1.0/24 --sync
alleria --trace 8.8.8.8
alleria --calc 192.168.1.0 255.255.0.0
```

Options can go before or after the targets. Values can be written as `--flag value` or `--flag=value`.

### Scan options

| Option | Description |
|---|---|
| `--ping` | ICMP echo. This is the default when no `--tcp`/`--udp` is given. |
| `--count <n>` | Echoes per host. Default `3`, minimum `1`. `0` pings until you press Ctrl+C. |
| `--tcp <ports>` | TCP ports to check, e.g. `22,80,443` or `8000-8100`. Only open ports are shown. |
| `--udp <ports>` | UDP ports to check. Protocol-aware probes are sent for DNS, NTP, SNMP, NetBIOS, SSDP, QUIC, DHCP, TFTP, IKE and SIP. `53` = open, `67?` = open or filtered (no answer). |
| `--identify` | Identify the service or application on open TCP ports: banners (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL, …), the HTTP `Server` header, TLS version and certificate CN, and RDP. |
| `--syn <s>` | Half-open SYN scan with a delay of `s` seconds between probes per thread. |
| `--mtu <1-9216>` | Packet size. ICMP echoes are sized to fill the MTU and sent with the Don't Fragment bit. TCP uses an MSS derived from the MTU. Also sets the UDP payload size for `--test`. |
| `--threads <1-32>` | Worker threads. Default `4`. Each thread drives up to 16 probes at once. |
| `--timeout <ms>` | Probe timeout. Default `250`. `--trace` defaults to `1000`. |
| `--interval <ms>` | Delay between echoes to the same host. Default `100` for sweeps and `1000` for a single host or `--count 0`. |
| `--sync` | Scan hosts one at a time. The default is to scan hosts in parallel. |
| `--json`, `--csv` | Machine-readable output on stdout. |
| `--no-dns` | Skip reverse DNS lookups. |
| `--no-color` | Plain output. Colors are also off when `NO_COLOR` is set or output is not a terminal. |

### Targets

| Form | Example |
|---|---|
| IPv4 / IPv6 address | `192.168.1.10`, `fe80::1%eth0` |
| Subnet (CIDR) | `192.168.1.0/24`, `2001:db8::/120` |
| Short range (last octet) | `192.168.1.2-30` |
| Full range | `192.168.1.10-192.168.2.10` |
| Hostname | `server.example.com` |
| List | `10.0.0.1,10.0.0.5 192.168.1.0/28` |

Subnets are expanded automatically. For IPv4, the network and broadcast addresses are left out (except for `/31` and `/32`). For IPv6, the subnet-router anycast address is left out. A single target can expand to at most 1,048,576 hosts.

If you give no target, alleria scans the subnet of the interface that holds the default route (the one with the gateway). If that subnet is larger than `/24`, it scans the `/24` around your own address instead.

### Other modes

| Mode | Description |
|---|---|
| `--trace <host>` | Traceroute using ICMP echo with increasing TTL. `--count` sets probes per hop (default 3). Stops at the target or after 30 hops. |
| `--calc <addr> [mask]` | Subnet calculator. Accepts `10.0.0.0/8`, `10.0.0.0 255.0.0.0`, `10.0.0.0 8` or a bare address (classful mask for IPv4, `/64` for IPv6). It shows network, netmask, wildcard, broadcast, first and last host, the number of addresses and usable hosts, the class and the address type. |
| `--listen --tcp\|--udp <port>` | Starts a listener for throughput tests. It runs until Ctrl+C and prints a summary for each client session. |
| `--test --tcp\|--udp <port> <host>` | Sends data to a listener for `--time` seconds (default 10). It uses `--threads` parallel streams and prints throughput every second. TCP reports sent and received throughput. UDP also reports loss, jitter and out-of-order packets. `--rate <Mbit/s>` limits the UDP send rate. |

## Output

By default results are printed as a borderless table that fits the terminal width, with these columns:

```
TARGET         FQDN             MAC                VENDOR                 RESPONSE_TIME  LOSS  TCP_PORTS
172.24.176.1   -                00:15:5D:21:27:32  Microsoft Corporation  -              100%  -
1.1.1.1        one.one.one.one  -                  -                      14.8ms         0%    80/http (cloudflare)
                                                                                               443/https (TLS1.3 CN=cloudflare-dns.com)
4 of 1024 hosts up, scanned in 20.3s
```

- **target** – the host address.
- **fqdn** – the name from a reverse DNS lookup.
- **mac / vendor** – shown for hosts on directly attached subnets, read from the neighbour (ARP) table. The vendor comes from a built-in OUI database (Wireshark `manuf`). Hosts that only answered ARP are listed too.
- **response_time** – the average ICMP round-trip time, or the average TCP/UDP response time if you didn't ping.
- **loss** – shown with `--ping`. If an `--mtu` test only got "fragmentation needed" back, the column says `frag-needed`.
- **tcp_ports / udp_ports** – open ports. With `--identify`, each port is shown on its own line with its service and product.

While the scan runs, alleria shows the hosts it has found and a progress bar on stderr. When the scan finishes it clears that area and prints only the final table.

## Privileges and platform notes

| Feature | Windows | Linux | macOS |
|---|---|---|---|
| ICMP ping / trace / MTU | no admin needed (ICMP helper API) | root, or unprivileged ping via `net.ipv4.ping_group_range`. Trace needs root. | works unprivileged |
| TCP / UDP scan, identify | ✓ | ✓ | ✓ |
| Raw SYN (`--syn`) | uses connect() and closes with RST instead | real half-open scan with root (IPv4). Without root it falls back to connect() + RST. | uses connect() and closes with RST instead |
| MAC / vendor | IPv4 ARP table | IPv4 ARP table and IPv6 neighbours | IPv4 ARP table |

Windows waits about 1 s before it reports a refused TCP connection. With a short `--timeout`, a closed port can't be told apart from a filtered one. alleria still finds live hosts on local subnets through ARP.

## Building

You need Go 1.26 or newer.

```bash
cd code
go test ./...
./build.sh 0.1.0        # cross-compiles into ../release
```

Release binaries: `alleria-{windows,linux,darwin}-{amd64,arm64}`.

To refresh the vendor database:

```bash
curl -o manuf https://www.wireshark.org/download/automated/data/manuf
go run ./tools/ouigen manuf oui.txt.gz
```

## License

See [LICENSE](LICENSE).
