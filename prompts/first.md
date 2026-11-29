# Prompts

Project Goal: fast and light network scanner.
Working directory: C:\Users\tsybulkin\workspace\my-github\alleria
Language to use: Go
I want single executable file.
Code: C:\Users\tsybulkin\workspace\my-github\alleria\code
Compiled binaries: C:\Users\tsybulkin\workspace\my-github\alleria\release

## Functions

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
```

Arguments explanations:
- tcp - tcp ports to check if open
- threads - how many threads, default 4, maximum 32, minimum is 1
- identify - try to identify which service/application listening on port
- 192.168.1.0/24 - target to scan, can be IPv4/IPv6 address, subnet or range like 192.168.1.2-30 or 192.168.1.10-192.168.2.10
- perform equatation automatically and exclude broadcast address and subnet address
- if no target specified, then scan default available network, on which gateways specified
- ping - ICMP ping
- count - how many ICMP ping do, default is 3, minumum 1 maximum 0 - means infinite
- udp - UDP ports to check
- mtu size to use between 1 and 9216
- syn - half open scan with delay like --syn 5 menas 5s delay
- json - json output
- csv - csv output
- listen - start TCP/UDP listener, to perform performance check, can be combined with threads
- test - test against listener, can be combined with threads as well
- sync - default scan in async, if sync specified do sync scan agains IP addresses 1 by 1
- trace - trace to the target IP address specified
- timeout - default timeout 250 (ms)
- calc - against IP address or subnet or IP + mask liek 192.168.1.0 255.255.0.0 - output will be subnet calculation (broadcast, usable range etc.)

## Output

Properties:
- Default output like table borderless in terminal
- with maximum width
- try identify mac address for local subnets
- columns:
    - target,
    - fqdn (try to perform DNS reverse lookup),
    - mac (if detected for local subnets),
    - vendor (try to identify using mac address),
    - response_time (average),
    - tcp_ports (only open),
    - udp_ports.
- use different colors
- try to show results while scanning
- show progress, then clear and show only results

## Others

- add CHNAGELOG
- update README