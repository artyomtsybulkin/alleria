//go:build !windows && !linux

package main

import (
	"os/exec"
	"strings"
)

// osInterfaces (macOS / BSD): default gateways from `route -n get`, DNS from
// /etc/resolv.conf or `scutil --dns`, media and status from ifconfig.
func osInterfaces(details bool) ([]*ifaceInfo, error) {
	list := baseInterfaces()
	gw := map[string][]string{}
	for _, fam := range [][]string{{"-n", "get", "default"}, {"-n", "get", "-inet6", "default"}} {
		b, err := exec.Command("route", fam...).Output()
		if err != nil {
			continue
		}
		var g, ifn string
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			switch k {
			case "gateway":
				g = strings.TrimSpace(v)
			case "interface":
				ifn = strings.TrimSpace(v)
			}
		}
		if g != "" && ifn != "" {
			gw[ifn] = append(gw[ifn], g)
		}
	}
	dns := resolvConf()
	if len(dns) == 0 {
		if b, err := exec.Command("scutil", "--dns").Output(); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && strings.HasPrefix(k, "nameserver[") {
					dns = appendUniq(dns, strings.TrimSpace(v))
				}
			}
		}
	}
	for _, i := range list {
		i.Gateways = gw[i.Name]
		if len(i.Gateways) > 0 {
			i.DNS = dns
		}
		if details {
			if b, err := exec.Command("ifconfig", i.Name).Output(); err == nil {
				for _, line := range strings.Split(string(b), "\n") {
					if k, v, ok := strings.Cut(strings.TrimSpace(line), ": "); ok && (k == "media" || k == "status" || k == "ether" || k == "options") {
						i.add(k, strings.TrimSpace(v))
					}
				}
			}
		}
	}
	return list, nil
}

func appendUniq(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
