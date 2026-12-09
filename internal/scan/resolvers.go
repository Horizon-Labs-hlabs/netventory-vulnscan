package scan

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// publicResolvers are the resolvers Nuclei's dialer (fastdialer) and DNS
// client use when no list is given. The scanner must never use them: a host
// name met during a scan (a redirect, a TLS name) would be sent to Cloudflare
// or Google, past NV_SCAN_ALLOW and outside the local network.
var publicResolvers = []string{"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53"}

// resolvConf is read for the local resolvers; a variable for tests.
var resolvConf = "/etc/resolv.conf"

// noResolver is used when no local resolver is configured: name lookups then
// fail instead of falling back to public resolvers.
const noResolver = "127.0.0.1:53"

// localResolvers returns the name servers of resolv.conf (the container's
// own DNS, e.g. Docker's 127.0.0.11) as host:53, never a public default.
func localResolvers() []string {
	var out []string
	f, err := os.Open(resolvConf)
	if err == nil {
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 || fields[0] != "nameserver" {
				continue
			}
			a, err := netip.ParseAddr(fields[1])
			if err != nil || a.Zone() != "" {
				continue
			}
			r := net.JoinHostPort(a.Unmap().String(), "53")
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 {
		return []string{noResolver}
	}
	return out
}

// resolversSafe reports whether the engine resolves only through local
// resolvers (checked by the self-test).
func resolversSafe(list []string) bool {
	if len(list) == 0 {
		return false // empty means Nuclei's public defaults
	}
	for _, r := range list {
		if slices.Contains(publicResolvers, r) {
			return false
		}
	}
	return true
}
