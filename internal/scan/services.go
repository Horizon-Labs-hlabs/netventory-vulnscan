package scan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

// Service is one open port of an attack surface scan that gets checked for
// vulnerabilities.
type Service struct {
	Key    string // identifies the host in the result
	Host   string // address or name; names are sent as SNI and Host header
	Port   int
	Scheme string // http, https, or empty for anything else
}

// input is the engine's notation of the service: a URL for web services, so
// the engine does not have to probe, host:port otherwise.
func (v Service) input() string {
	hp := net.JoinHostPort(v.Host, strconv.Itoa(v.Port))
	if v.Scheme != "" {
		return v.Scheme + "://" + hp
	}
	return hp
}

// RunServices checks known open services. The boundary of this engine is
// NV_SCAN_ALLOW narrowed to the given addresses: those the services were found
// on. A name that starts to resolve elsewhere, or a redirect to another host
// of the same network, is refused by the dialer.
func (s *Scanner) RunServices(ctx context.Context, so SourceOptions, addrs []netip.Addr, services []Service) ([]protocol.Vuln, error) {
	allow := s.opt.Allow.Restrict(addrs)
	if len(services) == 0 || len(allow.List()) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.newEngine(ctx, so, allow)
	if err != nil {
		return nil, err
	}
	defer e.Close()
	idx := newServiceIndex(services)
	inputs := make([]string, len(services))
	for i, v := range services {
		inputs[i] = v.input()
	}
	e.LoadTargets(inputs, false)

	var vulns []protocol.Vuln
	seen := map[string]bool{}
	var mu sync.Mutex
	err = e.ExecuteCallbackWithCtx(ctx, func(ev *output.ResultEvent) {
		v, ok := idx.find(ev)
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, f := range eventVulns(ev, v.Key, net.JoinHostPort(v.Host, strconv.Itoa(v.Port))) {
			if k := f.ExternalID + "|" + f.CVE + "|" + f.Target; !seen[k] {
				seen[k] = true
				vulns = append(vulns, f)
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out, flagged := filterImplausible(vulns, MaxTemplatesPerTarget)
	for _, m := range flagged {
		s.opt.Log.Warn("implausible result: too many templates matched one target; its findings were discarded",
			"target", m.Target, "templates", m.Templates, "limit", MaxTemplatesPerTarget)
	}
	return out, nil
}

// serviceIndex attributes results to services by host name first: several
// names can share one address and port.
type serviceIndex map[string]Service

func newServiceIndex(services []Service) serviceIndex {
	m := serviceIndex{}
	for _, v := range services {
		m[strings.ToLower(net.JoinHostPort(v.Host, strconv.Itoa(v.Port)))] = v
	}
	return m
}

func (m serviceIndex) find(ev *output.ResultEvent) (Service, bool) {
	for _, cand := range []string{ev.Host, ev.URL, ev.Matched} {
		host, port := hostPort(cand)
		if host == "" {
			continue
		}
		if port == "" {
			port = ev.Port
		}
		if v, ok := m[net.JoinHostPort(host, port)]; ok {
			return v, true
		}
	}
	// Only the address is known: fine as long as it was scanned as such.
	if ip, err := netip.ParseAddr(ev.IP); err == nil {
		v, ok := m[net.JoinHostPort(ip.Unmap().String(), ev.Port)]
		return v, ok
	}
	return Service{}, false
}

// hostPort splits a URL or host:port as the engine reports it; the port of a
// URL defaults to that of its scheme.
func hostPort(s string) (host, port string) {
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", ""
		}
		host, port = u.Hostname(), u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else {
		host = strings.Trim(s, "[]")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return strings.ToLower(host), port
}
