package asm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

const (
	blockSize    = 64 // hosts per uploaded block
	maxHosts     = 65536
	maxAddrs     = 4   // addresses of one name that are scanned
	maxKnown     = 256 // extra ports per host from netventory
	vulnSlack    = 12 * time.Hour
	catchAllPart = 2  // more than 1/2 of the ports open …
	catchAllMin  = 40 // … and at least this many: something answers for the host
)

// VulnEngine checks open services for vulnerabilities (scan.Scanner).
type VulnEngine interface {
	RunServices(ctx context.Context, so scan.SourceOptions, addrs []netip.Addr, services []scan.Service) ([]protocol.Vuln, error)
	Test(ctx context.Context, so scan.SourceOptions) (int, error)
}

// Scanner runs attack surface scans.
type Scanner struct {
	allow     *guard.Allow
	vulns     VulnEngine
	tech      *wappalyzer.Wappalyze
	log       *slog.Logger
	userAgent string
	resolve   resolveFunc
}

func New(allow *guard.Allow, vulns VulnEngine, version string, log *slog.Logger) (*Scanner, error) {
	if allow == nil {
		return nil, errors.New("scan boundary (NV_SCAN_ALLOW) is required")
	}
	tech, err := wappalyzer.New()
	if err != nil {
		return nil, fmt.Errorf("software fingerprints: %w", err)
	}
	return &Scanner{allow: allow, vulns: vulns, tech: tech, log: log, resolve: localResolve,
		userAgent: "netventory-vulnscan/" + version + " (attack surface scan)"}, nil
}

// Request is one scan.
type Request struct {
	Options Options
	Targets []protocol.ASMTarget
	Exclude []string
	Known   map[string]protocol.ASMKnown
	Only    []string // limits the scan to these keys; nil: all targets
	// Full checks every open port for vulnerabilities, not only new ports and
	// hosts that are due (a scan somebody asked for).
	Full bool
}

// Block is one part of the result.
type Block struct {
	Hosts []protocol.ASMHost
	Nets  []protocol.ASMNet
	Vulns []protocol.Vuln
	Final bool
}

// Stats sums up a run for the log.
type Stats struct {
	Hosts, Reachable, Services, Vulns, Outside int
}

// nameRe accepts plain host names only: they end up in URLs and headers.
var nameRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// unit is one address or name to scan.
type unit struct {
	key  string
	host string
	addr netip.Addr // zero for names
}

// Test checks the options and loads the templates.
func (s *Scanner) Test(ctx context.Context, o Options) (int, error) { return s.vulns.Test(ctx, o.Scan) }

// Run scans the targets block by block and hands every block to emit. The last
// block has Final set; without it the run did not complete.
func (s *Scanner) Run(ctx context.Context, req Request, emit func(Block) error) (Stats, error) {
	var st Stats
	b := boundary{allow: s.allow}
	for _, e := range req.Exclude {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			// An exclusion that cannot be read must not be ignored silently.
			return st, fmt.Errorf("invalid exclusion %q", e)
		}
		b.exclude = append(b.exclude, p.Masked())
	}
	r := &run{s: s, req: req, st: &st, cache: map[netip.Addr]*portCache{},
		det: &detector{d: &dialer{boundary: b, lim: newLimiter(req.Options.Scan.Rate)}, tech: s.tech, userAgent: s.userAgent}}
	units, nets := r.expand()
	if len(units) > maxHosts {
		return st, fmt.Errorf("%d addresses are too many for one scan (at most %d)", len(units), maxHosts)
	}
	var vulnErr error
	for chunk := range slices.Chunk(units, blockSize) {
		bl, err := r.block(ctx, chunk)
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		if err != nil {
			vulnErr = err // ports and services are still worth reporting
		}
		if err := emit(bl); err != nil {
			return st, err
		}
	}
	if vulnErr != nil {
		return st, fmt.Errorf("vulnerability scan: %w", vulnErr)
	}
	return st, emit(Block{Final: true, Nets: nets})
}

type run struct {
	s     *Scanner
	req   Request
	st    *Stats
	det   *detector
	mu    sync.Mutex
	cache map[netip.Addr]*portCache // several names may share one address
}

// expand lists the single hosts of the targets and how far the subnets lie
// inside the boundary. Only ever narrows: keys of a job that are no targets of
// the source are ignored.
func (r *run) expand() ([]unit, []protocol.ASMNet) {
	var units []unit
	nets := []protocol.ASMNet{}
	seen := map[string]bool{}
	wanted := func(key string) bool { return r.req.Only == nil || slices.Contains(r.req.Only, key) }
	add := func(u unit) {
		if !seen[u.key] {
			seen[u.key] = true
			units = append(units, u)
		}
	}
	for _, t := range r.req.Targets {
		switch t.Kind {
		case "ip":
			if a, err := netip.ParseAddr(t.Address); err == nil && a.Zone() == "" && wanted(t.Key) {
				a = a.Unmap()
				add(unit{key: t.Key, host: a.String(), addr: a})
			}
		case "dns":
			if n := strings.ToLower(strings.TrimSuffix(t.Name, ".")); nameRe.MatchString(n) && len(n) <= 253 && wanted(t.Key) {
				add(unit{key: t.Key, host: n})
			}
		case "net":
			p, err := netip.ParsePrefix(t.CIDR)
			if err != nil || !p.Addr().Is4() || p.Bits() < 16 {
				continue
			}
			p = p.Masked()
			all := wanted(t.Key)
			state := protocol.StateOK
			if !r.s.allow.Covers(p) {
				state = protocol.StatePartial
			}
			if !r.s.allow.Overlaps(p) {
				state = protocol.StateOutside
			}
			if all {
				nets = append(nets, protocol.ASMNet{CIDR: p.String(), State: state, Complete: state != protocol.StateOutside})
			}
			if state == protocol.StateOutside {
				continue
			}
			for a := p.Addr(); p.Contains(a); a = a.Next() {
				key := "ip:" + a.String()
				// Network and broadcast address, others' networks, exclusions.
				if p.Bits() < 31 && (a == p.Addr() || !p.Contains(a.Next())) || !r.det.d.ok(a) || !all && !wanted(key) {
					continue
				}
				add(unit{key: key, host: a.String(), addr: a})
			}
		}
	}
	return units, nets
}

type hostWork struct {
	host  protocol.ASMHost
	addrs []netip.Addr // checked addresses that were scanned
	vuln  []scan.Service
}

// block scans up to blockSize hosts: ports and services first, then the
// vulnerabilities of the open services in one engine run.
func (r *run) block(ctx context.Context, units []unit) (Block, error) {
	work := make([]hostWork, len(units))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, u := range units {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if p := recover(); p != nil {
					r.s.log.Error("scan of a host failed", "host", u.key, "panic", p)
					work[i] = hostWork{host: protocol.ASMHost{Key: u.key, State: "error", Detail: "internal error"}}
				}
			}()
			work[i] = r.host(ctx, u)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return Block{}, ctx.Err()
	}
	var services []scan.Service
	var addrs []netip.Addr
	for _, w := range work {
		services = append(services, w.vuln...)
		if len(w.vuln) > 0 {
			addrs = append(addrs, w.addrs...)
		}
	}
	vulns, err := r.s.vulns.RunServices(ctx, r.req.Options.Scan, addrs, services)
	bl := Block{Hosts: make([]protocol.ASMHost, 0, len(work)), Vulns: vulns}
	for _, w := range work {
		h := w.host
		if err != nil {
			h.VulnPorts, h.VulnComplete = nil, false // nothing is replaced after a failed check
		}
		bl.Hosts = append(bl.Hosts, h)
		r.st.Hosts++
		r.st.Services += len(h.Services)
		switch h.State {
		case protocol.StateOK:
			r.st.Reachable++
		case protocol.StateOutside:
			r.st.Outside++
		}
	}
	r.st.Vulns += len(vulns)
	return bl, err
}

// host scans one address or name.
func (r *run) host(ctx context.Context, u unit) hostWork {
	w := hostWork{host: protocol.ASMHost{Key: u.key}}
	d := r.det.d
	candidates := []netip.Addr{u.addr}
	if !u.addr.IsValid() {
		addrs, err := r.s.resolve(ctx, u.host)
		if err != nil || len(addrs) == 0 {
			w.host.State = protocol.StateUnresolved
			return w
		}
		for _, a := range addrs {
			w.host.Resolved = append(w.host.Resolved, a.String())
		}
		candidates = addrs
	}
	excluded := 0
	for _, a := range candidates {
		switch {
		case d.excluded(a):
			excluded++
		case d.ok(a) && len(w.addrs) < maxAddrs:
			w.addrs = append(w.addrs, a)
		}
	}
	if len(w.addrs) == 0 {
		w.host.State = protocol.StateOutside
		if excluded > 0 {
			w.host.State = protocol.StateExcluded
		}
		return w
	}
	known := r.req.Known[u.key]
	list := r.ports(u.key, known, w.addrs)
	where := map[int]netip.Addr{}
	for _, a := range w.addrs {
		open, err := r.openPorts(ctx, a, list)
		if err != nil {
			w.host.State = "error"
			w.host.Detail = "port scan was interrupted"
			return w
		}
		for _, p := range open {
			if _, ok := where[p]; !ok {
				where[p] = a
			}
		}
	}
	catchAll := len(where) >= catchAllMin && len(where) > len(list)/catchAllPart
	ports := make([]int, 0, len(where))
	for p := range where {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	for _, p := range ports {
		if ctx.Err() != nil {
			return w
		}
		svc := r.det.detect(ctx, where[p], p, u.host)
		if catchAll && svc.Name == wellKnown[p] && len(svc.Facts) == 0 {
			continue // a firewall or proxy accepts every connection
		}
		w.host.Services = append(w.host.Services, svc)
	}
	if catchAll {
		w.host.Detail = fmt.Sprintf("accepts connections on %d of %d ports; only identified services are listed", len(where), len(list))
	}
	w.host.State = protocol.StateUnreachable
	if len(w.host.Services) > 0 {
		w.host.State = protocol.StateOK
	}
	due := r.req.Full || known.VulnsAt == nil || time.Since(*known.VulnsAt) > r.req.Options.VulnEvery-vulnSlack
	for _, svc := range w.host.Services {
		if !due && slices.Contains(known.Ports, svc.Port) {
			continue
		}
		w.host.VulnPorts = append(w.host.VulnPorts, svc.Port)
		v := scan.Service{Key: u.key, Host: u.host, Port: svc.Port}
		if svc.Name == "http" || svc.Name == "https" {
			v.Scheme = svc.Name
		}
		w.vuln = append(w.vuln, v)
	}
	w.host.VulnComplete = due && len(w.host.Services) > 0
	return w
}

// ports returns the ports to check: the configured list plus those known from
// earlier scans, so a port that left the list is not mistaken for closed.
func (r *run) ports(key string, known protocol.ASMKnown, addrs []netip.Addr) []int {
	out := slices.Clone(r.req.Options.Ports)
	extra := append(slices.Clone(known.Ports), known.Extra...)
	for _, a := range addrs {
		if k := "ip:" + a.String(); k != key {
			extra = append(extra, r.req.Known[k].Extra...)
		}
	}
	for i, p := range extra {
		if i < maxKnown && p >= 1 && p <= 65535 {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// openPorts scans an address once per run; ports another name of the same
// address needs in addition are checked then.
func (r *run) openPorts(ctx context.Context, a netip.Addr, ports []int) ([]int, error) {
	r.mu.Lock()
	c := r.cache[a]
	if c == nil {
		c = &portCache{state: map[int]bool{}}
		r.cache[a] = c
	}
	r.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	missing := []int{}
	for _, p := range ports {
		if _, ok := c.state[p]; !ok {
			missing = append(missing, p)
		}
	}
	open, err := r.det.d.openPorts(ctx, a, missing)
	if err != nil {
		return nil, err
	}
	for _, p := range missing {
		c.state[p] = slices.Contains(open, p)
	}
	out := []int{}
	for _, p := range ports {
		if c.state[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// portCache holds what was found on one address, true for open ports.
type portCache struct {
	mu    sync.Mutex
	state map[int]bool
}
