package asm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
)

// ErrOutside is returned for every connection to an address outside the scan
// boundary or on the exclusion list.
var ErrOutside = errors.New("address outside the scan boundary")

// limiter spaces connections evenly: rate per second, no bursts.
type limiter struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func newLimiter(rate int) *limiter { return &limiter{gap: time.Second / time.Duration(max(rate, 1))} }

func (l *limiter) wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	d := l.next.Sub(now)
	l.next = l.next.Add(l.gap)
	l.mu.Unlock()
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// boundary decides which addresses may be contacted in one run.
type boundary struct {
	allow   *guard.Allow
	exclude []netip.Prefix
}

func (b boundary) excluded(ip netip.Addr) bool {
	return slices.ContainsFunc(b.exclude, func(p netip.Prefix) bool { return p.Contains(ip.Unmap()) })
}

func (b boundary) ok(ip netip.Addr) bool { return b.allow.Contains(ip) && !b.excluded(ip) }

// dialer opens connections to address literals inside the boundary.
type dialer struct {
	boundary
	lim *limiter
}

// dial connects to ip:port. The address is checked before and, through
// Control, right before the connect call on the address that is really used.
func (d *dialer) dial(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, error) {
	if !d.ok(ip) {
		return nil, ErrOutside
	}
	if err := d.lim.wait(ctx); err != nil {
		return nil, err
	}
	nd := net.Dialer{
		Timeout:   timeout,
		KeepAlive: -1,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !d.ok(ap.Addr()) {
				return ErrOutside
			}
			return nil
		},
	}
	return nd.DialContext(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()) //nolint:gosec // port is validated to 1–65535
}

// resolveFunc returns the addresses of a name; a variable for tests.
type resolveFunc func(ctx context.Context, name string) ([]netip.Addr, error)

// localResolve asks only the resolvers of the container's /etc/resolv.conf.
// It is an own resolver because scan.Lockdown disables the default one.
func localResolve(ctx context.Context, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// The trailing dot keeps search domains out: only this name is meant.
	addrs, err := (&net.Resolver{PreferGo: true}).LookupNetIP(ctx, "ip", name+".")
	if err != nil {
		return nil, err
	}
	out := []netip.Addr{}
	for _, a := range addrs {
		if a = a.Unmap(); a.Zone() == "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out, nil
}

// openPorts connects to each port once and returns those that accept.
func (d *dialer) openPorts(ctx context.Context, ip netip.Addr, ports []int) ([]int, error) {
	const workers = 32
	var mu sync.Mutex
	open := []int{}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := d.dial(ctx, ip, p, 3*time.Second)
			if err != nil {
				return
			}
			_ = c.Close()
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("port scan: %w", ctx.Err())
	}
	slices.Sort(open)
	return open, nil
}
