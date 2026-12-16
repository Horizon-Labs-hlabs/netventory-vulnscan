// Package guard enforces the scan boundary the operator sets in the container
// (NV_SCAN_ALLOW). netventory decides what to scan, but never beyond this
// boundary: a compromised server or token cannot aim the scanner at other
// networks.
package guard

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Allow is a set of networks the scanner may connect to.
type Allow struct {
	prefixes []netip.Prefix
}

// maxEntries bounds NV_SCAN_ALLOW.
const maxEntries = 256

// Parse reads a comma/space separated list of CIDRs or single addresses.
// Default routes and other huge ranges are refused: the boundary must be a
// deliberate, local choice.
func Parse(s string) (*Allow, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("no networks given")
	}
	if len(fields) > maxEntries {
		return nil, fmt.Errorf("at most %d networks", maxEntries)
	}
	a := &Allow{}
	for _, f := range fields {
		if strings.Contains(f, "%") {
			return nil, fmt.Errorf("%q: zoned addresses are not supported", f)
		}
		var p netip.Prefix
		var err error
		if strings.Contains(f, "/") {
			p, err = netip.ParsePrefix(f)
		} else {
			var ip netip.Addr
			ip, err = netip.ParseAddr(f)
			if err == nil {
				p = netip.PrefixFrom(ip, ip.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR or IP address", f)
		}
		if !p.IsValid() {
			return nil, fmt.Errorf("%q is not a valid network", f)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
			return nil, fmt.Errorf("%s is too large (minimum /8 for IPv4, /32 for IPv6)", p)
		}
		a.prefixes = append(a.prefixes, p)
	}
	return a, nil
}

// Contains reports whether ip lies inside the boundary.
func (a *Allow) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Zone() != "" {
		return false
	}
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// List returns the networks in CIDR notation.
func (a *Allow) List() []string {
	s := make([]string, len(a.prefixes))
	for i, p := range a.prefixes {
		s[i] = p.String()
	}
	return s
}

// String lists the networks.
func (a *Allow) String() string { return strings.Join(a.List(), ",") }

// Restrict returns a boundary of exactly those of the given addresses that
// lie inside a. It can only narrow the boundary, never widen it.
func (a *Allow) Restrict(addrs []netip.Addr) *Allow {
	out := &Allow{}
	for _, ip := range addrs {
		ip = ip.Unmap()
		p := netip.PrefixFrom(ip, ip.BitLen())
		if ip.IsValid() && a.Contains(ip) && !slices.Contains(out.prefixes, p) {
			out.prefixes = append(out.prefixes, p)
		}
	}
	return out
}

// Overlaps reports whether any address of p lies inside the boundary.
func (a *Allow) Overlaps(p netip.Prefix) bool {
	return slices.ContainsFunc(a.prefixes, p.Overlaps)
}

// Covers reports whether p lies completely inside one network of the boundary.
func (a *Allow) Covers(p netip.Prefix) bool {
	return slices.ContainsFunc(a.prefixes, func(x netip.Prefix) bool { return x.Bits() <= p.Bits() && x.Contains(p.Addr()) })
}

// DenyList returns the complement of the boundary as CIDRs: every IPv4 and
// IPv6 address outside it. The scan engine denies these on every dial, after
// DNS resolution and on redirects. IPv4-mapped IPv6 (::ffff:0:0/96) is
// always denied so it cannot be used to bypass the IPv4 boundary.
func (a *Allow) DenyList() []string {
	var v4, v6 []netip.Prefix
	for _, p := range a.prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	out := complement(netip.MustParsePrefix("0.0.0.0/0"), v4)
	out = append(out, complement(netip.MustParsePrefix("::/0"), v6)...)
	mapped := netip.MustParsePrefix("::ffff:0:0/96")
	if !slices.Contains(out, mapped) {
		out = append(out, mapped)
	}
	s := make([]string, 0, len(out))
	for _, p := range out {
		s = append(s, p.String())
	}
	return s
}

// complement returns the parts of space not covered by allowed, as a minimal
// list of prefixes.
func complement(space netip.Prefix, allowed []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	var walk func(p netip.Prefix)
	walk = func(p netip.Prefix) {
		covered, overlaps := false, false
		for _, a := range allowed {
			if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
				covered = true
				break
			}
			if p.Overlaps(a) {
				overlaps = true
			}
		}
		switch {
		case covered:
			return
		case !overlaps:
			out = append(out, p)
			return
		}
		lo, hi := split(p)
		walk(lo)
		walk(hi)
	}
	walk(space)
	return out
}

// split halves a prefix.
func split(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits)
	b := p.Addr().AsSlice()
	idx := (bits - 1) / 8
	b[idx] |= 0x80 >> ((bits - 1) % 8)
	hiAddr, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(hiAddr, bits)
}
