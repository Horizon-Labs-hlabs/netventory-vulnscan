package guard

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	for _, bad := range []string{"", "0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/16", "nope", "10.0.0.1/33", "fe80::1%eth0"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	a, err := Parse("192.168.178.0/24, 10.10.0.5 2001:db8:1::/48")
	if err != nil {
		t.Fatal(err)
	}
	if got := a.String(); got != "192.168.178.0/24,10.10.0.5/32,2001:db8:1::/48" {
		t.Fatalf("String() = %s", got)
	}
}

func TestContains(t *testing.T) {
	a, _ := Parse("192.168.178.0/24,10.10.0.5,2001:db8:1::/48")
	in := []string{"192.168.178.1", "192.168.178.255", "10.10.0.5", "::ffff:192.168.178.7", "2001:db8:1::1"}
	out := []string{"192.168.179.1", "10.10.0.6", "8.8.8.8", "127.0.0.1", "169.254.169.254", "2001:db8:2::1", "::1"}
	for _, s := range in {
		if !a.Contains(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	for _, s := range out {
		if a.Contains(netip.MustParseAddr(s)) {
			t.Errorf("%s should be denied", s)
		}
	}
}

// The deny list must be the exact complement: no allowed address denied, no
// other address left open.
func TestDenyListIsComplement(t *testing.T) {
	a, _ := Parse("192.168.178.0/24,10.10.0.5,172.16.0.0/12,2001:db8:1::/48")
	var deny []netip.Prefix
	for _, s := range a.DenyList() {
		deny = append(deny, netip.MustParsePrefix(s))
	}
	denied := func(ip netip.Addr) bool {
		for _, p := range deny {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	check := func(ip netip.Addr) {
		if a.Contains(ip) == denied(ip) {
			t.Fatalf("%s: allowed=%t denied=%t", ip, a.Contains(ip), denied(ip))
		}
	}
	for _, s := range []string{"192.168.178.0", "192.168.178.255", "192.168.177.255", "192.168.179.0", "10.10.0.4", "10.10.0.5", "10.10.0.6",
		"172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0", "0.0.0.0", "255.255.255.255", "127.0.0.1", "169.254.169.254",
		"2001:db8:1::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff", "2001:db8:2::", "::", "::1", "fe80::1"} {
		check(netip.MustParseAddr(s))
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 100000 {
		var b [4]byte
		for i := range b {
			b[i] = byte(r.UintN(256))
		}
		check(netip.AddrFrom4(b))
	}
	// IPv4-mapped IPv6 is always denied on the wire.
	if !denied(netip.MustParseAddr("::ffff:8.8.8.8")) || !denied(netip.MustParseAddr("::ffff:192.168.178.1")) {
		t.Fatal("IPv4-mapped IPv6 must be denied")
	}
	if len(deny) > 200 {
		t.Fatalf("deny list unexpectedly long: %d", len(deny))
	}
}

func TestRestrictOnlyNarrows(t *testing.T) {
	a, _ := Parse("10.0.0.0/24,2001:db8::/64")
	r := a.Restrict([]netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("::ffff:10.0.0.5"), netip.MustParseAddr("10.0.1.5"), netip.MustParseAddr("2001:db8::5"), {}})
	if r.String() != "10.0.0.5/32,2001:db8::5/128" {
		t.Fatalf("restricted to %s", r)
	}
	if r.Contains(netip.MustParseAddr("10.0.0.6")) || !r.Contains(netip.MustParseAddr("10.0.0.5")) {
		t.Fatal("wrong boundary")
	}
	if e := a.Restrict(nil); len(e.List()) != 0 || e.Contains(netip.MustParseAddr("10.0.0.5")) || len(e.DenyList()) < 2 {
		t.Fatalf("empty boundary must deny everything: %v", e.DenyList())
	}
}

func TestCovers(t *testing.T) {
	a, _ := Parse("10.0.0.0/24")
	for p, want := range map[string][2]bool{"10.0.0.0/24": {true, true}, "10.0.0.128/25": {true, true}, "10.0.0.0/23": {false, true}, "10.0.1.0/24": {false, false}} {
		x := netip.MustParsePrefix(p)
		if got := [2]bool{a.Covers(x), a.Overlaps(x)}; got != want {
			t.Errorf("%s: covers, overlaps = %v", p, got)
		}
	}
}
