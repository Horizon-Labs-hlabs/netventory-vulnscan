package asm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

type fakeVulns struct {
	mu       sync.Mutex
	services []scan.Service
	addrs    []netip.Addr
	err      error
}

func (f *fakeVulns) Test(context.Context, scan.SourceOptions) (int, error) { return 1, nil }
func (f *fakeVulns) RunServices(_ context.Context, _ scan.SourceOptions, addrs []netip.Addr, s []scan.Service) ([]protocol.Vuln, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.services = append(f.services, s...)
	f.addrs = append(f.addrs, addrs...)
	return nil, f.err
}

func newTest(t *testing.T, allow string, names map[string]string) (*Scanner, *fakeVulns) {
	t.Helper()
	a, err := guard.Parse(allow)
	if err != nil {
		t.Fatal(err)
	}
	v := &fakeVulns{}
	s, err := New(a, v, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.resolve = func(_ context.Context, name string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, f := range strings.Fields(names[name]) {
			out = append(out, netip.MustParseAddr(f))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
	return s, v
}

func dns(n string) protocol.ASMTarget {
	return protocol.ASMTarget{Key: "dns:" + n, Kind: "dns", Name: n}
}
func ip(a string) protocol.ASMTarget {
	return protocol.ASMTarget{Key: "ip:" + a, Kind: "ip", Address: a}
}

func runScan(t *testing.T, s *Scanner, req Request) (map[string]protocol.ASMHost, []Block) {
	t.Helper()
	if req.Options.Scan.Rate == 0 {
		req.Options.Scan.Rate = 5000
	}
	if req.Options.VulnEvery == 0 {
		req.Options.VulnEvery = 7 * 24 * time.Hour
	}
	var blocks []Block
	hosts := map[string]protocol.ASMHost{}
	if _, err := s.Run(t.Context(), req, func(b Block) error {
		blocks = append(blocks, b)
		for _, h := range b.Hosts {
			hosts[h.Key] = h
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !blocks[len(blocks)-1].Final {
		t.Fatal("last block is not final")
	}
	return hosts, blocks
}

func portOf(t *testing.T, rawURL string) int {
	t.Helper()
	u, _ := url.Parse(rawURL)
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fact(s protocol.ASMService, kind, name string) (string, bool) {
	for _, f := range s.Facts {
		if f.Kind == kind && strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

// banner serves a fixed greeting.
func banner(t *testing.T, addr, text string) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr+":0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, text)
			go func() { time.Sleep(50 * time.Millisecond); _ = c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestWebService(t *testing.T) {
	var n atomic.Int64
	var hosts sync.Map
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts.Store(r.Host+"|"+r.TLS.ServerName, true)
		h := w.Header()
		h.Set("Server", "nginx/1.25.3")
		h.Set("X-Powered-By", "PHP/8.2.1")
		h.Set("X-Request-Id", strconv.FormatInt(n.Add(1), 10))
		h.Set("Strict-Transport-Security", "max-age=1")
		h.Set("Set-Cookie", "PHPSESSID=secret-value; Path=/")
		h.Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><title>Shop \u202e admin</title></html>")
	}))
	defer srv.Close()
	p := portOf(t, srv.URL)
	s, v := newTest(t, "127.0.0.1", map[string]string{"shop.example.com": "127.0.0.1"})
	got, _ := runScan(t, s, Request{Options: Options{Ports: []int{p}}, Targets: []protocol.ASMTarget{dns("shop.example.com")}})
	h := got["dns:shop.example.com"]
	if h.State != "ok" || len(h.Services) != 1 || !slices.Equal(h.Resolved, []string{"127.0.0.1"}) || !h.VulnComplete || !slices.Equal(h.VulnPorts, []int{p}) {
		t.Fatalf("host %+v", h)
	}
	svc := h.Services[0]
	if svc.Name != "https" || !svc.TLS || svc.HTTPStatus != 200 || svc.Title != "Shop admin" {
		t.Fatalf("service %+v", svc)
	}
	for _, w := range [][3]string{
		{"software", "nginx", "1.25.3"}, {"software", "PHP", "8.2.1"}, {"header", "server", "nginx/1.25.3"}, {"header", "strict-transport-security", "max-age=1"},
		{"header", "x-request-id", ""}, {"cookie", "PHPSESSID", ""}, {"tls", "version", "TLS 1.3"},
	} {
		if val, ok := fact(svc, w[0], w[1]); !ok || val != w[2] {
			t.Errorf("%s %s = %q, %v; want %q", w[0], w[1], val, ok, w[2])
		}
	}
	for _, f := range []string{"subject", "issuer", "not_after", "fingerprint", "names"} {
		if val, ok := fact(svc, "cert", f); !ok || val == "" {
			t.Errorf("certificate fact %s is missing", f)
		}
	}
	if _, ok := fact(svc, "header", "content-type"); ok {
		t.Error("standard header reported")
	}
	if strings.Contains(fmt.Sprintf("%+v", h), "secret-value") {
		t.Error("cookie value reported")
	}
	want := "shop.example.com:" + strconv.Itoa(p) + "|shop.example.com"
	hosts.Range(func(k, _ any) bool {
		if k != want {
			t.Errorf("request with host|sni %v, want %v", k, want)
		}
		return true
	})
	if len(v.services) != 1 || v.services[0] != (scan.Service{Key: "dns:shop.example.com", Host: "shop.example.com", Port: p, Scheme: "https"}) {
		t.Errorf("vulnerability scan got %+v", v.services)
	}
}

func TestVirtualHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")
		w.Header().Set("X-Site", host)
		_, _ = io.WriteString(w, "<title>"+host+"</title>") //nolint:gosec // test server
	}))
	defer srv.Close()
	p := portOf(t, srv.URL)
	s, _ := newTest(t, "127.0.0.1", map[string]string{"a.example.com": "127.0.0.1", "b.example.com": "127.0.0.1"})
	got, _ := runScan(t, s, Request{Options: Options{Ports: []int{p}}, Targets: []protocol.ASMTarget{dns("a.example.com"), dns("b.example.com"), ip("127.0.0.1")}})
	for key, want := range map[string]string{"dns:a.example.com": "a.example.com", "dns:b.example.com": "b.example.com", "ip:127.0.0.1": "127.0.0.1"} {
		if h := got[key]; len(h.Services) != 1 || h.Services[0].Title != want {
			t.Errorf("%s: %+v", key, h)
		}
	}
}

// The boundary holds for addresses, names, redirects and exclusions.
func TestBoundary(t *testing.T) {
	var hits atomic.Int64
	outside := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("127.0.0.2 is not available")
	}
	outside.Listener = l
	outside.Start()
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/admin", http.StatusFound)
	}))
	defer inside.Close()
	ports := []int{portOf(t, inside.URL), portOf(t, outside.URL)}

	s, v := newTest(t, "127.0.0.1,127.0.0.3", map[string]string{
		"in.example.com": "127.0.0.1", "out.example.com": "127.0.0.2", "both.example.com": "127.0.0.2 127.0.0.1", "printer.example.com": "127.0.0.3", "meta.example.com": "169.254.169.254",
	})
	got, blocks := runScan(t, s, Request{Options: Options{Ports: ports}, Exclude: []string{"127.0.0.3/32"}, Targets: []protocol.ASMTarget{
		dns("in.example.com"), dns("out.example.com"), dns("both.example.com"), dns("printer.example.com"), dns("meta.example.com"), dns("gone.example.com"),
		ip("127.0.0.2"), ip("127.0.0.3"), ip("not-an-ip"), dns("bad name/../x"), {Key: "net:127.0.0.0/29", Kind: "net", CIDR: "127.0.0.0/29"}, {Key: "net:10.0.0.0/8", Kind: "net", CIDR: "10.0.0.0/8"},
		{Key: "net:192.0.2.0/30", Kind: "net", CIDR: "192.0.2.0/30"},
	}})
	want := map[string]string{"dns:in.example.com": "ok", "dns:out.example.com": "outside", "dns:both.example.com": "ok", "dns:printer.example.com": "excluded",
		"dns:meta.example.com": "outside", "dns:gone.example.com": "unresolved", "ip:127.0.0.2": "outside", "ip:127.0.0.3": "excluded", "ip:127.0.0.1": "ok"}
	if len(got) != len(want) {
		t.Errorf("hosts %v", got)
	}
	for k, st := range want {
		if got[k].State != st {
			t.Errorf("%s: %q, want %q", k, got[k].State, st)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached an address outside the boundary", n)
	}
	if svc := got["dns:in.example.com"].Services; len(svc) != 1 || svc[0].Redirect != outside.URL+"/admin" {
		t.Errorf("redirect must be reported, not followed: %+v", svc)
	}
	for _, a := range v.addrs {
		if a.String() != "127.0.0.1" {
			t.Errorf("vulnerability scan was allowed to reach %s", a)
		}
	}
	nets := blocks[len(blocks)-1].Nets
	if len(nets) != 2 || nets[0].State != "partial" || !nets[0].Complete || nets[1].State != "outside" || nets[1].Complete {
		t.Errorf("nets %+v", nets)
	}
}

func TestDialerChecksEveryConnection(t *testing.T) {
	a, _ := guard.Parse("10.0.0.0/24")
	d := &dialer{boundary: boundary{allow: a, exclude: []netip.Prefix{netip.MustParsePrefix("10.0.0.8/29")}}, lim: newLimiter(1000)}
	for _, x := range []string{"10.0.1.1", "10.0.0.9", "::ffff:10.0.1.1", "::ffff:10.0.0.9", "169.254.169.254", "::1"} {
		if _, err := d.dial(t.Context(), netip.MustParseAddr(x), 80, time.Second); !errors.Is(err, ErrOutside) {
			t.Errorf("%s: %v", x, err)
		}
	}
}

// Netventory says what to scan, but a job cannot name hosts that are no
// targets, and an unreadable exclusion stops the scan.
func TestRequestLimits(t *testing.T) {
	s, _ := newTest(t, "127.0.0.0/8", nil)
	got, _ := runScan(t, s, Request{Options: Options{Ports: []int{1}}, Only: []string{"ip:127.0.0.9", "ip:127.0.0.1", "ip:127.0.1.2"},
		Targets: []protocol.ASMTarget{ip("127.0.0.1"), ip("127.0.0.2"), {Key: "net:127.0.1.0/28", Kind: "net", CIDR: "127.0.1.0/28"}}})
	if len(got) != 2 || got["ip:127.0.0.1"].Key == "" || got["ip:127.0.1.2"].Key == "" {
		t.Fatalf("partial scan covered %v", got)
	}
	if _, err := s.Run(t.Context(), Request{Options: Options{Ports: []int{1}}, Exclude: []string{"nonsense"}, Targets: []protocol.ASMTarget{ip("127.0.0.1")}},
		func(Block) error { t.Error("scanned despite an unreadable exclusion"); return nil }); err == nil {
		t.Fatal("no error")
	}
}

func TestBannersAndKnownPorts(t *testing.T) {
	ssh := banner(t, "127.0.0.1", "SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n")
	ftp := banner(t, "127.0.0.1", "220 (vsFTPd 3.0.5)\r\n")
	s, v := newTest(t, "127.0.0.1", nil)
	recent := time.Now().Add(-time.Hour)
	// The configured list has neither port; they are known from before.
	got, _ := runScan(t, s, Request{Options: Options{Ports: []int{1}}, Targets: []protocol.ASMTarget{ip("127.0.0.1")},
		Known: map[string]protocol.ASMKnown{"ip:127.0.0.1": {Ports: []int{ssh}, Extra: []int{ftp}, VulnsAt: &recent}}})
	h := got["ip:127.0.0.1"]
	if len(h.Services) != 2 {
		t.Fatalf("host %+v", h)
	}
	for _, svc := range h.Services {
		name, soft, ver := "ssh", "OpenSSH", "9.6p1"
		if svc.Port == ftp {
			name, soft, ver = "ftp", "vsftpd", "3.0.5"
		}
		if got, _ := fact(svc, "software", soft); svc.Name != name || got != ver {
			t.Errorf("service %+v", svc)
		}
		if g, _ := fact(svc, "banner", "greeting"); g == "" {
			t.Errorf("no greeting: %+v", svc)
		}
	}
	// Checked an hour ago: only the new port is due.
	if h.VulnComplete || !slices.Equal(h.VulnPorts, []int{ftp}) || len(v.services) != 1 || v.services[0].Port != ftp || v.services[0].Scheme != "" {
		t.Errorf("vulnerability scan: complete %v, ports %v, %+v", h.VulnComplete, h.VulnPorts, v.services)
	}
}

func TestFailedVulnerabilityScanKeepsPorts(t *testing.T) {
	p := banner(t, "127.0.0.1", "SSH-2.0-x\r\n")
	s, v := newTest(t, "127.0.0.1", nil)
	v.err = errors.New("boom")
	var blocks []Block
	_, err := s.Run(t.Context(), Request{Options: Options{Ports: []int{p}, Scan: scan.SourceOptions{Rate: 1000}}, Targets: []protocol.ASMTarget{ip("127.0.0.1")}},
		func(b Block) error { blocks = append(blocks, b); return nil })
	if err == nil || len(blocks) != 1 || blocks[0].Final || len(blocks[0].Hosts[0].Services) != 1 || blocks[0].Hosts[0].VulnComplete || blocks[0].Hosts[0].VulnPorts != nil {
		t.Fatalf("%v, %+v", err, blocks)
	}
}

func TestClassifyBanner(t *testing.T) {
	for in, want := range map[string]string{
		"SSH-2.0-dropbear_2022.83\r\n":                                         "ssh [{software dropbear 2022.83}]",
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n":                          "ssh [{software OpenSSH 8.9p1} {software Ubuntu }]",
		"SSH-2.0-Cisco-1.25\r\n":                                               "ssh [{software Cisco-1.25 }]",
		"220 mail.example.com ESMTP Exim 4.96 Tue, 15 Dec 2026 10:00:00\r\n":   "smtp [{software Exim 4.96}]",
		"220 mail.example.com ESMTP Postfix (Debian/GNU)\r\n":                  "smtp [{software Postfix }]",
		"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n":                       "imap [{software Dovecot }]",
		"+OK Dovecot ready.\r\n":                                               "pop3 [{software Dovecot }]",
		"J\x00\x00\x00\x0a8.0.36\x00abcdefgh":                                  "mysql [{software MySQL 8.0.36}]",
		"Z\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-1:10.11.6+maria~ubu\x00abcdef": "mysql [{software MariaDB 10.11.6}]",
		"-NOAUTH Authentication required.\r\n":                                 "redis []",
		"\xff\xfd\x18\xff\xfd\x20":                                             "telnet []",
		"RFB 003.008\n":                                                        "vnc []",
		"hello":                                                                " []",
		"":                                                                     " []",
	} {
		b := &facts{}
		name := classifyBanner([]byte(in), b)
		if got := fmt.Sprintf("%s %v", name, b.list()); got != want {
			t.Errorf("%q:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestOldTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12} //nolint:gosec // the test needs an outdated server
	srv.StartTLS()
	defer srv.Close()
	p := portOf(t, srv.URL)
	s, _ := newTest(t, "127.0.0.1", nil)
	got, _ := runScan(t, s, Request{Options: Options{Ports: []int{p}}, Targets: []protocol.ASMTarget{ip("127.0.0.1")}})
	svc := got["ip:127.0.0.1"].Services[0]
	if v, _ := fact(svc, "tls", "version"); v != "TLS 1.2" {
		t.Errorf("version %q", v)
	}
	if v, _ := fact(svc, "tls", "legacy"); v != "TLS 1.1" {
		t.Errorf("legacy %q", v)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(100)
	start := time.Now()
	var wg sync.WaitGroup
	for range 21 {
		wg.Go(func() { _ = l.wait(t.Context()) })
	}
	wg.Wait()
	if d := time.Since(start); d < 190*time.Millisecond {
		t.Errorf("21 connections at 100/s took %s", d)
	}
}

func TestParseOptions(t *testing.T) {
	o, err := ParseOptions(map[string]string{"ports": "443, 8000-8002 443", "rate": "900", "vuln_days": "3", "view": "external"}, 100)
	if err != nil || !slices.Equal(o.Ports, []int{443, 8000, 8001, 8002}) || o.Scan.Rate != 100 || o.VulnEvery != 72*time.Hour {
		t.Fatalf("%+v, %v", o, err)
	}
	if o, err = ParseOptions(map[string]string{"ports": "common"}, 50); err != nil || len(o.Ports) < 100 || !slices.IsSorted(o.Ports) {
		t.Fatalf("common ports: %d, %v", len(o.Ports), err)
	}
	for _, bad := range []map[string]string{{"ports": "0"}, {"ports": "1-65535"}, {"ports": "x"}, {"ports": "90-80"}, {"ports": "-5"}, {"vuln_days": "0"}, {"rate": "x"}} {
		if _, err := ParseOptions(bad, 50); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
