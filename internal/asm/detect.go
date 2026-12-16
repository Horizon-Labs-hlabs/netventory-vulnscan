package asm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

const (
	maxBody     = 256 << 10
	maxValue    = 512
	ioTimeout   = 8 * time.Second
	bannerWait  = 2 * time.Second
	maxHeaders  = 64
	maxCookies  = 32
	maxSoftware = 24
)

// standardHeaders say nothing about the system behind a service; everything
// else is reported.
var standardHeaders = map[string]bool{
	"accept-ranges": true, "age": true, "allow": true, "alt-svc": true, "cache-control": true, "connection": true, "content-disposition": true,
	"content-encoding": true, "content-language": true, "content-length": true, "content-location": true, "content-type": true, "date": true, "etag": true,
	"expires": true, "keep-alive": true, "last-modified": true, "link": true, "location": true, "p3p": true, "pragma": true, "retry-after": true,
	"set-cookie": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "vary": true,
}

// detector identifies services. host is the name sent as SNI and Host header;
// connections only ever go to the checked address.
type detector struct {
	d         *dialer
	tech      *wappalyzer.Wappalyze
	userAgent string
}

// detect returns what the service on ip:port reveals.
func (x *detector) detect(ctx context.Context, ip netip.Addr, port int, host string) (s protocol.ASMService) {
	s.Port = port
	b := &facts{}
	defer func() { s.Facts = b.list() }()

	web := port == 80 || port == 443 || port/10 == 808 || port/10 == 844
	if !web {
		if s.Name = x.greeting(ctx, ip, port, nil, b); s.Name != "" {
			return s
		}
	}
	if x.tls(ctx, ip, port, host, b) {
		s.TLS = true
	}
	if x.http(ctx, ip, port, host, &s, b) {
		return s
	}
	// Neither web nor a talkative service: some answer an unknown request with
	// a telling error, others only identify themselves after TLS.
	if s.TLS {
		s.Name = wellKnown[port]
		return s
	}
	s.Name = x.greeting(ctx, ip, port, []byte("\r\n\r\n"), b)
	if s.Name == "" {
		s.Name = wellKnown[port]
	}
	return s
}

// greeting identifies a service by its banner. The text itself is only kept
// if it is readable and the same twice: some contain the time or a counter.
func (x *detector) greeting(ctx context.Context, ip netip.Addr, port int, send []byte, b *facts) string {
	raw := x.banner(ctx, ip, port, send)
	if len(raw) == 0 {
		return ""
	}
	name := classifyBanner(raw, b)
	if line := firstLine(raw); line != "" && line == firstLine(x.banner(ctx, ip, port, send)) {
		b.add("banner", "greeting", line)
	}
	return name
}

// firstLine returns the first line of a text banner, "" for binary data.
func firstLine(raw []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimLeft(raw, "\r\n"), []byte{'\n'})
	for _, c := range line {
		if c == 0x7f || c < 0x20 && c != '\r' && c != '\t' {
			return ""
		}
	}
	return clean(string(line), 256)
}

// banner reads what a service sends on its own, or after a harmless line.
func (x *detector) banner(ctx context.Context, ip netip.Addr, port int, send []byte) []byte {
	c, err := x.d.dial(ctx, ip, port, ioTimeout)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(bannerWait))
	if send != nil {
		if _, err := c.Write(send); err != nil {
			return nil
		}
	}
	buf := make([]byte, 1024)
	n, _ := c.Read(buf)
	return buf[:n]
}

// ------------------------------------------------------------------ facts

type facts struct{ l []protocol.ASMFact }

func (f *facts) add(kind, name, value string) {
	name, value = clean(name, 100), clean(value, maxValue)
	if kind == "cert" && name == "names" {
		return // set directly, may be longer
	}
	if name == "" {
		return
	}
	for i, o := range f.l {
		if o.Kind == kind && strings.EqualFold(o.Name, name) {
			if o.Value == "" {
				f.l[i].Value = value
			}
			return
		}
	}
	f.l = append(f.l, protocol.ASMFact{Kind: kind, Name: name, Value: value})
}

func (f *facts) list() []protocol.ASMFact {
	out := slices.Clone(f.l)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// clean makes remote text printable and single-line.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// ---------------------------------------------------------------- banners

// softwareNames maps product tokens to the names the web fingerprints use, so
// the same software is not listed twice.
var softwareNames = map[string]string{
	"apache": "Apache HTTP Server", "microsoft-iis": "IIS", "php": "PHP", "nginx": "Nginx", "openssl": "OpenSSL", "openssh": "OpenSSH", "asp.net": "Microsoft ASP.NET",
	"python": "Python", "lighttpd": "lighttpd", "werkzeug": "Flask", "express": "Express", "envoy": "Envoy", "caddy": "Caddy",
}

var (
	bannerSoftware = []struct {
		re   *regexp.Regexp
		name string // empty: first group
	}{
		{regexp.MustCompile(`(?i)\bvsftpd ([0-9][\w.]*)`), "vsftpd"},
		{regexp.MustCompile(`(?i)\bproftpd ([0-9][\w.]*)`), "ProFTPD"},
		{regexp.MustCompile(`(?i)\bpure-ftpd\b()`), "Pure-FTPd"},
		{regexp.MustCompile(`(?i)\bfilezilla server(?: version)? ?([0-9][\w.]*)?`), "FileZilla Server"},
		{regexp.MustCompile(`(?i)\bpostfix\b()`), "Postfix"},
		{regexp.MustCompile(`(?i)\bexim ([0-9][\w.]*)`), "Exim"},
		{regexp.MustCompile(`(?i)\bsendmail ([0-9][\w./]*)`), "Sendmail"},
		{regexp.MustCompile(`(?i)\bmicrosoft esmtp mail service(?:, version: ([0-9.]+))?`), "Microsoft SMTP Service"},
		{regexp.MustCompile(`(?i)\bdovecot\b()`), "Dovecot"},
		{regexp.MustCompile(`(?i)\bcyrus imap[a-z0-9]* v?([0-9][\w.]*)`), "Cyrus IMAP"},
	}
	versionRe = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+~_-]*$`)
)

// classifyBanner names a service by its greeting or by its answer to an
// unknown request and collects the software it mentions.
func classifyBanner(raw []byte, b *facts) string {
	text := string(raw)
	line, _, _ := strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
	name := ""
	switch {
	case strings.HasPrefix(line, "SSH-"):
		// SSH-2.0-OpenSSH_9.6p1 Debian-3
		name = "ssh"
		if p := strings.SplitN(strings.TrimSpace(line), "-", 3); len(p) == 3 {
			product, comment, _ := strings.Cut(p[2], " ")
			soft, ver, _ := strings.Cut(product, "_")
			if !versionRe.MatchString(ver) {
				ver = ""
			}
			b.add("software", softwareName(soft), ver)
			if distro, _, _ := strings.Cut(comment, "-"); distro == "Debian" || distro == "Ubuntu" || distro == "FreeBSD" {
				b.add("software", distro, "")
			}
		}
	case strings.HasPrefix(line, "RFB "):
		name = "vnc"
	case strings.HasPrefix(line, "220") && strings.Contains(strings.ToUpper(line), "FTP"):
		name = "ftp"
	case strings.HasPrefix(line, "220") && strings.Contains(strings.ToUpper(line), "SMTP"), strings.HasPrefix(line, "554 ") && strings.Contains(strings.ToUpper(line), "SMTP"):
		name = "smtp"
	case strings.HasPrefix(line, "220"):
		name = "ftp"
		if strings.Contains(strings.ToLower(line), "mail") {
			name = "smtp"
		}
	case strings.HasPrefix(line, "+OK"):
		name = "pop3"
	case strings.HasPrefix(line, "* OK"), strings.HasPrefix(line, "* PREAUTH"):
		name = "imap"
	case strings.HasPrefix(line, "-ERR"), strings.HasPrefix(line, "-DENIED"), strings.HasPrefix(line, "-NOAUTH"):
		name = "redis"
	case strings.HasPrefix(line, "@RSYNCD:"):
		name = "rsync"
	case strings.HasPrefix(line, "<<<check_mk>>>"):
		name = "checkmk-agent"
		if _, v, ok := strings.Cut(text, "Version: "); ok {
			v, _, _ = strings.Cut(v, "\n")
			b.add("software", "Checkmk agent", v)
		}
		return name // the rest is an inventory, not a banner
	case len(raw) > 2 && raw[0] == 0xff && raw[1] >= 0xfb:
		return "telnet"
	case len(raw) > 6 && raw[3] == 0 && raw[4] == 0x0a:
		// MySQL handshake: 3 byte length, sequence 0, protocol 10, version\0.
		if ver, _, ok := bytes.Cut(raw[5:], []byte{0}); ok && len(ver) < 100 {
			v := string(ver)
			if i := strings.Index(v, "MariaDB"); i >= 0 {
				v = strings.TrimSuffix(strings.TrimPrefix(v, "5.5.5-"), "-MariaDB")
				v, _, _ = strings.Cut(v, "-MariaDB")
				b.add("software", "MariaDB", v)
			} else {
				b.add("software", "MySQL", v)
			}
			return "mysql"
		}
	case len(raw) > 6 && raw[3] == 0 && raw[4] == 0xff:
		return "mysql" // "host is not allowed to connect"
	}
	if name == "" {
		return ""
	}
	for _, p := range bannerSoftware {
		if m := p.re.FindStringSubmatch(line); m != nil {
			b.add("software", p.name, m[1])
		}
	}
	return name
}

func softwareName(s string) string {
	if n, ok := softwareNames[strings.ToLower(s)]; ok {
		return n
	}
	return s
}

// -------------------------------------------------------------------- TLS

var tlsVersions = map[uint16]string{tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}

func tlsConfig(host string, minV, maxV uint16) *tls.Config {
	c := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // the scan reads certificates and versions, it trusts nothing it receives
		MinVersion:         minV, MaxVersion: maxV,
	}
	if _, err := netip.ParseAddr(host); err != nil {
		c.ServerName = host
	}
	if minV < tls.VersionTLS12 {
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			c.CipherSuites = append(c.CipherSuites, s.ID)
		}
	}
	return c
}

func (x *detector) handshake(ctx context.Context, ip netip.Addr, port int, cfg *tls.Config) (*tls.ConnectionState, error) {
	c, err := x.d.dial(ctx, ip, port, ioTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(ctx, ioTimeout)
	defer cancel()
	t := tls.Client(c, cfg)
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := t.ConnectionState()
	return &st, nil
}

// tls reads the certificate and the protocol versions of a TLS service.
func (x *detector) tls(ctx context.Context, ip netip.Addr, port int, host string, b *facts) bool {
	st, err := x.handshake(ctx, ip, port, tlsConfig(host, tls.VersionTLS10, tls.VersionTLS13))
	if err != nil {
		// A server that asks for a client certificate or rejects the name is
		// still a TLS service.
		var remote *net.OpError
		return errors.As(err, &remote) && remote.Op == "remote error"
	}
	b.add("tls", "version", tlsVersions[st.Version])
	if old, err := x.handshake(ctx, ip, port, tlsConfig(host, tls.VersionTLS10, tls.VersionTLS11)); err == nil {
		b.add("tls", "legacy", tlsVersions[old.Version])
	}
	if len(st.PeerCertificates) > 0 {
		certFacts(st.PeerCertificates[0], b)
	}
	return true
}

func certFacts(c *x509.Certificate, b *facts) {
	b.add("cert", "subject", c.Subject.String())
	b.add("cert", "issuer", c.Issuer.String())
	b.add("cert", "not_before", c.NotBefore.UTC().Format(time.RFC3339))
	b.add("cert", "not_after", c.NotAfter.UTC().Format(time.RFC3339))
	if bytes.Equal(c.RawIssuer, c.RawSubject) {
		b.add("cert", "self_signed", "true")
	}
	sum := sha256.Sum256(c.Raw)
	b.add("cert", "fingerprint", hex.EncodeToString(sum[:]))
	names := []string{}
	size := 0
	for _, n := range c.DNSNames {
		if n = clean(n, 253); n != "" && size+len(n) < 3900 {
			names = append(names, n)
			size += len(n) + 2
		}
	}
	if len(names) > 0 {
		b.l = append(b.l, protocol.ASMFact{Kind: "cert", Name: "names", Value: strings.Join(names, ", ")})
	}
}

// ------------------------------------------------------------------- HTTP

type answer struct {
	status  int
	header  http.Header
	body    []byte
	address string // Location
}

// get sends one GET request. Redirects are reported, never followed, and the
// body is limited and stays in the scanner.
func (x *detector) get(ctx context.Context, ip netip.Addr, port int, host, path string, useTLS bool) (*answer, error) {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	hostport := host
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	}
	if standard := map[bool]int{true: 443, false: 80}[useTLS]; port != standard {
		hostport = net.JoinHostPort(host, strconv.Itoa(port))
	}
	u := url.URL{Scheme: scheme, Host: hostport, Path: path}
	ctx, cancel := context.WithTimeout(ctx, 2*ioTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", x.userAgent)
	req.Header.Set("Accept", "*/*")
	tr := &http.Transport{
		// The URL only names the host: every connection goes to ip:port.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return x.d.dial(ctx, ip, port, ioTimeout)
		},
		TLSClientConfig:        tlsConfig(host, tls.VersionTLS10, tls.VersionTLS13),
		TLSHandshakeTimeout:    ioTimeout,
		ResponseHeaderTimeout:  ioTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives:      true,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return &answer{status: resp.StatusCode, header: resp.Header, body: body, address: resp.Header.Get("Location")}, nil
}

// http asks a service for its start page and for a page that does not exist:
// error pages reveal more, and values that differ between both are no
// properties of the service.
func (x *detector) http(ctx context.Context, ip netip.Addr, port int, host string, s *protocol.ASMService, b *facts) bool {
	first, err := x.get(ctx, ip, port, host, "/", s.TLS)
	if err != nil {
		return false
	}
	s.Name, s.HTTPStatus = "http", first.status
	if s.TLS {
		s.Name = "https"
	}
	s.Redirect = clean(first.address, maxValue)
	second, err := x.get(ctx, ip, port, host, "/"+strings.ToLower(rand.Text()), s.TLS)
	if err != nil {
		second = &answer{header: http.Header{}}
	}
	headerFacts(first.header, second.header, b)
	found, title := x.tech.FingerprintWithTitle(first.header, first.body)
	s.Title = clean(title, 300)
	for k := range x.tech.Fingerprint(second.header, second.body) {
		found[k] = struct{}{}
	}
	softwareFacts(found, first.header, second.header, b)
	return true
}

func headerFacts(first, second http.Header, b *facts) {
	names := map[string]bool{}
	for k := range first {
		names[k] = true
	}
	for k := range second {
		names[k] = true
	}
	cookies := map[string]bool{}
	for _, h := range []http.Header{first, second} {
		for _, c := range (&http.Response{Header: h}).Cookies() {
			if len(cookies) < maxCookies && !cookies[c.Name] {
				cookies[c.Name] = true
				b.add("cookie", c.Name, "")
			}
		}
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		if !standardHeaders[strings.ToLower(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys[:min(len(keys), maxHeaders)] {
		v1, in1 := first[k]
		v2, in2 := second[k]
		v := strings.Join(v1, ", ")
		if !in1 {
			v = strings.Join(v2, ", ")
		}
		if in1 && in2 && v != strings.Join(v2, ", ") {
			v = "" // request ids, timers, nonces: only the name is stable
		}
		b.add("header", strings.ToLower(k), v)
	}
}

var productRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9._-]*)/(v?[0-9][0-9A-Za-z.+~_-]*)`)

// softwareFacts merges the fingerprints with the product tokens of headers
// that exist to name software.
func softwareFacts(found map[string]struct{}, first, second http.Header, b *facts) {
	n := 0
	add := func(name, version string) {
		if n < maxSoftware {
			b.add("software", name, version)
			n++
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Entries with a version first: "Nginx:1.25.3" before "Nginx".
	sort.SliceStable(keys, func(i, j int) bool { return strings.Contains(keys[i], ":") && !strings.Contains(keys[j], ":") })
	for _, k := range keys {
		name, version, _ := strings.Cut(k, ":")
		add(name, version)
	}
	for _, h := range []http.Header{first, second} {
		for _, k := range []string{"Server", "X-Powered-By"} {
			v := h.Get(k)
			ms := productRe.FindAllStringSubmatch(v, 6)
			for _, m := range ms {
				add(softwareName(m[1]), m[2])
			}
			if word := strings.TrimSpace(v); len(ms) == 0 && word != "" && len(word) <= 40 && !strings.ContainsAny(word, "/;,=") {
				add(softwareName(word), "")
			}
		}
		if v := h.Get("X-Aspnet-Version"); v != "" {
			add("Microsoft ASP.NET", v)
		}
		if v := h.Get("X-Generator"); v != "" {
			m := regexp.MustCompile(`^(.*?)[ /]v?([0-9][\w.]*)`).FindStringSubmatch(v)
			if m != nil {
				add(m[1], m[2])
			} else {
				add(v, "")
			}
		}
	}
}
