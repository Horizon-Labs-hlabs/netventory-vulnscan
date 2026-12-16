// Package scan wraps the Nuclei engine with a fixed, locked-down
// configuration. Nothing the server sends can enable additional protocols,
// load other templates or widen the scan boundary.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

// Protocols the scanner runs. Everything else (code, javascript, headless,
// file, dns, websocket, whois, workflows, flow scripts) is refused at build
// time, at load time and by the self-test.
var allowedProtocols = []string{"http", "tcp", "ssl"}

// ExcludedProtocols is passed to the engine's template filter.
const ExcludedProtocols = "code,javascript,headless,file,dns,websocket,whois,workflow"

// ExcludedTags are never run, whatever the server asks for.
var ExcludedTags = []string{"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "oast", "headless"}

var severities = []string{"info", "low", "medium", "high", "critical"}

// Limits for one run.
const (
	maxTargets      = 4096
	maxPortsPerHost = 32
	maxSelectors    = 50
)

var selectorRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

// Options are the local settings of the scanner.
type Options struct {
	TemplatesDir string
	Allow        *guard.Allow
	MaxRate      int
	Log          *slog.Logger
}

// Scanner runs one scan at a time.
type Scanner struct {
	opt Options
	mu  sync.Mutex
}

func New(opt Options) (*Scanner, error) {
	if opt.Allow == nil {
		return nil, errors.New("scan boundary (NV_SCAN_ALLOW) is required")
	}
	if opt.MaxRate <= 0 {
		return nil, errors.New("max rate must be positive")
	}
	bridgeLogs(opt.Log)
	if !LockedDown() {
		return nil, errors.New("scan.Lockdown must be called before creating a scanner")
	}
	prepareHome()
	return &Scanner{opt: opt}, nil
}

// SourceOptions are the per-source settings netventory may choose.
type SourceOptions struct {
	MinSeverity string
	Tags        []string
	IDs         []string
	Rate        int
}

// ParseSourceOptions validates the options of an agent_vulnscan source.
func ParseSourceOptions(opts map[string]string, maxRate int) (SourceOptions, error) {
	so := SourceOptions{MinSeverity: "medium", Rate: min(50, maxRate)}
	for k, v := range opts {
		v = strings.TrimSpace(v)
		switch k {
		case "severity":
			if v == "" {
				continue
			}
			if !slices.Contains(severities, v) {
				return so, fmt.Errorf("severity must be one of %s", strings.Join(severities, ", "))
			}
			so.MinSeverity = v
		case "templates":
			for _, s := range protocol.SplitList(v) {
				s = strings.ToLower(s)
				if !selectorRe.MatchString(s) {
					return so, fmt.Errorf("templates: %q is not a valid tag or template id", s)
				}
				if strings.HasPrefix(s, "cve-") {
					so.IDs = append(so.IDs, strings.ToUpper(s))
				} else {
					so.Tags = append(so.Tags, s)
				}
			}
			if len(so.Tags)+len(so.IDs) > maxSelectors {
				return so, fmt.Errorf("templates: at most %d entries", maxSelectors)
			}
		case "rate":
			if v == "" {
				continue
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return so, errors.New("rate must be a positive number")
			}
			so.Rate = min(n, maxRate) // the local limit always wins
		default:
			// Unknown options are ignored: newer servers may send more.
		}
	}
	return so, nil
}

func (so SourceOptions) severityFilter() string {
	i := slices.Index(severities, so.MinSeverity)
	return strings.Join(severities[max(i, 0):], ",")
}

// engineOptions is the complete, fixed engine configuration.
func (s *Scanner) engineOptions(so SourceOptions, deny []string) []nuclei.NucleiSDKOptions {
	return []nuclei.NucleiSDKOptions{
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{s.opt.TemplatesDir}}),
		nuclei.WithTemplateFilters(nuclei.TemplateFilters{
			Severity:             so.severityFilter(),
			ProtocolTypes:        strings.Join(allowedProtocols, ","),
			ExcludeProtocolTypes: ExcludedProtocols,
			Tags:                 so.Tags,
			IDs:                  so.IDs,
			ExcludeTags:          ExcludedTags,
		}),
		nuclei.SignedTemplatesOnly(),
		nuclei.WithSandboxOptions(false, false),
		// Out-of-band callbacks are off; without a server URL the client could
		// not reach a public interactsh server even if enabled elsewhere.
		nuclei.WithInteractshOptions(nuclei.InteractshOpts{NoInteractsh: true, ServerURL: "", CacheSize: 64,
			Eviction: time.Minute, CooldownPeriod: time.Second, PollDuration: time.Minute}),
		nuclei.WithGlobalRateLimitCtx(context.Background(), so.Rate, time.Second),
		nuclei.WithConcurrency(nuclei.Concurrency{
			TemplateConcurrency: 10, HostConcurrency: 4, HeadlessHostConcurrency: 1, HeadlessTemplateConcurrency: 1,
			JavascriptTemplateConcurrency: 1, TemplatePayloadConcurrency: 5, ProbeConcurrency: 10,
		}),
		// Names are resolved by the container's own resolver only, never by
		// Nuclei's public defaults (1.1.1.1, 8.8.8.8); the self-test checks it.
		nuclei.WithNetworkConfig(nuclei.NetworkConfig{Timeout: 8, Retries: 1, MaxHostError: 30, InternalResolversList: localResolvers()}),
		nuclei.WithVerbosity(nuclei.VerbosityOptions{Silent: true}),
		// Settings without an SDK option are set on the options struct
		// directly; init() reads them when it creates the dialers.
		func(e *nuclei.NucleiEngine) error {
			o := e.Options()
			o.ExcludeTargets = deny
			o.NoInteractsh = true
			o.EnableCodeTemplates = false
			o.EnableSelfContainedTemplates = false
			o.EnableGlobalMatchersTemplates = false
			o.EnableFileTemplates = false
			o.DAST = false
			o.Headless = false
			o.EnvironmentVariables = false
			o.AllowLocalFileAccess = false
			o.DisableUnsignedTemplates = true
			o.Workflows = nil
			o.WorkflowURLs = nil
			o.TemplateURLs = nil
			o.RemoteTemplateDomainList = nil
			o.EnableCloudUpload = false
			return nil
		},
	}
}

// newEngine creates an engine with the given boundary, loads the templates and
// verifies them.
func (s *Scanner) newEngine(ctx context.Context, so SourceOptions, allow *guard.Allow) (*nuclei.NucleiEngine, error) {
	e, err := nuclei.NewNucleiEngineCtx(ctx, s.engineOptions(so, allow.DenyList())...)
	if err != nil {
		return nil, fmt.Errorf("scan engine: %w", err)
	}
	ignoreBoundaryErrors(e)
	if err := e.LoadAllTemplates(); err != nil {
		e.Close()
		return nil, fmt.Errorf("loading templates: %w", err)
	}
	if err := Verify(e, allow); err != nil {
		e.Close()
		return nil, fmt.Errorf("self-test failed, refusing to scan: %w", err)
	}
	return e, nil
}

// Verify is the self-test: it checks the engine options and every loaded
// template against the hardening rules. Any violation stops the scanner.
func Verify(e *nuclei.NucleiEngine, allow *guard.Allow) error {
	if !LockedDown() {
		return errors.New("default HTTP client is not blocked")
	}
	o := e.Options()
	switch {
	case !o.NoInteractsh:
		return errors.New("interactsh is enabled")
	case o.EnableCodeTemplates, o.EnableSelfContainedTemplates, o.EnableFileTemplates, o.EnableGlobalMatchersTemplates:
		return errors.New("code, self-contained, file or global-matcher templates are enabled")
	case o.DAST, o.Headless, o.EnvironmentVariables, o.AllowLocalFileAccess:
		return errors.New("DAST, headless, environment variables or local file access are enabled")
	case !o.DisableUnsignedTemplates:
		return errors.New("unsigned templates are allowed")
	case len(o.Workflows) > 0, len(o.WorkflowURLs) > 0, len(o.TemplateURLs) > 0:
		return errors.New("workflows or remote templates are configured")
	case !slices.Equal(o.ExcludeTargets, allow.DenyList()):
		return errors.New("scan boundary is not applied to the dialer")
	case !resolversSafe(o.InternalResolversList):
		return errors.New("the engine would resolve names through public resolvers")
	}
	if len(e.GetWorkflows()) > 0 {
		return errors.New("workflows were loaded")
	}
	tpls := e.GetTemplates()
	for _, t := range tpls {
		if err := checkTemplate(t); err != nil {
			return fmt.Errorf("template %s: %w", t.ID, err)
		}
	}
	return nil
}

func checkTemplate(t *templates.Template) error {
	switch {
	case !t.Verified:
		return errors.New("signature not verified")
	case t.Flow != "":
		return errors.New("uses a flow script")
	case t.SelfContained:
		return errors.New("is self-contained")
	case len(t.Workflows) > 0:
		return errors.New("is a workflow")
	case len(t.RequestsCode)+len(t.RequestsJavascript)+len(t.RequestsHeadless)+len(t.RequestsFile)+
		len(t.RequestsDNS)+len(t.RequestsWebsocket)+len(t.RequestsWHOIS) > 0:
		return errors.New("uses a protocol that is not allowed")
	case len(t.RequestsHTTP)+len(t.RequestsWithHTTP)+len(t.RequestsNetwork)+len(t.RequestsWithTCP)+len(t.RequestsSSL) == 0:
		return errors.New("has no allowed request")
	}
	for _, tag := range t.Info.Tags.ToSlice() {
		if slices.Contains(ExcludedTags, strings.ToLower(tag)) {
			return fmt.Errorf("has excluded tag %q", tag)
		}
	}
	return nil
}

// Test loads the templates with the source's options and reports how many
// would run.
func (s *Scanner) Test(ctx context.Context, so SourceOptions) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.newEngine(ctx, so, s.opt.Allow)
	if err != nil {
		return 0, err
	}
	defer e.Close()
	n := len(e.GetTemplates())
	if n == 0 {
		return 0, errors.New("no templates match the source's severity and template selection")
	}
	return n, nil
}

// Result of one run.
type Result struct {
	Scanned   []string
	Vulns     []protocol.Vuln
	Templates int
	Refused   []string // addresses outside NV_SCAN_ALLOW
	// Implausible lists the targets whose findings were discarded because
	// too many different templates matched them (see MaxTemplatesPerTarget).
	Implausible []TargetMatches
}

// TargetMatches is the number of different templates that matched one
// address:port of an asset.
type TargetMatches struct {
	Asset     string
	Target    string
	Templates int
}

// MaxTemplatesPerTarget is the number of different templates that may match
// one address:port in a run. A real device matches a handful of CVE
// templates; hundreds mean the service answers every request alike (catch-all
// pages, captive portals, echo or debug servers) and the template matchers
// fire on their own probes. Such results are discarded and replaced by one
// marker finding, so the asset shows that its scan was not trustworthy.
const MaxTemplatesPerTarget = 50

// ImplausibleID is the identifier of the marker finding.
const ImplausibleID = "NUCLEI-implausible-results"

// filterImplausible drops the findings of targets matched by more than
// limit different templates and adds one marker finding for each of them.
func filterImplausible(vulns []protocol.Vuln, limit int) ([]protocol.Vuln, []TargetMatches) {
	type key struct{ asset, target string }
	templates := map[key]map[string]bool{}
	for _, v := range vulns {
		k := key{v.ExternalID, v.Target}
		if templates[k] == nil {
			templates[k] = map[string]bool{}
		}
		id := v.TemplateID
		if id == "" {
			id = v.CVE
		}
		templates[k][id] = true
	}
	var flagged []TargetMatches
	bad := map[key]bool{}
	for k, t := range templates {
		if len(t) > limit {
			bad[k] = true
			flagged = append(flagged, TargetMatches{Asset: k.asset, Target: k.target, Templates: len(t)})
		}
	}
	if len(flagged) == 0 {
		return vulns, nil
	}
	slices.SortFunc(flagged, func(a, b TargetMatches) int { return b.Templates - a.Templates })
	out := make([]protocol.Vuln, 0, len(vulns))
	for _, v := range vulns {
		if !bad[key{v.ExternalID, v.Target}] {
			out = append(out, v)
		}
	}
	for _, f := range flagged {
		out = append(out, protocol.Vuln{
			ExternalID: f.Asset,
			CVE:        ImplausibleID,
			Severity:   "unknown",
			Target:     f.Target,
			TemplateID: "netventory-implausible-results",
			Title: fmt.Sprintf("Implausible scan result: %d different templates matched %s, so its findings were discarded. "+
				"The service probably answers every request alike (catch-all page, captive portal, echo or debug server).", f.Templates, f.Target),
		})
	}
	return out, flagged
}

// TopTargets returns the n targets with the most findings as "addr:port=count".
func TopTargets(vulns []protocol.Vuln, n int) []string {
	count := map[string]int{}
	for _, v := range vulns {
		count[v.Target]++
	}
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if count[a] != count[b] {
			return count[b] - count[a]
		}
		return strings.Compare(a, b)
	})
	out := make([]string, 0, min(n, len(keys)))
	for _, k := range keys[:min(n, len(keys))] {
		out = append(out, fmt.Sprintf("%s=%d", k, count[k]))
	}
	return out
}

// Run scans the targets. Addresses outside the boundary are never handed to
// the engine; they are reported in Refused.
func (s *Scanner) Run(ctx context.Context, so SourceOptions, targets []protocol.ScanTarget) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := &Result{}
	inputs, owner := s.buildInputs(targets, res)
	if len(inputs) == 0 {
		return res, nil
	}
	e, err := s.newEngine(ctx, so, s.opt.Allow)
	if err != nil {
		return res, err
	}
	defer e.Close()
	res.Templates = len(e.GetTemplates())
	e.LoadTargets(inputs, true)

	seen := map[string]bool{}
	var mu sync.Mutex
	err = e.ExecuteCallbackWithCtx(ctx, func(ev *output.ResultEvent) {
		ip, port := eventAddr(ev)
		asset, ok := owner[ip]
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, v := range toVulns(ev, asset, ip, port) {
			key := v.ExternalID + "|" + v.CVE + "|" + v.Target
			if !seen[key] {
				seen[key] = true
				res.Vulns = append(res.Vulns, v)
			}
		}
	})
	if err != nil {
		return res, fmt.Errorf("scan: %w", err)
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	res.Vulns, res.Implausible = filterImplausible(res.Vulns, MaxTemplatesPerTarget)
	// Only report assets as scanned when the run completed.
	for _, t := range targets {
		if _, ok := scannedAssets(owner)[t.AssetID]; ok && !slices.Contains(res.Scanned, t.AssetID) {
			res.Scanned = append(res.Scanned, t.AssetID)
		}
	}
	return res, nil
}

func scannedAssets(owner map[netip.Addr]string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, a := range owner {
		m[a] = struct{}{}
	}
	return m
}

// buildInputs turns the targets into engine inputs: each allowed address,
// plus address:port for known open ports.
func (s *Scanner) buildInputs(targets []protocol.ScanTarget, res *Result) ([]string, map[netip.Addr]string) {
	owner := map[netip.Addr]string{}
	var inputs []string
	for _, t := range targets {
		if len(inputs) >= maxTargets {
			break
		}
		if t.AssetID == "" {
			continue
		}
		for _, raw := range t.IPs {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			if !s.opt.Allow.Contains(ip) {
				res.Refused = append(res.Refused, ip.String())
				continue
			}
			if _, dup := owner[ip]; dup {
				continue
			}
			owner[ip] = t.AssetID
			inputs = append(inputs, ip.String())
			ports := 0
			for _, p := range t.Ports {
				if p < 1 || p > 65535 || p == 80 || p == 443 || ports >= maxPortsPerHost {
					continue
				}
				ports++
				inputs = append(inputs, net.JoinHostPort(ip.String(), strconv.Itoa(p)))
			}
		}
	}
	return inputs, owner
}

// eventAddr extracts the scanned address and port of a result.
func eventAddr(ev *output.ResultEvent) (netip.Addr, string) {
	port := ev.Port
	for _, cand := range []string{ev.IP, ev.Host, ev.Matched, ev.URL} {
		if cand == "" {
			continue
		}
		host := cand
		if u, err := url.Parse(cand); err == nil && u.Host != "" {
			host = u.Host
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if port == "" {
				port = p
			}
		}
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return ip.Unmap(), port
		}
	}
	return netip.Addr{}, port
}

func toVulns(ev *output.ResultEvent, asset string, ip netip.Addr, port string) []protocol.Vuln {
	target := ip.String()
	if port != "" {
		target = net.JoinHostPort(target, port)
	}
	return eventVulns(ev, asset, target)
}

// eventVulns turns one match into findings, one per CVE of the template.
func eventVulns(ev *output.ResultEvent, asset, target string) []protocol.Vuln {
	base := protocol.Vuln{
		ExternalID: asset,
		Severity:   ev.Info.SeverityHolder.Severity.String(),
		Title:      truncate(ev.Info.Name, 500),
		Target:     target,
		TemplateID: truncate(ev.TemplateID, 200),
	}
	var ids []string
	if c := ev.Info.Classification; c != nil {
		if c.CVSSScore > 0 && c.CVSSScore <= 10 {
			base.CVSS = float32(c.CVSSScore)
		}
		for _, id := range c.CVEID.ToSlice() {
			id = strings.ToUpper(strings.TrimSpace(id))
			if strings.HasPrefix(id, "CVE-") && len(id) <= 64 {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		ids = []string{"NUCLEI-" + truncate(strings.ToUpper(ev.TemplateID), 56)}
	}
	out := make([]protocol.Vuln, 0, len(ids))
	for _, id := range ids {
		v := base
		v.CVE = id
		out = append(out, v)
	}
	return out
}

// prepareHome creates the engine's config directory with an empty ignore
// file in $HOME (a tmpfs in the container), so it does not complain or try
// to download one.
func prepareHome() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := filepath.Join(home, ".config", "nuclei")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	f := filepath.Join(dir, ".nuclei-ignore")
	if _, err := os.Stat(f); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(f, []byte("tags: []\nfiles: []\n"), 0o600)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
