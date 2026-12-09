// netventory-vulnscan checks assets known to netventory for vulnerabilities
// with a locked-down Nuclei engine and pushes the findings to netventory.
// It needs NV_URL, NV_TOKEN and NV_SCAN_ALLOW; everything else is configured
// centrally, within the local limits.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"
	_ "time/tzdata" // NV_SCAN_WINDOW honours TZ in a distroless image

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/client"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/health"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/runner"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/sandbox"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

var version = "dev"

// Set at build time: the pinned nuclei-templates release and the number of
// templates selected from it. A different count at runtime means templates
// were changed or failed their signature check.
var (
	templatesVersion = "unknown"
	templatesCount   = ""
)

func expectedTemplates() int {
	n, _ := strconv.Atoi(templatesCount)
	return n
}

func main() {
	// Block the default HTTP client before anything else can use it.
	scan.Lockdown()
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "run", "selftest", "scan":
		// From here on the process cannot start programs, change
		// namespaces or load BPF; there is no way back.
		if err := sandbox.Install(); err != nil {
			fmt.Fprintln(os.Stderr, "cannot install the seccomp sandbox; refusing to start:", err)
			os.Exit(3)
		}
		// Prove it, for every command that touches targets (scan included).
		if !sandbox.Active() {
			fmt.Fprintln(os.Stderr, "the seccomp sandbox is not active; refusing to start")
			os.Exit(3)
		}
	}
	switch cmd {
	case "run":
		os.Exit(run())
	case "healthcheck":
		os.Exit(healthcheck())
	case "selftest":
		os.Exit(selftest())
	case "scan":
		os.Exit(scanOnce(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Printf("netventory-vulnscan %s (%s, %s/%s, protocol %d, nuclei-templates %s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH, protocol.Version, templatesVersion)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(f *os.File) {
	_, _ = fmt.Fprintln(f, `usage: netventory-vulnscan [run|healthcheck|selftest|scan <ip>...|version]

Environment:
  NV_URL            netventory base URL, e.g. https://netventory.example.com (required for run)
  NV_TOKEN          agent token (nva_...) created in netventory (required for run)
  NV_SCAN_ALLOW     networks this scanner may scan, e.g. 192.168.10.0/24,10.20.0.0/16 (required).
                    netventory cannot widen this boundary.
  NV_SCAN_MAX_RATE  upper limit for requests per second (default 50, max 500)
  NV_SCAN_WINDOW    daily scan window in local time (TZ), e.g. 22:00-06:00 (default: always)
  NV_CA_FILE        PEM file with a CA certificate for a private netventory CA
  NV_INSECURE_TLS   true disables certificate verification (not recommended)
  NV_LOG_LEVEL      debug | info | warn | error (default info)
  NV_NAME           agent name shown in netventory (default: hostname)`)
}

func healthcheck() int {
	path := os.Getenv("NV_HEALTH_FILE")
	if path == "" {
		path = config.DefaultHealthFile
	}
	if err := health.Check(path, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

func newScanner(dir string, allow *guard.Allow, rate int, log *slog.Logger) (*scan.Scanner, error) {
	return scan.New(scan.Options{TemplatesDir: dir, Allow: allow, MaxRate: rate, Log: log})
}

// selftest loads and verifies every template offline. It runs at image build
// time and can be run by operators: docker run --rm IMAGE selftest
func selftest() int {
	dir := os.Getenv("NV_TEMPLATES_DIR")
	if dir == "" {
		dir = config.DefaultTemplatesDir
	}
	if !sandbox.Active() {
		fmt.Fprintln(os.Stderr, "selftest failed: seccomp sandbox is not active")
		return 1
	}
	allow, _ := guard.Parse("192.0.2.0/24") // documentation range: nothing is scanned
	s, err := newScanner(dir, allow, 1, slog.New(slog.DiscardHandler))
	if err == nil {
		var n int
		so, _ := scan.ParseSourceOptions(map[string]string{"severity": "info"}, 1)
		if n, err = s.Test(context.Background(), so); err == nil {
			if want := expectedTemplates(); want > 0 && n != want {
				fmt.Fprintf(os.Stderr, "selftest failed: %d templates loaded, the image was built with %d\n", n, want)
				return 1
			}
			fmt.Printf("ok: %d templates loaded, all signed and within the allowed protocols; sandbox active; no default egress\n", n)
			return 0
		}
	}
	fmt.Fprintln(os.Stderr, "selftest failed:", err)
	return 1
}

// scanOnce scans the given addresses with NV_SCAN_ALLOW and prints the
// findings as JSON lines. It does not contact netventory.
func scanOnce(args []string) int {
	allow, err := guard.Parse(os.Getenv("NV_SCAN_ALLOW"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "NV_SCAN_ALLOW:", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: netventory-vulnscan scan <ip>[:port]...")
		return 2
	}
	dir := os.Getenv("NV_TEMPLATES_DIR")
	if dir == "" {
		dir = config.DefaultTemplatesDir
	}
	s, err := newScanner(dir, allow, config.DefaultMaxRate, slog.Default())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var targets []protocol.ScanTarget
	for _, a := range args {
		host, port := a, ""
		if h, p, err := net.SplitHostPort(a); err == nil {
			host, port = h, p
		}
		t := protocol.ScanTarget{AssetID: a, IPs: []string{host}}
		if port != "" {
			var n int
			_, _ = fmt.Sscanf(port, "%d", &n)
			t.Ports = []int{n}
		}
		targets = append(targets, t)
	}
	opts := map[string]string{"severity": os.Getenv("NV_SCAN_SEVERITY"), "templates": os.Getenv("NV_SCAN_TEMPLATES")}
	so, err := scan.ParseSourceOptions(opts, config.DefaultMaxRate)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	res, err := s.Run(ctx, so, targets)
	if res != nil {
		enc := json.NewEncoder(os.Stdout)
		for _, v := range res.Vulns {
			_ = enc.Encode(v)
		}
		for _, r := range res.Refused {
			fmt.Fprintln(os.Stderr, "refused (outside NV_SCAN_ALLOW):", r)
		}
		for _, m := range res.Implausible {
			fmt.Fprintf(os.Stderr, "implausible: %d templates matched %s, its findings were discarded\n", m.Templates, m.Target)
		}
		fmt.Fprintf(os.Stderr, "%d templates, %d findings\n", res.Templates, len(res.Vulns))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func run() int {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	log.Info("starting netventory-vulnscan", "version", version, "templates", templatesVersion, "go", runtime.Version(), "arch", runtime.GOARCH,
		"url", cfg.URL.String(), "name", cfg.Name, "allow", cfg.Allow.String(), "max_rate", cfg.MaxRate, "window", cfg.Window.String())
	for _, w := range cfg.Warnings() {
		log.Warn(w)
	}
	s, err := newScanner(cfg.TemplatesDir, cfg.Allow, cfg.MaxRate, log)
	if err != nil {
		log.Error("cannot create scanner", "err", err)
		return 2
	}
	// Refuse to start with templates that fail the self-test.
	so, _ := scan.ParseSourceOptions(map[string]string{"severity": "info"}, 1)
	n, err := s.Test(context.Background(), so)
	if err != nil {
		log.Error("self-test failed; not starting", "err", err)
		return 2
	}
	if want := expectedTemplates(); want > 0 && n != want {
		log.Error("self-test failed: template count differs from the build; not starting", "loaded", n, "built", want)
		return 2
	}
	if !sandbox.Active() {
		log.Error("self-test failed: seccomp sandbox is not active; not starting")
		return 2
	}
	log.Info("self-test passed", "templates", n, "sandbox", "active")

	api, err := client.New(cfg, version)
	if err != nil {
		log.Error("cannot create API client", "err", err)
		return 2
	}
	hostname, _ := os.Hostname()
	reg := protocol.RegisterRequest{
		Name: cfg.Name, Hostname: hostname, Version: version, Arch: runtime.GOARCH, OS: runtime.GOOS,
		IPs: localIPs(), Protocol: protocol.Version, Capabilities: []string{protocol.CapabilityVulnscan},
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	r := runner.New(api, s, log, reg, runner.Options{HealthFile: cfg.HealthFile, MaxRate: cfg.MaxRate, Window: cfg.Window})
	if err := r.Run(ctx); err != nil {
		log.Error("scanner stopped with error", "err", err)
		return 1
	}
	return 0
}

func localIPs() []string {
	out := []string{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}
