// Package config reads the scanner configuration from the environment.
// NV_URL and NV_TOKEN connect it to netventory; NV_SCAN_ALLOW, NV_SCAN_MAX_RATE
// and NV_SCAN_WINDOW are local limits the server cannot change.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
)

// TokenPrefix is the prefix of every agent token.
const TokenPrefix = "nva_"

// Rate limits (requests per second).
const (
	DefaultMaxRate = 50
	HardMaxRate    = 500
)

type Config struct {
	URL         *url.URL
	Token       string
	CAFile      string
	InsecureTLS bool
	LogLevel    slog.Level
	Name        string
	HealthFile  string
	// TemplatesDir holds the templates baked into the image.
	TemplatesDir string

	Allow   *guard.Allow
	MaxRate int
	Window  *Window
}

// String never includes the token.
func (c Config) String() string {
	return fmt.Sprintf("url=%s name=%s allow=%s max_rate=%d window=%s", c.URL, c.Name, c.Allow, c.MaxRate, c.Window)
}

const (
	DefaultHealthFile   = "/tmp/netventory-vulnscan.health"
	DefaultTemplatesDir = "/opt/nuclei-templates"
)

// Load reads the configuration through getenv (os.Getenv in production).
func Load(getenv func(string) string) (Config, error) {
	var c Config
	raw := strings.TrimSpace(getenv("NV_URL"))
	if raw == "" {
		return c, errors.New("NV_URL is required")
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("NV_URL must be http(s)://host[:port][/path] without credentials, query or fragment")
	}
	c.URL = u

	c.Token = strings.TrimSpace(getenv("NV_TOKEN"))
	if c.Token == "" {
		return c, errors.New("NV_TOKEN is required")
	}
	if !strings.HasPrefix(c.Token, TokenPrefix) || len(c.Token) < len(TokenPrefix)+16 {
		return c, fmt.Errorf("NV_TOKEN must start with %q and be at least %d characters", TokenPrefix, len(TokenPrefix)+16)
	}
	for _, r := range c.Token {
		if r <= ' ' || r > '~' {
			return c, errors.New("NV_TOKEN contains invalid characters")
		}
	}

	allow := strings.TrimSpace(getenv("NV_SCAN_ALLOW"))
	if allow == "" {
		return c, errors.New("NV_SCAN_ALLOW is required: the networks this scanner may scan, e.g. 192.168.10.0/24,10.20.0.0/16")
	}
	if c.Allow, err = guard.Parse(allow); err != nil {
		return c, fmt.Errorf("NV_SCAN_ALLOW: %w", err)
	}

	c.MaxRate = DefaultMaxRate
	if v := strings.TrimSpace(getenv("NV_SCAN_MAX_RATE")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > HardMaxRate {
			return c, fmt.Errorf("NV_SCAN_MAX_RATE must be 1–%d requests per second", HardMaxRate)
		}
		c.MaxRate = n
	}
	if v := strings.TrimSpace(getenv("NV_SCAN_WINDOW")); v != "" {
		if c.Window, err = ParseWindow(v); err != nil {
			return c, fmt.Errorf("NV_SCAN_WINDOW: %w", err)
		}
	}

	c.CAFile = strings.TrimSpace(getenv("NV_CA_FILE"))
	if v := strings.TrimSpace(getenv("NV_INSECURE_TLS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("NV_INSECURE_TLS: %w", err)
		}
		c.InsecureTLS = b
	}

	switch strings.ToLower(strings.TrimSpace(getenv("NV_LOG_LEVEL"))) {
	case "", "info":
		c.LogLevel = slog.LevelInfo
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		return c, errors.New("NV_LOG_LEVEL must be debug, info, warn or error")
	}

	c.Name = strings.TrimSpace(getenv("NV_NAME"))
	if c.Name == "" {
		h, _ := os.Hostname()
		c.Name = h
	}
	if len(c.Name) > 200 {
		c.Name = c.Name[:200]
	}
	c.HealthFile = strings.TrimSpace(getenv("NV_HEALTH_FILE"))
	if c.HealthFile == "" {
		c.HealthFile = DefaultHealthFile
	}
	c.TemplatesDir = DefaultTemplatesDir
	if v := strings.TrimSpace(getenv("NV_TEMPLATES_DIR")); v != "" {
		c.TemplatesDir = v
	}
	return c, nil
}

// Warnings returns configuration choices an operator should know about.
func (c Config) Warnings() []string {
	var w []string
	if c.URL != nil && c.URL.Scheme == "http" {
		w = append(w, "NV_URL uses plain http: the token travels unencrypted; use https")
	}
	if c.InsecureTLS {
		w = append(w, "NV_INSECURE_TLS is set: the server certificate is NOT verified; use NV_CA_FILE instead")
	}
	return w
}

// Window is a daily time range (local time of the container, TZ) in which
// scans may run. It may wrap midnight (22:00-06:00).
type Window struct {
	From, To int // minutes after midnight
}

func ParseWindow(s string) (*Window, error) {
	from, to, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok {
		return nil, errors.New("use HH:MM-HH:MM, e.g. 22:00-06:00")
	}
	f, err1 := parseClock(from)
	t, err2 := parseClock(to)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if f == t {
		return nil, errors.New("start and end must differ")
	}
	return &Window{From: f, To: t}, nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func (w *Window) String() string {
	if w == nil {
		return "always"
	}
	return fmt.Sprintf("%02d:%02d-%02d:%02d", w.From/60, w.From%60, w.To/60, w.To%60)
}

// Open reports whether scans may run at t.
func (w *Window) Open(t time.Time) bool {
	if w == nil {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	if w.From < w.To {
		return m >= w.From && m < w.To
	}
	return m >= w.From || m < w.To
}

// UntilOpen returns how long to wait from t until the window opens (0 when open).
func (w *Window) UntilOpen(t time.Time) time.Duration {
	if w.Open(t) {
		return 0
	}
	start := time.Date(t.Year(), t.Month(), t.Day(), w.From/60, w.From%60, 0, 0, t.Location())
	if !start.After(t) {
		start = start.AddDate(0, 0, 1)
	}
	return start.Sub(t)
}
