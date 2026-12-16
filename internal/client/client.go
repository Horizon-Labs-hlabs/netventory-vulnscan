// Package client talks to the netventory agent API. TLS 1.2+, optional custom
// CA, no redirects (the bearer token never follows to another host), strict
// timeouts, bounded response sizes, gzip-compressed uploads. The token is
// never logged and never part of an error message.
package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

const (
	maxResponse   = 8 << 20  // config responses are small; anything bigger is refused
	maxUpload     = 32 << 20 // server limit (compressed body)
	gzipThreshold = 1024
)

// APIError is a non-2xx answer from the server.
type APIError struct {
	Code   int
	Body   string
	Reason string // "error" field of a JSON error body, e.g. "running"
}

func (e *APIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("server answered HTTP %d", e.Code)
	}
	return fmt.Sprintf("server answered HTTP %d: %s", e.Code, e.Body)
}

// StatusCode returns the HTTP status of err, or 0.
func StatusCode(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return 0
}

// Reason returns the "error" field of a JSON error body, or "".
func Reason(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return ""
}

// IsUnauthorized reports a rejected token or a disabled agent (401/403).
func IsUnauthorized(err error) bool { c := StatusCode(err); return c == 401 || c == 403 }

// IsAgentDisabled reports 403 {"error":"agent_disabled"}.
func IsAgentDisabled(err error) bool {
	return StatusCode(err) == 403 && Reason(err) == "agent_disabled"
}

// IsBusy reports 409 {"error":"running"}: the server is still storing a run
// of the same source; the upload should be sent again later.
func IsBusy(err error) bool { return StatusCode(err) == 409 && Reason(err) == "running" }

// IsSourceDisabled reports 409 {"error":"source_disabled"}.
func IsSourceDisabled(err error) bool {
	return StatusCode(err) == 409 && Reason(err) == "source_disabled"
}

// IsIncompatible reports a protocol mismatch (426, or 409 without a known reason).
func IsIncompatible(err error) bool {
	c := StatusCode(err)
	return c == 426 || (c == 409 && !IsBusy(err) && !IsSourceDisabled(err))
}

// Retryable reports errors worth retrying (network, 408, 429, 5xx).
func Retryable(err error) bool {
	if err == nil {
		return false
	}
	c := StatusCode(err)
	if c == 0 {
		return !errors.Is(err, context.Canceled)
	}
	return c == 408 || c == 429 || c >= 500 || IsBusy(err)
}

type Client struct {
	base      string
	token     string
	userAgent string
	http      *http.Client
}

// New builds a client from the agent configuration.
func New(cfg config.Config, version string) (*Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("NV_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("NV_CA_FILE: no PEM certificate found")
		}
		tc.RootCAs = pool
	}
	if cfg.InsecureTLS {
		tc.InsecureSkipVerify = true //nolint:gosec // explicit operator opt-out, logged as warning at start
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		// Own resolver: the process-wide default resolver is disabled by
		// scan.Lockdown so that libraries cannot reach the internet by name.
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Resolver: &net.Resolver{PreferGo: true}}).DialContext,
		TLSClientConfig:       tc,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		base:      strings.TrimRight(cfg.URL.String(), "/") + protocol.BasePath,
		token:     cfg.Token,
		userAgent: "netventory-vulnscan/" + version,
		http: &http.Client{
			Transport:     tr,
			Timeout:       5 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) Register(ctx context.Context, req protocol.RegisterRequest) (*protocol.RegisterResponse, error) {
	var out protocol.RegisterResponse
	if err := c.do(ctx, http.MethodPost, "/register", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Poll(ctx context.Context) (*protocol.PollResponse, error) {
	var out protocol.PollResponse
	if err := c.do(ctx, http.MethodGet, "/poll", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Config(ctx context.Context) (*protocol.ConfigResponse, error) {
	var out protocol.ConfigResponse
	if err := c.do(ctx, http.MethodGet, "/config", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PostResults uploads one inventory or status result, retrying transient errors.
func (c *Client) PostResults(ctx context.Context, connectorID string, r protocol.ResultUpload) error {
	return c.retry(ctx, func() error {
		return c.do(ctx, http.MethodPost, "/results/"+url.PathEscape(connectorID), r, nil)
	})
}

// PostASM uploads one block of an attack surface scan, retrying transient errors.
func (c *Client) PostASM(ctx context.Context, connectorID string, u protocol.ASMUpload) error {
	return c.retry(ctx, func() error {
		return c.do(ctx, http.MethodPost, "/results/"+url.PathEscape(connectorID), u, nil)
	})
}

// PostJobResult reports the outcome of a job, retrying transient errors.
func (c *Client) PostJobResult(ctx context.Context, jobID string, r protocol.JobResult) error {
	return c.retry(ctx, func() error {
		return c.do(ctx, http.MethodPost, "/jobs/"+url.PathEscape(jobID)+"/result", r, nil)
	})
}

func (c *Client) retry(ctx context.Context, fn func() error) error {
	b := Backoff{Min: 2 * time.Second, Max: 2 * time.Minute}
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		if err = fn(); err == nil || !Retryable(err) {
			return err
		}
		if !Sleep(ctx, b.Next(attempt)) {
			return ctx.Err()
		}
	}
	return err
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	gz := false
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if len(raw) > gzipThreshold {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(raw); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			raw, gz = buf.Bytes(), true
		}
		if len(raw) > maxUpload {
			return fmt.Errorf("upload of %d bytes exceeds the server limit of %d bytes", len(raw), maxUpload)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
		if gz {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error contains the URL only (never headers), so the token cannot leak here.
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	lr := io.LimitReader(resp.Body, maxResponse+1)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(lr, 512))
		ae := &APIError{Code: resp.StatusCode, Body: sanitize(string(b))}
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil {
			ae.Reason = e.Error
		}
		return ae
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, lr)
		return nil
	}
	data, err := io.ReadAll(lr)
	if err != nil {
		return err
	}
	if len(data) > maxResponse {
		return errors.New("response too large")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("invalid JSON from server: %w", err)
	}
	return nil
}

// sanitize keeps server error bodies single-line and printable for logs.
func sanitize(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}
