package client

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

const tok = "nva_0123456789abcdef0123"

func newTest(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := New(config.Config{URL: u, Token: tok}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRegisterAndAuthHeader(t *testing.T) {
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/v1/register" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+tok {
			t.Error("missing bearer token")
		}
		var req protocol.RegisterRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Protocol != 1 || req.Name != "a" {
			t.Errorf("bad body %+v", req)
		}
		_, _ = w.Write([]byte(`{"agent_id":"x","poll_interval":15,"config_version":"v1"}`))
	})
	resp, err := c.Register(context.Background(), protocol.RegisterRequest{Name: "a", Protocol: 1})
	if err != nil || resp.AgentID != "x" || resp.PollInterval != 15 {
		t.Fatal(resp, err)
	}
}

func TestErrorsDoNotLeakToken(t *testing.T) {
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid token", http.StatusUnauthorized)
	})
	_, err := c.Poll(context.Background())
	if !IsUnauthorized(err) || IsIncompatible(err) || Retryable(err) {
		t.Fatal(err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatal("token leaked")
	}
}

func TestNoRedirects(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	_, err := c.Poll(context.Background())
	if StatusCode(err) != http.StatusFound || hit {
		t.Fatal("redirect was followed", err)
	}
}

func TestGzipUpload(t *testing.T) {
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/agent/v1/results/a%2Fb" {
			t.Errorf("path not escaped: %s", r.URL.EscapedPath())
		}
		if r.Header.Get("Content-Encoding") != "gzip" {
			t.Error("expected gzip")
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(zr)
		var up protocol.ResultUpload
		if err := json.Unmarshal(b, &up); err != nil || len(up.Vulns) != 100 {
			t.Errorf("bad upload: %v", err)
		}
		w.WriteHeader(204)
	})
	vulns := make([]protocol.Vuln, 100)
	for i := range vulns {
		vulns[i] = protocol.Vuln{ExternalID: "asset", CVE: "CVE-2021-44228", Severity: "critical"}
	}
	err := c.PostResults(context.Background(), "a/b", protocol.ResultUpload{Type: protocol.ResultVulns, Vulns: vulns, StartedAt: time.Now(), FinishedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRetryOn503(t *testing.T) {
	n := 0
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		if n < 2 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	if err := c.PostJobResult(context.Background(), "j1", protocol.JobResult{OK: true}); err != nil || n != 2 {
		t.Fatal(err, n)
	}
}

func TestBusyIsRetried(t *testing.T) {
	n := 0
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"error":"running"}`))
			return
		}
		w.WriteHeader(204)
	})
	if err := c.PostResults(context.Background(), "s", protocol.ResultUpload{Type: "status"}); err != nil || n != 2 {
		t.Fatal(err, n)
	}
	c = newTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"error":"source_disabled"}`))
	})
	err := c.PostResults(context.Background(), "s", protocol.ResultUpload{Type: "status"})
	if !IsSourceDisabled(err) || IsIncompatible(err) || Retryable(err) {
		t.Fatal(err)
	}
	c = newTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error":"agent_disabled"}`))
	})
	if _, err := c.Poll(context.Background()); !IsAgentDisabled(err) || !IsUnauthorized(err) {
		t.Fatal(err)
	}
}

func TestBackoff(t *testing.T) {
	b := Backoff{Min: time.Second, Max: 10 * time.Second}
	for i := 0; i < 20; i++ {
		d := b.Next(i)
		if d < 500*time.Millisecond || d > 10*time.Second {
			t.Fatalf("attempt %d: %v", i, d)
		}
	}
	if d := b.Next(10); d < 5*time.Second {
		t.Fatalf("expected capped delay >= Max/2, got %v", d)
	}
	for i := 0; i < 50; i++ {
		if d := Jitter(10*time.Second, 0.1); d < 9*time.Second || d > 11*time.Second {
			t.Fatal(d)
		}
	}
}
