package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"NV_URL":        "https://nv.example.com",
		"NV_TOKEN":      "nva_0123456789abcdefghij",
		"NV_SCAN_ALLOW": "192.168.10.0/24",
	}
}

func TestLoad(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxRate != DefaultMaxRate || c.Window != nil || c.Allow.String() != "192.168.10.0/24" || c.TemplatesDir != DefaultTemplatesDir {
		t.Fatalf("unexpected defaults: %s", c)
	}
	if strings.Contains(c.String(), c.Token) {
		t.Fatal("String() leaks the token")
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]map[string]string{
		"no allow":    {"NV_SCAN_ALLOW": ""},
		"world":       {"NV_SCAN_ALLOW": "0.0.0.0/0"},
		"rate high":   {"NV_SCAN_MAX_RATE": "501"},
		"rate zero":   {"NV_SCAN_MAX_RATE": "0"},
		"window":      {"NV_SCAN_WINDOW": "22-6"},
		"token":       {"NV_TOKEN": "abc"},
		"url creds":   {"NV_URL": "https://u:p@nv.example.com"},
		"url missing": {"NV_URL": ""},
	}
	for name, over := range cases {
		m := base()
		for k, v := range over {
			m[k] = v
		}
		if _, err := Load(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWindow(t *testing.T) {
	w, err := ParseWindow("22:00-06:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 4, h, m, 0, 0, time.UTC) }
	for _, c := range []struct {
		h, m int
		open bool
	}{{21, 59, false}, {22, 0, true}, {3, 0, true}, {5, 59, true}, {6, 0, false}, {12, 0, false}} {
		if w.Open(at(c.h, c.m)) != c.open {
			t.Errorf("%02d:%02d open=%t", c.h, c.m, !c.open)
		}
	}
	if d := w.UntilOpen(at(12, 0)); d != 10*time.Hour {
		t.Errorf("UntilOpen(12:00) = %s", d)
	}
	if d := w.UntilOpen(at(23, 0)); d != 0 {
		t.Errorf("UntilOpen(23:00) = %s", d)
	}
	day, _ := ParseWindow("08:00-17:30")
	if !day.Open(at(17, 29)) || day.Open(at(17, 30)) || day.UntilOpen(at(18, 0)) != 14*time.Hour {
		t.Error("daytime window wrong")
	}
	var always *Window
	if !always.Open(at(3, 0)) || always.UntilOpen(at(3, 0)) != 0 {
		t.Error("nil window must always be open")
	}
}
