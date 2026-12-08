package scan

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/guard"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
)

func TestParseSourceOptions(t *testing.T) {
	so, err := ParseSourceOptions(map[string]string{"severity": "high", "templates": "cve-2021-44228, apache;kev", "rate": "900", "future": "x"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if so.MinSeverity != "high" || so.Rate != 100 || !slices.Equal(so.IDs, []string{"CVE-2021-44228"}) || !slices.Equal(so.Tags, []string{"apache", "kev"}) {
		t.Fatalf("unexpected %+v", so)
	}
	if so.severityFilter() != "high,critical" {
		t.Fatalf("severity filter %q", so.severityFilter())
	}
	def, _ := ParseSourceOptions(nil, 20)
	if def.MinSeverity != "medium" || def.Rate != 20 {
		t.Fatalf("defaults %+v", def)
	}
	for _, bad := range []map[string]string{
		{"severity": "urgent"},
		{"templates": "../../etc/passwd"},
		{"templates": "http://evil.example/t.yaml"},
		{"templates": "a*b"},
		{"rate": "-1"},
	} {
		if _, err := ParseSourceOptions(bad, 50); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestBuildInputs(t *testing.T) {
	allow, _ := guard.Parse("10.0.0.0/24,2001:db8::/48")
	s := &Scanner{opt: Options{Allow: allow, MaxRate: 10}}
	res := &Result{}
	inputs, owner := s.buildInputs([]protocol.ScanTarget{
		{AssetID: "a", IPs: []string{"10.0.0.5", "192.168.1.5", "::ffff:10.0.0.6"}, Ports: []int{80, 443, 8443, 0, 70000}},
		{AssetID: "b", IPs: []string{"2001:db8::1", "10.0.0.5"}},
		{AssetID: "", IPs: []string{"10.0.0.9"}},
	}, res)
	want := []string{"10.0.0.5", "10.0.0.5:8443", "10.0.0.6", "10.0.0.6:8443", "2001:db8::1"}
	if !slices.Equal(inputs, want) {
		t.Fatalf("inputs %v", inputs)
	}
	if !slices.Equal(res.Refused, []string{"192.168.1.5"}) {
		t.Fatalf("refused %v", res.Refused)
	}
	if owner[netip.MustParseAddr("10.0.0.5")] != "a" || owner[netip.MustParseAddr("2001:db8::1")] != "b" {
		t.Fatalf("owner %v", owner)
	}
}

func TestEventAddrAndVulns(t *testing.T) {
	ev := &output.ResultEvent{
		TemplateID: "CVE-2021-44228",
		Host:       "http://10.0.0.5:8080",
		Matched:    "http://10.0.0.5:8080/x",
		Info: model.Info{
			Name:           "Log4Shell",
			SeverityHolder: severity.Holder{Severity: severity.Critical},
			Classification: &model.Classification{CVEID: stringslice.StringSlice{Value: []string{"cve-2021-44228", "CVE-2021-45046"}}, CVSSScore: 10},
		},
	}
	ip, port := eventAddr(ev)
	if ip != netip.MustParseAddr("10.0.0.5") || port != "8080" {
		t.Fatalf("addr %s %s", ip, port)
	}
	vs := toVulns(ev, "asset-1", ip, port)
	if len(vs) != 2 || vs[0].CVE != "CVE-2021-44228" || vs[1].CVE != "CVE-2021-45046" || vs[0].Severity != "critical" ||
		vs[0].CVSS != 10 || vs[0].Target != "10.0.0.5:8080" || vs[0].ExternalID != "asset-1" {
		t.Fatalf("vulns %+v", vs)
	}
	ev6 := &output.ResultEvent{TemplateID: "exposed-thing", IP: "2001:db8::1", Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}}}
	ip6, _ := eventAddr(ev6)
	v6 := toVulns(ev6, "b", ip6, "443")
	if ip6 != netip.MustParseAddr("2001:db8::1") || v6[0].CVE != "NUCLEI-EXPOSED-THING" || v6[0].Target != "[2001:db8::1]:443" {
		t.Fatalf("v6 %+v", v6)
	}
}

func TestCheckTemplate(t *testing.T) {
	ok := &templates.Template{ID: "ok", Verified: true, RequestsWithHTTP: []*http.Request{{}}}
	if err := checkTemplate(ok); err != nil {
		t.Fatal(err)
	}
	bad := []*templates.Template{
		{ID: "unsigned", RequestsWithHTTP: []*http.Request{{}}},
		{ID: "js", Verified: true, RequestsJavascript: []*javascript.Request{{}}},
		{ID: "flow", Verified: true, Flow: "http(1)", RequestsWithHTTP: []*http.Request{{}}},
		{ID: "self", Verified: true, SelfContained: true, RequestsWithHTTP: []*http.Request{{}}},
		{ID: "empty", Verified: true},
		{ID: "intrusive", Verified: true, RequestsWithHTTP: []*http.Request{{}}, Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"cve", "Intrusive"}}}},
	}
	for _, b := range bad {
		if checkTemplate(b) == nil {
			t.Errorf("%s accepted", b.ID)
		}
	}
}

func TestLogBridge(t *testing.T) {
	var buf bytes.Buffer
	b := logBridge{log: slog.New(slog.NewJSONHandler(&buf, nil))}
	b.Write([]byte("[INF] Skipped 10.0.0.5:80 from target list\n"), levels.LevelInfo)
	b.Write([]byte("plain warning"), levels.LevelWarning)
	out := buf.String()
	if !strings.Contains(out, `"msg":"Skipped 10.0.0.5:80 from target list"`) || !strings.Contains(out, `"level":"WARN","msg":"plain warning"`) {
		t.Fatalf("bridge output %s", out)
	}
}

func TestFilterImplausible(t *testing.T) {
	var vs []protocol.Vuln
	// 60 templates on one port of asset a, 3 on another port of a, 2 on asset b.
	for i := 0; i < 60; i++ {
		vs = append(vs, protocol.Vuln{ExternalID: "a", Target: "10.0.0.1:80", CVE: fmt.Sprintf("CVE-2024-%04d", i), TemplateID: fmt.Sprintf("t%d", i), Severity: "high"})
	}
	// The same template reporting several CVEs counts once.
	for i := 0; i < 3; i++ {
		vs = append(vs, protocol.Vuln{ExternalID: "a", Target: "10.0.0.1:443", CVE: fmt.Sprintf("CVE-2023-%04d", i), TemplateID: "multi", Severity: "critical"})
	}
	vs = append(vs, protocol.Vuln{ExternalID: "b", Target: "10.0.0.2:22", CVE: "CVE-2024-6387", TemplateID: "regresshion", Severity: "high"},
		protocol.Vuln{ExternalID: "b", Target: "10.0.0.2:80", CVE: "CVE-2021-41773", TemplateID: "apache", Severity: "medium"})

	out, flagged := filterImplausible(vs, 50)
	if len(flagged) != 1 || flagged[0] != (TargetMatches{Asset: "a", Target: "10.0.0.1:80", Templates: 60}) {
		t.Fatalf("flagged %+v", flagged)
	}
	if len(out) != 3+2+1 {
		t.Fatalf("got %d findings", len(out))
	}
	var marker *protocol.Vuln
	for i, v := range out {
		if v.Target == "10.0.0.1:80" {
			if v.CVE != ImplausibleID || marker != nil {
				t.Fatalf("finding of the implausible target kept: %+v", v)
			}
			marker = &out[i]
		}
	}
	if marker == nil || marker.ExternalID != "a" || marker.Severity != "unknown" || !strings.Contains(marker.Title, "60 different templates") {
		t.Fatalf("marker %+v", marker)
	}
	// At the limit nothing is dropped.
	if out, flagged := filterImplausible(vs[:50], 50); len(out) != 50 || flagged != nil {
		t.Fatal(len(out), flagged)
	}
	if got := TopTargets(vs, 2); len(got) != 2 || got[0] != "10.0.0.1:80=60" || got[1] != "10.0.0.1:443=3" {
		t.Fatal(got)
	}
}
