package runner

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

type fakeAPI struct {
	mu      sync.Mutex
	reg     protocol.RegisterRequest
	cfg     protocol.ConfigResponse
	jobs    []protocol.Job
	uploads []protocol.ResultUpload
	results map[string]protocol.JobResult
}

func (f *fakeAPI) Register(_ context.Context, r protocol.RegisterRequest) (*protocol.RegisterResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reg = r
	return &protocol.RegisterResponse{AgentID: "a", PollInterval: 1, ConfigVersion: f.cfg.ConfigVersion}, nil
}

func (f *fakeAPI) Poll(context.Context) (*protocol.PollResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs
	f.jobs = nil
	return &protocol.PollResponse{ConfigVersion: f.cfg.ConfigVersion, Jobs: j}, nil
}

func (f *fakeAPI) Config(context.Context) (*protocol.ConfigResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.cfg
	return &c, nil
}

func (f *fakeAPI) PostResults(_ context.Context, _ string, r protocol.ResultUpload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, r)
	return nil
}

func (f *fakeAPI) PostJobResult(_ context.Context, id string, r protocol.JobResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.results == nil {
		f.results = map[string]protocol.JobResult{}
	}
	f.results[id] = r
	return nil
}

type fakeEngine struct {
	mu   sync.Mutex
	runs [][]string // asset ids per run
	fail error
}

func (e *fakeEngine) Test(context.Context, scan.SourceOptions) (int, error) { return 42, e.fail }

func (e *fakeEngine) Run(_ context.Context, _ scan.SourceOptions, ts []protocol.ScanTarget) (*scan.Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var ids []string
	for _, t := range ts {
		ids = append(ids, t.AssetID)
	}
	e.runs = append(e.runs, ids)
	if e.fail != nil {
		return &scan.Result{}, e.fail
	}
	return &scan.Result{Scanned: ids, Vulns: []protocol.Vuln{{ExternalID: ids[0], CVE: "CVE-2021-44228", Severity: "critical"}}}, nil
}

func testSource() protocol.Source {
	return protocol.Source{ID: "s1", Name: "scan", Kind: protocol.KindVulnscan, Enabled: true, InventoryInterval: 86400,
		Options:     map[string]string{"severity": "high"},
		ScanTargets: []protocol.ScanTarget{{AssetID: "a1", IPs: []string{"10.0.0.1"}}, {AssetID: "a2", IPs: []string{"10.0.0.2"}}}}
}

func wait(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newRunner(api *fakeAPI, eng *fakeEngine, opt Options) *Runner {
	opt.MinPollInterval = 20 * time.Millisecond
	opt.MaxStartDelay = time.Hour // keep the scheduled scan out of the way
	return New(api, eng, slog.New(slog.NewTextHandler(io.Discard, nil)),
		protocol.RegisterRequest{Version: "test", Capabilities: []string{protocol.CapabilityVulnscan}}, opt)
}

func TestPartialScanJob(t *testing.T) {
	api := &fakeAPI{cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{testSource()}}}
	api.jobs = []protocol.Job{{ID: "j1", ConnectorID: "s1", Type: protocol.JobRun, Params: &protocol.JobParams{AssetIDs: []string{"a2", "unknown"}}}}
	eng := &fakeEngine{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = newRunner(api, eng, Options{}).Run(ctx) }()
	wait(t, func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return len(api.uploads) == 1 && api.results["j1"].OK
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if !slices.Equal(api.reg.Capabilities, []string{"vulnscan"}) {
		t.Fatalf("capabilities %v", api.reg.Capabilities)
	}
	up := api.uploads[0]
	if up.Type != protocol.ResultVulns || !slices.Equal(up.Scanned, []string{"a2"}) || len(up.Vulns) != 1 || up.Error != "" {
		t.Fatalf("upload %+v", up)
	}
	if !slices.Equal(eng.runs[0], []string{"a2"}) {
		t.Fatalf("engine got %v", eng.runs)
	}
}

func TestFailedScanReplacesNothing(t *testing.T) {
	api := &fakeAPI{cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{testSource()}}}
	api.jobs = []protocol.Job{{ID: "j1", ConnectorID: "s1", Type: protocol.JobRun}}
	eng := &fakeEngine{fail: errors.New("boom")}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = newRunner(api, eng, Options{}).Run(ctx) }()
	wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.uploads) == 1 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if up := api.uploads[0]; up.Error == "" || len(up.Scanned) != 0 {
		t.Fatalf("failed scan must not report scanned assets: %+v", up)
	}
}

func TestWindowDefersScans(t *testing.T) {
	api := &fakeAPI{cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{testSource()}}}
	api.jobs = []protocol.Job{{ID: "j1", ConnectorID: "s1", Type: protocol.JobRun}, {ID: "j2", ConnectorID: "s1", Type: protocol.JobTest}}
	eng := &fakeEngine{}
	w, _ := config.ParseWindow("22:00-06:00")
	noon := func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = newRunner(api, eng, Options{Window: w, Now: noon}).Run(ctx) }()
	wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.results) == 2 })
	time.Sleep(100 * time.Millisecond)
	api.mu.Lock()
	defer api.mu.Unlock()
	if r := api.results["j1"]; !r.OK || r.Test == nil || r.Test.Message != "scan queued until the scan window 22:00-06:00 opens" {
		t.Fatalf("run job %+v", r)
	}
	if r := api.results["j2"]; !r.OK || len(r.Test.Warnings) != 1 {
		t.Fatalf("test job %+v", r)
	}
	if len(eng.runs) != 0 || len(api.uploads) != 0 {
		t.Fatal("scan ran outside the window")
	}
}

func TestIgnoresOtherKinds(t *testing.T) {
	src := testSource()
	src.Kind = "agent_snmp"
	api := &fakeAPI{cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{src}}}
	api.jobs = []protocol.Job{{ID: "j1", ConnectorID: "s1", Type: protocol.JobRun}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = newRunner(api, &fakeEngine{}, Options{}).Run(ctx) }()
	wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.results) == 1 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.results["j1"].OK {
		t.Fatal("job for an unsupported kind must fail")
	}
}
