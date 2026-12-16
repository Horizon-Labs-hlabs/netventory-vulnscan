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

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/asm"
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
	asm     []protocol.ASMUpload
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

func (f *fakeAPI) PostASM(_ context.Context, _ string, u protocol.ASMUpload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asm = append(f.asm, u)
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
	if opt.MaxStartDelay == 0 {
		opt.MaxStartDelay = time.Hour // keep the scheduled scan out of the way
	}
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

func (e *fakeEngine) runCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.runs)
}

// directRunner applies configurations without the poll loop, so a test
// controls exactly when a change arrives.
func directRunner(t *testing.T, api *fakeAPI, eng *fakeEngine) (*Runner, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	r := newRunner(api, eng, Options{MaxStartDelay: 20 * time.Millisecond, MinScanEvery: time.Millisecond})
	r.runCtx = ctx
	t.Cleanup(func() { cancel(); r.wg.Wait() })
	return r, ctx
}

func cfg(ver string, src protocol.Source) *protocol.ConfigResponse {
	return &protocol.ConfigResponse{ConfigVersion: ver, Sources: []protocol.Source{src}}
}

// Netventory changes the targets whenever an inventory adds an address in
// scope. That must not start a full scan: the schedule is kept and the next
// scan uses the new targets.
func TestTargetChangeKeepsSchedule(t *testing.T) {
	api, eng := &fakeAPI{}, &fakeEngine{}
	r, ctx := directRunner(t, api, eng)
	r.apply(ctx, cfg("v1", testSource()))
	wait(t, func() bool { return eng.runCount() == 1 }) // first full scan after the start delay

	for i, ver := range []string{"v2", "v3", "v4"} {
		src := testSource()
		src.ScanTargets = append(src.ScanTargets, protocol.ScanTarget{AssetID: "new" + ver, IPs: []string{"10.0.0.9"}})
		src.Options["severity"] = []string{"medium", "high", "critical"}[i]
		r.apply(ctx, cfg(ver, src))
	}
	time.Sleep(200 * time.Millisecond) // ten times the start delay
	if n := eng.runCount(); n != 1 {
		t.Fatalf("configuration changes started %d extra full scans", n-1)
	}

	r.startJob(ctx, protocol.Job{ID: "j1", ConnectorID: "s1", Type: protocol.JobRun, Params: &protocol.JobParams{AssetIDs: []string{"newv4"}}})
	wait(t, func() bool { return eng.runCount() == 2 })
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if !slices.Equal(eng.runs[1], []string{"newv4"}) {
		t.Fatalf("partial scan after the change got %v, want the new target", eng.runs[1])
	}
}

// A shorter interval applies from the last full scan, not from the change.
func TestIntervalChangeReschedules(t *testing.T) {
	api, eng := &fakeAPI{}, &fakeEngine{}
	r, ctx := directRunner(t, api, eng)
	src := testSource()
	src.InventoryInterval = 7 * 86400
	r.apply(ctx, cfg("v1", src))
	wait(t, func() bool { return eng.runCount() == 1 })
	src.InventoryInterval = 1
	r.apply(ctx, cfg("v2", src))
	wait(t, func() bool { return eng.runCount() == 2 }) // about 1 s after the first scan
}

// Disabling a source stops its schedule; enabling it again starts one.
func TestDisableStopsSchedule(t *testing.T) {
	api, eng := &fakeAPI{}, &fakeEngine{}
	r, ctx := directRunner(t, api, eng)
	src := testSource()
	src.InventoryInterval = 1
	r.apply(ctx, cfg("v1", src))
	wait(t, func() bool { return eng.runCount() == 1 })
	src.Enabled = false
	r.apply(ctx, cfg("v2", src))
	time.Sleep(1500 * time.Millisecond)
	if n := eng.runCount(); n != 1 {
		t.Fatalf("disabled source scanned %d more times", n-1)
	}
	src.Enabled = true
	r.apply(ctx, cfg("v3", src))
	wait(t, func() bool { return eng.runCount() == 2 })
}

type fakeSurface struct {
	mu   sync.Mutex
	reqs []asm.Request
	fail error
}

func (f *fakeSurface) Test(context.Context, asm.Options) (int, error) { return 42, nil }

func (f *fakeSurface) Run(_ context.Context, req asm.Request, emit func(asm.Block) error) (asm.Stats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if err := emit(asm.Block{Hosts: []protocol.ASMHost{{Key: "ip:10.0.0.1", State: "ok"}}}); err != nil {
		return asm.Stats{}, err
	}
	if f.fail != nil {
		return asm.Stats{}, f.fail
	}
	return asm.Stats{Hosts: 1}, emit(asm.Block{Final: true})
}

func surfaceSource() protocol.Source {
	return protocol.Source{ID: "s2", Name: "surface", Kind: protocol.KindASM, Enabled: true, InventoryInterval: 86400, Options: map[string]string{"ports": "22"},
		ASMTargets: []protocol.ASMTarget{{Key: "ip:10.0.0.1", Kind: "ip", Address: "10.0.0.1"}}, ASMExclude: []string{"10.0.0.9/32"}}
}

func TestSurfaceScanJob(t *testing.T) {
	for _, fail := range []error{nil, errors.New("boom")} {
		api := &fakeAPI{cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{testSource(), surfaceSource()}}}
		api.jobs = []protocol.Job{{ID: "j1", ConnectorID: "s2", Type: protocol.JobRun, Params: &protocol.JobParams{ASMKeys: []string{"ip:10.0.0.1"}}}, {ID: "j2", ConnectorID: "s2", Type: protocol.JobTest}}
		eng, surface := &fakeEngine{}, &fakeSurface{fail: fail}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = newRunner(api, eng, Options{Surface: surface}).Run(ctx) }()
		wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.asm) == 2 && len(api.results) == 2 })
		cancel()
		api.mu.Lock()
		first, last := api.asm[0], api.asm[1]
		if first.Type != "asm" || first.Final || len(first.Hosts) != 1 || first.Vulns == nil || !last.Final || (last.Error != "") != (fail != nil) {
			t.Errorf("uploads %+v", api.asm)
		}
		if !api.results["j2"].OK || len(api.uploads) != 0 || eng.runCount() != 0 {
			t.Errorf("results %+v, %d other uploads", api.results, len(api.uploads))
		}
		api.mu.Unlock()
		surface.mu.Lock()
		if r := surface.reqs[0]; !r.Full || !slices.Equal(r.Only, []string{"ip:10.0.0.1"}) || !slices.Equal(r.Exclude, []string{"10.0.0.9/32"}) || !slices.Equal(r.Options.Ports, []int{22}) {
			t.Errorf("request %+v", r)
		}
		surface.mu.Unlock()
	}
}

func TestSurfaceScheduledScan(t *testing.T) {
	api, surface := &fakeAPI{}, &fakeSurface{}
	ctx, cancel := context.WithCancel(t.Context())
	r := newRunner(api, &fakeEngine{}, Options{Surface: surface, MaxStartDelay: 20 * time.Millisecond})
	r.runCtx = ctx
	t.Cleanup(func() { cancel(); r.wg.Wait() })
	r.apply(ctx, cfg("v1", surfaceSource()))
	wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.asm) == 2 })
	surface.mu.Lock()
	defer surface.mu.Unlock()
	if q := surface.reqs[0]; q.Full || q.Only != nil {
		t.Errorf("scheduled scan must not force the vulnerability scan: %+v", q)
	}
	// A broken configuration is reported as an attack surface result.
	src := surfaceSource()
	src.ID, src.Options = "s3", map[string]string{"ports": "none"}
	r.apply(ctx, cfg("v2", src))
	wait(t, func() bool { api.mu.Lock(); defer api.mu.Unlock(); return len(api.asm) == 3 })
	if u := api.asm[2]; !u.Final || u.Error == "" {
		t.Errorf("upload %+v", u)
	}
}

// A requested full scan replaces the pending scheduled one; a partial scan
// does not.
func TestRequestedFullScanCountsAsScheduled(t *testing.T) {
	for _, tc := range []struct {
		params    *protocol.JobParams
		scheduled bool // a scheduled scan follows the requested one
	}{{nil, false}, {&protocol.JobParams{ASMKeys: []string{"ip:10.0.0.1"}}, true}} {
		api, surface := &fakeAPI{}, &fakeSurface{}
		ctx, cancel := context.WithCancel(t.Context())
		// The first scheduled scan starts after one second at the latest.
		r := newRunner(api, &fakeEngine{}, Options{Surface: surface, MaxStartDelay: time.Second})
		r.runCtx = ctx
		r.apply(ctx, cfg("v1", surfaceSource()))
		r.startJob(ctx, protocol.Job{ID: "j1", ConnectorID: "s2", Type: protocol.JobRun, Params: tc.params})
		time.Sleep(1500 * time.Millisecond)
		cancel()
		r.wg.Wait()
		// Full marks the requested scan. The start delay is random, so the
		// scheduled scan may rarely come first; that is not the case here.
		asked := slices.IndexFunc(surface.reqs, func(q asm.Request) bool { return q.Full })
		if asked < 0 {
			t.Fatalf("params %+v: the requested scan did not run", tc.params)
		}
		if asked == 0 && (len(surface.reqs) > 1) != tc.scheduled {
			t.Errorf("params %+v: %d scans, scheduled scan expected: %v", tc.params, len(surface.reqs), tc.scheduled)
		}
	}
}
