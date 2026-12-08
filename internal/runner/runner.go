// Package runner is the scanner's control loop: register, poll, fetch the
// configuration when its version changes, schedule every source, execute
// jobs and upload findings. Scans run one at a time and only inside the
// local scan window.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/client"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/health"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-vulnscan/internal/scan"
)

// API is the subset of the netventory client the runner needs.
type API interface {
	Register(ctx context.Context, req protocol.RegisterRequest) (*protocol.RegisterResponse, error)
	Poll(ctx context.Context) (*protocol.PollResponse, error)
	Config(ctx context.Context) (*protocol.ConfigResponse, error)
	PostResults(ctx context.Context, connectorID string, r protocol.ResultUpload) error
	PostJobResult(ctx context.Context, jobID string, r protocol.JobResult) error
}

// Engine is the scan engine (scan.Scanner in production).
type Engine interface {
	Test(ctx context.Context, so scan.SourceOptions) (int, error)
	Run(ctx context.Context, so scan.SourceOptions, targets []protocol.ScanTarget) (*scan.Result, error)
}

// Options tune the runner; zero values mean production defaults.
type Options struct {
	MinPollInterval time.Duration // default 5s
	MaxStartDelay   time.Duration // random stagger before a source's first scan (default 5m)
	MinScanEvery    time.Duration // lower bound for the scan interval (default 6h)
	ScanTimeout     time.Duration // default 6h
	TestTimeout     time.Duration // default 5m
	HealthFile      string
	ShutdownTimeout time.Duration // default 30s
	MaxRate         int
	Window          *config.Window
	Now             func() time.Time
}

func (o *Options) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.MinPollInterval, 5*time.Second)
	def(&o.MaxStartDelay, 5*time.Minute)
	def(&o.MinScanEvery, 6*time.Hour)
	def(&o.ScanTimeout, 6*time.Hour)
	def(&o.TestTimeout, 5*time.Minute)
	def(&o.ShutdownTimeout, 30*time.Second)
	if o.MaxRate <= 0 {
		o.MaxRate = config.DefaultMaxRate
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

const (
	defaultPoll = 30 * time.Second
	maxPoll     = 15 * time.Minute
	defaultScan = 24 * time.Hour
	jobMemory   = time.Hour
)

type Runner struct {
	api    API
	engine Engine
	log    *slog.Logger
	reg    protocol.RegisterRequest
	opt    Options

	mu        sync.Mutex
	sources   map[string]*source
	jobs      map[string]time.Time
	cfgVer    string
	cfgSeen   bool
	wg        sync.WaitGroup
	runCtx    context.Context
	healthErr bool

	// scanSlot allows one scan at a time across all sources, so several
	// sources never multiply the load on the network.
	scanSlot chan struct{}
}

type source struct {
	mu   sync.Mutex
	src  protocol.Source
	so   scan.SourceOptions
	hash [32]byte

	cancel  context.CancelFunc
	queue   chan []string // asset ids for partial scans; nil entry = full scan
	changed chan struct{} // signals a new interval to the scheduler
}

// current returns the source's latest configuration.
func (s *source) current() (protocol.Source, scan.SourceOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.src, s.so
}

// update replaces the configuration of a running source and tells the
// scheduler if the interval changed. The schedule itself is kept.
func (s *source) update(src protocol.Source, so scan.SourceOptions, h [32]byte) {
	s.mu.Lock()
	intervalChanged := s.src.InventoryInterval != src.InventoryInterval
	s.src, s.so, s.hash = src, so, h
	s.mu.Unlock()
	if intervalChanged {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
}

func New(api API, engine Engine, log *slog.Logger, reg protocol.RegisterRequest, opt Options) *Runner {
	opt.defaults()
	return &Runner{api: api, engine: engine, log: log, reg: reg, opt: opt, sources: map[string]*source{}, jobs: map[string]time.Time{}, scanSlot: make(chan struct{}, 1)}
}

// Run blocks until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) error {
	r.runCtx = ctx
	defer r.shutdown()
	for ctx.Err() == nil {
		reg, ok := r.register(ctx)
		if !ok {
			break
		}
		r.pollLoop(ctx, reg)
	}
	return nil
}

func (r *Runner) shutdown() {
	r.mu.Lock()
	for id, s := range r.sources {
		s.cancel()
		delete(r.sources, id)
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
		r.log.Info("stopped")
	case <-time.After(r.opt.ShutdownTimeout):
		r.log.Warn("shutdown timeout; abandoning running scans")
	}
}

func (r *Runner) register(ctx context.Context) (*protocol.RegisterResponse, bool) {
	normal := client.Backoff{Min: 5 * time.Second, Max: 5 * time.Minute}
	for attempt := 0; ; attempt++ {
		resp, err := r.api.Register(ctx, r.reg)
		if err == nil {
			r.log.Info("registered", "agent_id", resp.AgentID, "poll_interval", resp.PollInterval)
			return resp, true
		}
		if ctx.Err() != nil {
			return nil, false
		}
		var wait time.Duration
		switch {
		case client.IsAgentDisabled(err):
			wait = client.Backoff{Min: time.Minute, Max: 30 * time.Minute}.Next(attempt)
			r.log.Warn("this agent is disabled in netventory; enable it under Agents", "retry_in", wait.Round(time.Second))
		case client.IsUnauthorized(err):
			wait = client.Backoff{Min: time.Minute, Max: 30 * time.Minute}.Next(attempt)
			r.log.Error("netventory rejected the agent token (NV_TOKEN)", "status", client.StatusCode(err), "retry_in", wait.Round(time.Second))
		case client.IsIncompatible(err):
			wait = client.Jitter(time.Hour, 0.1)
			r.log.Error("agent protocol or capability is not supported by this netventory version; update netventory", "status", client.StatusCode(err), "detail", err.Error(), "retry_in", wait.Round(time.Second))
		default:
			wait = normal.Next(attempt)
			r.log.Warn("register failed", "err", err, "retry_in", wait.Round(time.Second))
		}
		if !client.Sleep(ctx, wait) {
			return nil, false
		}
	}
}

func (r *Runner) pollLoop(ctx context.Context, reg *protocol.RegisterResponse) {
	interval := time.Duration(reg.PollInterval) * time.Second
	if interval <= 0 {
		interval = defaultPoll
	}
	interval = min(max(interval, r.opt.MinPollInterval), maxPoll)
	r.mu.Lock()
	r.cfgSeen = false
	r.mu.Unlock()
	errBackoff := client.Backoff{Min: interval, Max: 5 * time.Minute}
	failures := 0
	for ctx.Err() == nil {
		p, err := r.api.Poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			switch code := client.StatusCode(err); {
			case client.IsUnauthorized(err), code == 404, code == 410, client.IsIncompatible(err):
				r.log.Warn("poll rejected; registering again", "status", code)
				return
			}
			wait := errBackoff.Next(failures)
			failures++
			r.log.Warn("poll failed", "err", err, "retry_in", wait.Round(time.Second))
			client.Sleep(ctx, wait)
			continue
		}
		failures = 0
		if p.PollInterval > 0 {
			interval = min(max(time.Duration(p.PollInterval)*time.Second, r.opt.MinPollInterval), maxPoll)
		}
		r.writeHealth(interval)
		r.mu.Lock()
		need := !r.cfgSeen || p.ConfigVersion != r.cfgVer
		r.mu.Unlock()
		if need {
			r.refreshConfig(ctx)
		}
		for _, j := range p.Jobs {
			r.startJob(ctx, j)
		}
		client.Sleep(ctx, client.Jitter(interval, 0.1))
	}
}

func (r *Runner) writeHealth(interval time.Duration) {
	if r.opt.HealthFile == "" {
		return
	}
	if err := health.Write(r.opt.HealthFile, time.Now(), interval); err != nil {
		if !r.healthErr {
			r.log.Warn("cannot write health file (mount a tmpfs on /tmp)", "file", r.opt.HealthFile, "err", err)
			r.healthErr = true
		}
		return
	}
	r.healthErr = false
}

func (r *Runner) refreshConfig(ctx context.Context) {
	cfg, err := r.api.Config(ctx)
	if err != nil {
		r.log.Warn("fetching configuration failed", "err", err)
		return
	}
	r.apply(ctx, cfg)
}

func sourceHash(s protocol.Source) [32]byte {
	b, _ := json.Marshal(s)
	return sha256.Sum256(b)
}

// apply diffs the configuration against the running sources. A running
// source whose targets, options or interval changed is updated in place: it
// keeps its schedule position and uses the new configuration from the next
// scan on. Netventory changes the targets whenever an inventory adds or
// removes an address in scope, so restarting the schedule here would turn a
// weekly scan into one per inventory change. Only enabling or disabling a
// source restarts it.
func (r *Runner) apply(ctx context.Context, cfg *protocol.ConfigResponse) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	for _, src := range cfg.Sources {
		if src.ID == "" || seen[src.ID] || src.Kind != protocol.KindVulnscan {
			if src.Kind != protocol.KindVulnscan && src.ID != "" {
				r.log.Warn("unsupported source kind; ignored", "source_id", src.ID, "kind", src.Kind)
			}
			continue
		}
		seen[src.ID] = true
		h := sourceHash(src)
		log := r.log.With("source", src.Name, "source_id", src.ID)
		cur, running := r.sources[src.ID]
		if running {
			cur.mu.Lock()
			same, wasEnabled := cur.hash == h, cur.src.Enabled
			cur.mu.Unlock()
			if same {
				continue
			}
			if wasEnabled == src.Enabled {
				so, err := scan.ParseSourceOptions(src.Options, r.opt.MaxRate)
				if err == nil {
					old, _ := cur.current()
					cur.update(src, so, h)
					log.Info("source updated; schedule kept", "interval", src.InventoryInterval,
						"targets", len(src.ScanTargets), "targets_before", len(old.ScanTargets))
					continue
				}
			}
			cur.cancel()
			delete(r.sources, src.ID)
		}
		so, err := scan.ParseSourceOptions(src.Options, r.opt.MaxRate)
		if err != nil {
			log.Error("invalid source configuration", "err", err)
			now := time.Now().UTC()
			r.goUpload(src.ID, protocol.ResultUpload{Type: protocol.ResultVulns, StartedAt: now, FinishedAt: now, Error: "invalid configuration: " + err.Error()})
			continue
		}
		sctx, cancel := context.WithCancel(ctx)
		s := &source{src: src, so: so, hash: h, cancel: cancel, queue: make(chan []string, 64), changed: make(chan struct{}, 1)}
		r.sources[src.ID] = s
		if src.Enabled {
			log.Info("source scheduled", "interval", src.InventoryInterval, "targets", len(src.ScanTargets))
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				r.schedule(sctx, s, log)
			}()
		}
	}
	for id, s := range r.sources {
		if !seen[id] {
			s.cancel()
			delete(r.sources, id)
			r.log.Info("source removed", "source_id", id)
		}
	}
	r.cfgVer, r.cfgSeen = cfg.ConfigVersion, true
}

func (r *Runner) goUpload(id string, up protocol.ResultUpload) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := r.api.PostResults(r.runCtx, id, up); err != nil {
			r.log.Warn("uploading result failed", "source_id", id, "err", err)
		}
	}()
}

// schedule runs full scans on the source's interval and partial scans from
// the queue (jobs).
func (r *Runner) schedule(ctx context.Context, s *source, log *slog.Logger) {
	every := r.scanEvery(s)
	t := time.NewTimer(client.Jitter(r.opt.MaxStartDelay/2, 1))
	defer t.Stop()
	var lastFull time.Time // start of the last full scan
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			lastFull = time.Now()
			r.scan(ctx, s, nil, log)
			t.Reset(client.Jitter(every, 0.05))
		case <-s.changed:
			every = r.scanEvery(s)
			if lastFull.IsZero() {
				continue // the first scan is still pending; keep its start time
			}
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(max(time.Until(lastFull.Add(every)), 0))
		case ids := <-s.queue:
			r.scan(ctx, s, ids, log)
		}
	}
}

// scanEvery is the full-scan interval of a source, at least MinScanEvery.
func (r *Runner) scanEvery(s *source) time.Duration {
	src, _ := s.current()
	every := time.Duration(src.InventoryInterval) * time.Second
	if every <= 0 {
		every = defaultScan
	}
	return max(every, r.opt.MinScanEvery)
}

// waitWindow blocks until the local scan window is open.
func (r *Runner) waitWindow(ctx context.Context, log *slog.Logger) bool {
	d := r.opt.Window.UntilOpen(r.opt.Now())
	if d <= 0 {
		return true
	}
	log.Info("scan waits for the scan window", "window", r.opt.Window.String(), "in", d.Round(time.Minute).String())
	return client.Sleep(ctx, d)
}

// scan runs one full (ids == nil) or partial scan and uploads the findings.
func (r *Runner) scan(ctx context.Context, s *source, ids []string, log *slog.Logger) {
	if !r.waitWindow(ctx, log) {
		return
	}
	src, so := s.current()
	targets := src.ScanTargets
	if ids != nil {
		targets = slices.DeleteFunc(slices.Clone(targets), func(t protocol.ScanTarget) bool { return !slices.Contains(ids, t.AssetID) })
		if len(targets) == 0 {
			log.Info("partial scan: none of the assets is a target of this source (any more)", "assets", len(ids))
			return
		}
	}
	select {
	case r.scanSlot <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-r.scanSlot }()
	started := time.Now().UTC()
	cctx, cancel := context.WithTimeout(ctx, r.opt.ScanTimeout)
	res, err := safeRun(func() (*scan.Result, error) { return r.engine.Run(cctx, so, targets) })
	cancel()
	if ctx.Err() != nil {
		return
	}
	if res == nil {
		res = &scan.Result{}
	}
	up := protocol.ResultUpload{Type: protocol.ResultVulns, StartedAt: started, FinishedAt: time.Now().UTC(), Scanned: res.Scanned, Vulns: res.Vulns}
	if len(res.Refused) > 0 {
		log.Warn("addresses outside NV_SCAN_ALLOW were not scanned", "count", len(res.Refused), "examples", res.Refused[:min(5, len(res.Refused))])
	}
	switch {
	case err != nil:
		up.Error = err.Error()
		up.Scanned = nil // nothing is replaced after a failed run
		log.Warn("scan failed", "err", err)
	case len(res.Refused) > 0 && len(res.Scanned) == 0:
		up.Error = fmt.Sprintf("all %d addresses lie outside NV_SCAN_ALLOW of this scanner", len(res.Refused))
	default:
		log.Info("scan done", "assets", len(res.Scanned), "findings", len(res.Vulns), "templates", res.Templates,
			"took", time.Since(started).Round(time.Second).String(), "top_targets", scan.TopTargets(res.Vulns, 5))
	}
	for _, m := range res.Implausible {
		log.Warn("implausible result: too many templates matched one target; its findings were discarded",
			"target", m.Target, "asset_id", m.Asset, "templates", m.Templates, "limit", scan.MaxTemplatesPerTarget)
	}
	if uerr := r.api.PostResults(r.runCtx, src.ID, up); uerr != nil {
		if client.IsSourceDisabled(uerr) {
			log.Info("source is disabled in netventory; result discarded")
			return
		}
		log.Warn("uploading findings failed", "err", uerr)
	}
}

func safeRun[T any](fn func() (T, error)) (out T, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("scanner panic: %v", p)
		}
	}()
	return fn()
}

func (r *Runner) startJob(ctx context.Context, j protocol.Job) {
	if j.ID == "" {
		return
	}
	r.mu.Lock()
	now := time.Now()
	for id, t := range r.jobs {
		if !t.IsZero() && now.Sub(t) > jobMemory {
			delete(r.jobs, id)
		}
	}
	if _, dup := r.jobs[j.ID]; dup {
		r.mu.Unlock()
		return
	}
	r.jobs[j.ID] = time.Time{}
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		res := r.runJob(ctx, j)
		if ctx.Err() != nil {
			r.mu.Lock()
			delete(r.jobs, j.ID)
			r.mu.Unlock()
			return
		}
		if err := r.api.PostJobResult(r.runCtx, j.ID, res); err != nil {
			r.log.Warn("reporting job result failed", "job", j.ID, "err", err)
			r.mu.Lock()
			delete(r.jobs, j.ID)
			r.mu.Unlock()
			return
		}
		r.mu.Lock()
		r.jobs[j.ID] = time.Now()
		r.mu.Unlock()
	}()
}

func (r *Runner) lookup(id string) *source {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sources[id]
}

// runJob answers test jobs directly. Run jobs are queued: the scan itself
// may wait for the scan window, and its findings are uploaded as a result.
func (r *Runner) runJob(ctx context.Context, j protocol.Job) protocol.JobResult {
	s := r.lookup(j.ConnectorID)
	if s == nil {
		r.refreshConfig(ctx)
		s = r.lookup(j.ConnectorID)
	}
	log := r.log.With("job", j.ID, "type", j.Type, "source_id", j.ConnectorID)
	if s == nil {
		log.Warn("job for unknown source")
		return protocol.JobResult{Error: "source is not configured on this scanner"}
	}
	switch j.Type {
	case protocol.JobTest:
		cctx, cancel := context.WithTimeout(ctx, r.opt.TestTimeout)
		defer cancel()
		src, so := s.current()
		n, err := safeRun(func() (int, error) { return r.engine.Test(cctx, so) })
		tr := &protocol.TestResult{Version: r.reg.Version, Message: fmt.Sprintf("%d templates loaded and verified; %d targets in scope", n, len(src.ScanTargets))}
		if w := r.opt.Window; w != nil && !w.Open(r.opt.Now()) {
			tr.Warnings = append(tr.Warnings, "outside the scan window "+w.String()+"; scans wait until it opens")
		}
		if err != nil {
			return protocol.JobResult{Error: err.Error(), Test: tr}
		}
		return protocol.JobResult{OK: true, Test: tr}
	case protocol.JobRun:
		var ids []string
		if j.Params != nil && len(j.Params.AssetIDs) > 0 {
			ids = slices.Clone(j.Params.AssetIDs)
		}
		select {
		case s.queue <- ids:
		default:
			return protocol.JobResult{Error: "too many queued scans for this source"}
		}
		msg := "scan queued"
		if w := r.opt.Window; w != nil && !w.Open(r.opt.Now()) {
			msg = "scan queued until the scan window " + w.String() + " opens"
		}
		log.Info(msg, "assets", len(ids))
		return protocol.JobResult{OK: true, Test: &protocol.TestResult{Version: r.reg.Version, Message: msg}}
	default:
		return protocol.JobResult{Error: fmt.Sprintf("unsupported job type %q", j.Type)}
	}
}
