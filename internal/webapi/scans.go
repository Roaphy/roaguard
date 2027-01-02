// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Roaphy/roaguard/grants"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/engine"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/reportload"
	"github.com/Roaphy/roaguard/internal/rules"
	"github.com/Roaphy/roaguard/internal/secrets"
	"github.com/Roaphy/roaguard/internal/store"
)

// Event is one SSE stream item. It carries counts/identifiers/status only,
// never evidence or credentials.
type Event struct {
	Seq     int64          `json:"seq"`
	Type    string         `json:"type"`
	ScanID  string         `json:"scan_id"`
	Target  string         `json:"target,omitempty"`
	CheckID string         `json:"check_id,omitempty"`
	Status  string         `json:"status,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
	Time    time.Time      `json:"time"`
}

// Job is an in-memory active or recently finished scan.
type Job struct {
	ID         string
	Targets    []string
	Status     string // running, completed, error, aborted
	StartedAt  time.Time
	FinishedAt time.Time
	Counts     map[string]int
	Findings   int
	Digest     string
	Warning    string

	seq    int64
	events []Event
	subs   map[chan Event]struct{}
}

// jobView returns a locked snapshot of a live or recently completed job. A
// completed job carries summary status counts so clients never need per-scan
// report fetches to fill history rows.
func (c *Coordinator) jobView(j *Job) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	body := map[string]any{
		"scan_id": j.ID, "targets": append([]string(nil), j.Targets...), "status": j.Status,
		"started_at": j.StartedAt,
	}
	if !j.FinishedAt.IsZero() {
		body["finished_at"] = j.FinishedAt
	}
	if j.Counts != nil {
		counts := make(map[string]int, len(j.Counts))
		for k, v := range j.Counts {
			counts[k] = v
		}
		body["findings"] = j.Findings
		body["counts"] = counts
	}
	if j.Digest != "" {
		body["scan_digest_sha256"] = j.Digest
	}
	if j.Warning != "" {
		body["read_write_credential_warning"] = j.Warning
	}
	return body
}

// Coordinator runs scans through the existing engine with bounded workers,
// one active scan per target, and SSE fan-out with replay.
type Coordinator struct {
	srv *Server

	sem chan struct{}

	mu      sync.Mutex
	jobs    map[string]*Job
	active  map[string]string // target -> scanID
	cancels map[string]context.CancelFunc
}

// ErrTargetBusy means a target already has an active scan.
var ErrTargetBusy = errors.New("target already has an active scan")

func newCoordinator(s *Server) *Coordinator {
	return &Coordinator{
		srv:     s,
		sem:     make(chan struct{}, s.cfg.MaxConcurrent),
		jobs:    make(map[string]*Job),
		active:  make(map[string]string),
		cancels: make(map[string]context.CancelFunc),
	}
}

func (c *Coordinator) closeSubscribers() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, job := range c.jobs {
		for ch := range job.subs {
			close(ch)
			delete(job.subs, ch)
		}
	}
}

func (c *Coordinator) emit(job *Job, ev Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	job.seq++
	ev.Seq = job.seq
	if ev.ScanID == "" {
		ev.ScanID = job.ID
	}
	if ev.Time.IsZero() {
		ev.Time = c.srv.now()
	}
	job.events = append(job.events, ev)
	if len(job.events) > maxReplayEvents {
		job.events = append([]Event(nil), job.events[len(job.events)-maxReplayEvents:]...)
	}
	for ch := range job.subs {
		select {
		case ch <- ev:
		default: // slow consumer: drop, replay buffer retains history
		}
	}
}

// maxReplayEvents bounds the per-scan SSE replay buffer; older events are
// dropped first (clients resume with Last-Event-ID or poll stored status).
const maxReplayEvents = 1024

// purgeExpiredLocked evicts finished jobs (and their replay buffers) older
// than the configured retention. Completed scans remain in SQLite; only the
// in-memory live view is dropped. Caller must hold c.mu.
func (c *Coordinator) purgeExpiredLocked() {
	retention := c.srv.cfg.JobRetention
	if retention <= 0 {
		return
	}
	now := c.srv.now()
	for id, job := range c.jobs {
		if job.Status != "running" && !job.FinishedAt.IsZero() && now.Sub(job.FinishedAt) > retention {
			delete(c.jobs, id)
			delete(c.cancels, id)
		}
	}
}

// subscribe registers a replay+live subscriber, enforcing the per-scan
// subscriber cap. finished reports completion at snapshot time; the replay
// slice is consistent with that snapshot (final event included).
func (c *Coordinator) subscribe(job *Job, lastID int64) (ch chan Event, replay []Event, finished bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(job.subs) >= c.srv.cfg.MaxSSESubscribers {
		return nil, nil, false, false
	}
	replay = make([]Event, 0)
	for _, ev := range job.events {
		if ev.Seq > lastID {
			replay = append(replay, ev)
		}
	}
	ch = make(chan Event, 64)
	job.subs[ch] = struct{}{}
	finished = job.Status != "running"
	return ch, replay, finished, true
}

func (c *Coordinator) unsubscribe(job *Job, ch chan Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(job.subs, ch)
}

func (c *Coordinator) getJob(id string) *Job {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked()
	return c.jobs[id]
}

func (c *Coordinator) listJobs() []*Job {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeExpiredLocked()
	out := make([]*Job, 0, len(c.jobs))
	for _, j := range c.jobs {
		out = append(out, j)
	}
	return out
}

// Start validates targets against the allowlist again and launches a scan.
// The caller (HTTP handler) has audited scan start on success.
func (c *Coordinator) Start(ctx context.Context, targets []string) (*Job, error) {
	s := c.srv
	if len(targets) == 0 {
		return nil, fmt.Errorf("at least one target is required")
	}
	seen := make(map[string]bool)
	uniq := targets[:0]
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		uniq = append(uniq, t)
	}
	targets = uniq
	if len(targets) == 0 {
		return nil, fmt.Errorf("at least one target is required")
	}

	records := make([]store.TargetRecord, 0, len(targets))
	for _, name := range targets {
		rec, err := s.getTarget(ctx, name)
		if err != nil {
			return nil, &scanStartError{status: http.StatusNotFound, msg: "target not found: " + name}
		}
		if _, err := s.cfg.Allowlist.CheckHost(rec.Host, rec.Port); err != nil {
			return nil, &scanStartError{status: http.StatusForbidden, msg: "target is outside the allowlist: " + name}
		}
		if rec.CredentialMode == "stored" && s.cfg.Vault == nil {
			return nil, &scanStartError{status: http.StatusServiceUnavailable, msg: "no secret key configured to decrypt stored credential for target: " + name}
		}
		records = append(records, rec)
	}

	scanID := "scan-" + s.now().Format("20060102T150405Z") + "-" + randomSuffix()
	jobCtx, cancel := context.WithCancel(c.srv.rootCtx)

	c.mu.Lock()
	c.purgeExpiredLocked()
	for _, name := range targets {
		if _, busy := c.active[name]; busy {
			c.mu.Unlock()
			cancel()
			return nil, &scanStartError{status: http.StatusConflict, msg: ErrTargetBusy.Error()}
		}
	}
	warning := ""
	for _, rec := range records {
		if strings.EqualFold(rec.Engine, "proxysql") && rec.Mode == core.ModeFull {
			warning = core.ReadWriteCredentialWarningText
			break
		}
	}
	job := &Job{
		ID: scanID, Targets: append([]string(nil), targets...),
		Status: "running", StartedAt: s.now(), Warning: warning,
		subs: make(map[chan Event]struct{}),
	}
	c.jobs[scanID] = job
	c.cancels[scanID] = cancel
	for _, name := range targets {
		c.active[name] = scanID
	}
	c.mu.Unlock()

	go c.run(jobCtx, job, records)
	return job, nil
}

type scanStartError struct {
	status int
	msg    string
}

func (e *scanStartError) Error() string { return e.msg }

func randomSuffix() string {
	id, err := randomIDHex(6)
	if err != nil {
		return "000000000000"
	}
	return id
}

// Abort cancels a running job (used on graceful shutdown).
func (c *Coordinator) Abort(scanID string) {
	c.mu.Lock()
	cancel := c.cancels[scanID]
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Coordinator) run(ctx context.Context, job *Job, records []store.TargetRecord) {
	s := c.srv
	defer func() {
		c.mu.Lock()
		for _, name := range job.Targets {
			if c.active[name] == job.ID {
				delete(c.active, name)
			}
		}
		delete(c.cancels, job.ID)
		for ch := range job.subs {
			close(ch)
			delete(job.subs, ch)
		}
		c.mu.Unlock()
	}()

	c.emit(job, Event{Type: "scan.started", Data: map[string]any{"targets": job.Targets}})

	// Bounded workers across distinct scans.
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		c.finishAborted(job)
		return
	}
	defer func() { <-c.sem }()

	specs := make([]collector.TargetSpec, 0, len(records))
	for _, rec := range records {
		spec, err := s.buildSpec(ctx, rec)
		if err != nil {
			c.emit(job, Event{Type: "scan.error", Target: rec.Name, Data: map[string]any{"message": "failed to build scan target"}})
			continue
		}
		specs = append(specs, spec)
	}

	runner := &engine.Runner{
		Version:    s.cfg.Version,
		Registry:   s.cfg.Registry,
		Collectors: s.cfg.Collectors,
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Lifecycle:  s.cfg.Lifecycle,
		Now:        s.cfg.Now,
		Progress: func(ev engine.ProgressEvent) {
			mapped := Event{Target: ev.Target, CheckID: ev.CheckID, Status: string(ev.Status)}
			switch ev.Phase {
			case engine.PhaseTargetStarted:
				mapped.Type = "target.started"
			case engine.PhaseTargetCompleted:
				mapped.Type = "target.completed"
			case engine.PhaseCheckCompleted:
				mapped.Type = "target.progress"
			default:
				return
			}
			c.emit(job, mapped)
		},
	}
	result, err := runner.Run(ctx, job.ID, specs)
	if ctx.Err() != nil {
		c.finishAborted(job)
		return
	}
	if err != nil {
		c.emit(job, Event{Type: "scan.error", Data: map[string]any{"message": "scan failed"}})
		c.mu.Lock()
		job.Status = "error"
		job.FinishedAt = s.now()
		c.mu.Unlock()
		s.audit(ctx, "coordinator", "scan.error", "", "scan="+job.ID)
		return
	}

	// Persist only on success; aborted scans are never stored as completed.
	digest, _ := reportutil.Digest(result)
	result.ScanDigestSHA256 = digest
	if err := s.cfg.Store.SaveScan(ctx, store.ScanRecord{
		ScanID: result.ScanID, RoaguardVersion: result.RoaguardVersion,
		StartedAt: result.StartedAt, FinishedAt: result.FinishedAt,
		TLSVerificationDisabled: result.TLSVerificationDisabled,
		CustomChecksEnabled:     result.CustomChecksEnabled,
		ScanDigestSHA256:        digest, Targets: result.Targets,
	}); err != nil {
		c.emit(job, Event{Type: "scan.error", Data: map[string]any{"message": "persist scan failed"}})
		return
	}
	if err := s.cfg.Store.SaveFindings(ctx, result.ScanID, result.Findings); err != nil {
		c.emit(job, Event{Type: "scan.error", Data: map[string]any{"message": "persist findings failed"}})
		return
	}
	s.audit(ctx, "coordinator", "scan.completed", "", fmt.Sprintf("scan=%s targets=%d findings=%d", job.ID, len(result.Targets), len(result.Findings)))

	waivers, _ := s.cfg.Store.ListWaivers(ctx)
	counts := countFindingStatuses(reportload.ApplyWaivers(result.Findings, waivers, s.now()))
	c.emit(job, Event{Type: "scan.completed", Data: map[string]any{
		"targets": len(result.Targets), "findings": len(result.Findings),
		"pass": counts["pass"], "fail": counts["fail"], "waived": counts["waived"],
		"manual": counts["manual"], "skipped": counts["skipped"], "error": counts["error"],
		"digest": digest,
	}})
	// Status flips only after the final event is in the replay buffer, so a
	// subscriber that snapshots "finished" always replays that event.
	countsCopy := make(map[string]int, len(counts))
	for k, v := range counts {
		countsCopy[k] = v
	}
	c.mu.Lock()
	job.Status = "completed"
	job.FinishedAt = result.FinishedAt
	job.Counts = countsCopy
	job.Findings = len(result.Findings)
	job.Digest = digest
	if result.ReadWriteCredentialWarning != "" {
		job.Warning = result.ReadWriteCredentialWarning
	}
	c.mu.Unlock()
}

func (c *Coordinator) finishAborted(job *Job) {
	c.emit(job, Event{Type: "scan.error", Data: map[string]any{"message": "scan aborted"}})
	c.mu.Lock()
	job.Status = "aborted"
	job.FinishedAt = c.srv.now()
	c.mu.Unlock()
	c.srv.audit(context.Background(), "coordinator", "scan.aborted", "", "scan="+job.ID)
}

// buildSpec converts a stored target record to a collector spec. Stored
// credentials are decrypted only here, inside the coordinator.
func (s *Server) buildSpec(ctx context.Context, rec store.TargetRecord) (collector.TargetSpec, error) {
	var tls tlsJSON
	if rec.TLSJSON != "" {
		_ = json.Unmarshal([]byte(rec.TLSJSON), &tls)
	}
	var params map[string]any
	if rec.ParamsJSON != "" {
		_ = json.Unmarshal([]byte(rec.ParamsJSON), &params)
	}
	spec := collector.TargetSpec{
		Name: rec.Name, Engine: rec.Engine, Flavor: rec.Flavor,
		Host: rec.Host, Port: rec.Port, Database: rec.Database,
		TLSVerified: tls.effectiveVerify(),
		TLS: collector.TLSOptions{
			Verify: tls.effectiveVerify(), InsecureSkipVerify: tls.InsecureSkipVerify,
			CAFile: tls.CAFile, ClientCertFile: tls.ClientCertFile, ClientKeyFile: tls.ClientKeyFile,
		},
		ParamOverrides: params,
	}
	if rec.Mode != "" {
		spec.Mode = rec.Mode
	}
	switch rec.CredentialMode {
	case "stored":
		if s.cfg.Vault == nil {
			return collector.TargetSpec{}, &noKeyError{}
		}
		cred, err := s.cfg.Store.GetCredential(ctx, rec.Name)
		if err != nil {
			return collector.TargetSpec{}, fmt.Errorf("load stored credential: %w", err)
		}
		password, err := s.cfg.Vault.Decrypt(cred, rec.Username)
		if err != nil {
			return collector.TargetSpec{}, err
		}
		spec.Auth = secrets.NewStoredAuthSpec(rec.Username, password)
	case "password_env":
		spec.Auth = secrets.AuthSpec{Username: rec.Username, PasswordEnv: rec.CredentialRef}
	case "password_file":
		spec.Auth = secrets.AuthSpec{Username: rec.Username, PasswordFile: rec.CredentialRef}
	case "vault_ref":
		spec.Auth = secrets.AuthSpec{Username: rec.Username, VaultRef: rec.CredentialRef}
	}
	return spec, nil
}

// --- HTTP handlers ---

type startScanRequest struct {
	Targets []string `json:"targets"`
	Target  string   `json:"target"`
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request, info *authInfo) {
	var req startScanRequest
	if err := decodeJSON(r, 0, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	targets := req.Targets
	if len(targets) == 0 && req.Target != "" {
		targets = []string{req.Target}
	}
	job, err := s.coord.Start(r.Context(), targets)
	if err != nil {
		var se *scanStartError
		if errors.As(err, &se) {
			writeError(w, se.status, "scan_start_failed", se.msg)
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.auditFrom(r, info, "scan.started", fmt.Sprintf("scan=%s targets=%d", job.ID, len(job.Targets)))
	writeJSON(w, http.StatusAccepted, s.coord.jobView(job))
}

func countFindingStatuses(findings []core.Finding) map[string]int {
	counts := map[string]int{"pass": 0, "fail": 0, "waived": 0, "manual": 0, "skipped": 0, "error": 0}
	for _, f := range findings {
		switch f.Status {
		case core.StatusPass:
			counts["pass"]++
		case core.StatusFail:
			counts["fail"]++
		case core.StatusWaived:
			counts["waived"]++
		case core.StatusManual:
			counts["manual"]++
		case core.StatusSkipped:
			counts["skipped"]++
		case core.StatusError:
			counts["error"]++
		}
	}
	return counts
}

func scanSummaryFromRecord(rec store.ScanRecord, findings []core.Finding) map[string]any {
	counts := countFindingStatuses(findings)
	names := make([]string, 0, len(rec.Targets))
	for _, t := range rec.Targets {
		names = append(names, t.Name)
	}
	body := map[string]any{
		"scan_id": rec.ScanID, "status": "completed", "targets": names,
		"started_at": rec.StartedAt, "finished_at": rec.FinishedAt,
		"roaguard_version": rec.RoaguardVersion, "findings": len(findings), "counts": counts,
	}
	if rec.ScanDigestSHA256 != "" {
		body["scan_digest_sha256"] = rec.ScanDigestSHA256
	}
	for _, t := range rec.Targets {
		if strings.EqualFold(t.Engine, "proxysql") && t.Mode == core.ModeFull {
			body["read_write_credential_warning"] = core.ReadWriteCredentialWarningText
			break
		}
	}
	return body
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	out := []map[string]any{}
	seen := make(map[string]bool)
	for _, job := range s.coord.listJobs() {
		out = append(out, s.coord.jobView(job))
		seen[job.ID] = true
	}
	waivers, _ := s.cfg.Store.ListWaivers(r.Context())
	now := s.now()
	scans, err := s.cfg.Store.ListScans(r.Context())
	if err == nil {
		for _, rec := range scans {
			if seen[rec.ScanID] {
				continue
			}
			findings, _ := s.cfg.Store.ListFindings(r.Context(), rec.ScanID)
			findings = reportload.ApplyWaivers(findings, waivers, now)
			out = append(out, scanSummaryFromRecord(rec, findings))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	id := r.PathValue("id")
	if job := s.coord.getJob(id); job != nil {
		writeJSON(w, http.StatusOK, s.coord.jobView(job))
		return
	}
	rec, err := s.cfg.Store.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	findings, _ := s.cfg.Store.ListFindings(r.Context(), id)
	waivers, _ := s.cfg.Store.ListWaivers(r.Context())
	findings = reportload.ApplyWaivers(findings, waivers, s.now())
	writeJSON(w, http.StatusOK, scanSummaryFromRecord(rec, findings))
}

func (s *Server) handleScanEvents(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	id := r.PathValue("id")
	job := s.coord.getJob(id)
	if job == nil {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "streaming unsupported")
		return
	}
	// Clear any server-level WriteTimeout for this long-lived stream so Go
	// does not silently kill SSE mid-scan. Non-SSE routes keep the timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	var lastID int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		lastID, _ = strconv.ParseInt(v, 10, 64)
	}
	ch, replay, finishedAtSnapshot, subscribed := s.coord.subscribe(job, lastID)
	if !subscribed {
		writeError(w, http.StatusTooManyRequests, "too_many_streams", "too many concurrent streams for this scan")
		return
	}
	defer s.coord.unsubscribe(job, ch)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(ev Event) bool {
		data, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		_, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data)
		if err == nil {
			flusher.Flush()
		}
		return err == nil
	}

	for _, ev := range replay {
		if !writeEvent(ev) {
			return
		}
	}
	if finishedAtSnapshot {
		return
	}
	ticker := time.NewTicker(s.cfg.Heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if !writeEvent(ev) {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// handleEnginesMeta lists scan engines, flavors, and grant modes so UIs can
// discover them without hardcoding backend knowledge.
func (s *Server) handleEnginesMeta(w http.ResponseWriter, _ *http.Request, _ *authInfo) {
	type engineMeta struct {
		Engine                     string   `json:"engine"`
		Flavors                    []string `json:"flavors"`
		DefaultPort                int      `json:"default_port"`
		GrantModes                 []string `json:"grant_modes"`
		GrantPath                  string   `json:"grant_path"`
		ReadWriteCredentialWarning string   `json:"read_write_credential_warning,omitempty"`
	}
	out := []engineMeta{
		{Engine: "mysql", Flavors: []string{"mysql", "percona", "pxc"}, DefaultPort: 3306, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/mysql?mode=default"},
		{Engine: "postgresql", Flavors: []string{"postgresql"}, DefaultPort: 5432, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/postgresql?mode=default"},
		{Engine: "mariadb", Flavors: []string{"mariadb"}, DefaultPort: 3306, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/mariadb?mode=default"},
		{Engine: "proxysql", Flavors: []string{}, DefaultPort: 6032, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/proxysql?mode=default", ReadWriteCredentialWarning: core.ReadWriteCredentialWarningText},
		{Engine: "mongodb", Flavors: []string{"mongodb"}, DefaultPort: 27017, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/mongodb?mode=default"},
		{Engine: "redis", Flavors: []string{"redis"}, DefaultPort: 6379, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/redis?mode=default"},
		{Engine: "valkey", Flavors: []string{"valkey"}, DefaultPort: 6379, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/valkey?mode=default"},
		{Engine: "sentinel", Flavors: []string{"redis", "valkey"}, DefaultPort: 26379, GrantModes: []string{"default", "full"}, GrantPath: "/api/v1/grants/sentinel?mode=default"},
	}
	writeJSON(w, http.StatusOK, map[string]any{"engines": out})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request, info *authInfo) {
	id := r.PathValue("id")
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json", "html", "sarif":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "format must be json, html, or sarif")
		return
	}
	data, _, err := reportload.RenderStoredAt(r.Context(), s.cfg.Store, id, format, s.now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "scan not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	ext := format
	if format == "sarif" {
		ext = "sarif.json"
	}
	w.Header().Set("Content-Type", reportload.ContentType(format))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"roaguard-%s.%s\"", id, ext))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Cache-Control", "no-store")
	s.auditFrom(r, info, "report.export", fmt.Sprintf("scan=%s format=%s", id, format))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request, _ *authInfo) {
	engineName := strings.ToLower(r.PathValue("engine"))
	mode := strings.ToLower(r.URL.Query().Get("mode"))
	if mode == "" {
		mode = "default"
	}
	var script string
	switch engineName {
	case "mysql", "percona", "pxc":
		switch mode {
		case "default":
			script = grants.MySQLDefault
		case "full":
			script = grants.MySQLFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "postgresql":
		switch mode {
		case "default":
			script = grants.PostgreSQLDefault
		case "full":
			script = grants.PostgreSQLFullAuthState
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "mariadb":
		switch mode {
		case "default":
			script = grants.MariaDBDefault
		case "full":
			script = grants.MariaDBFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "proxysql":
		switch mode {
		case "default":
			script = grants.ProxySQLDefault
		case "full":
			script = grants.ProxySQLFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "mongodb":
		switch mode {
		case "default":
			script = grants.MongoDBDefault
		case "full":
			script = grants.MongoDBFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "redis":
		switch mode {
		case "default":
			script = grants.RedisDefault
		case "full":
			script = grants.RedisFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "valkey":
		switch mode {
		case "default":
			script = grants.ValkeyDefault
		case "full":
			script = grants.ValkeyFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	case "sentinel":
		switch mode {
		case "default":
			script = grants.SentinelDefault
		case "full":
			script = grants.SentinelFullViews
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "mode must be default or full")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "unknown engine")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(script))
}
