// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
)

// ErrNotFound is returned when a requested scan or record does not exist.
var ErrNotFound = errors.New("record not found")

// MemStore is a thread-safe in-memory Repository implementation enforcing the
// same redaction defense-in-depth and audit-log hash chain required of SQLite.
type MemStore struct {
	mu       sync.RWMutex
	targets  map[string]TargetRecord
	scans    map[string]ScanRecord
	findings map[string][]core.Finding
	reports  map[string]ReportRecord
	audit    []AuditEvent
	hmacKey  []byte
	redactor evidence.Redactor
}

// NewMemStore returns an initialized MemStore. If hmacKey is non-empty, audit
// log chain entries use HMAC-SHA256; otherwise SHA-256 is used.
func NewMemStore(hmacKey []byte) *MemStore {
	var keyCopy []byte
	if len(hmacKey) > 0 {
		keyCopy = append([]byte(nil), hmacKey...)
	}
	return &MemStore{
		targets:  make(map[string]TargetRecord),
		scans:    make(map[string]ScanRecord),
		findings: make(map[string][]core.Finding),
		reports:  make(map[string]ReportRecord),
		hmacKey:  keyCopy,
		redactor: evidence.NewRedactor(),
	}
}

// UpsertTarget inserts or updates target metadata by Name.
func (m *MemStore) UpsertTarget(_ context.Context, target TargetRecord) error {
	if target.Name == "" {
		return fmt.Errorf("target name is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets[target.Name] = target
	return nil
}

// ListTargets returns all targets sorted by Name.
func (m *MemStore) ListTargets(_ context.Context) ([]TargetRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TargetRecord, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SaveScan stores scan metadata keyed by ScanID.
func (m *MemStore) SaveScan(_ context.Context, scan ScanRecord) error {
	if scan.ScanID == "" {
		return fmt.Errorf("scan id is required")
	}
	copied := scan
	copied.Targets = append([]core.TargetInfo(nil), scan.Targets...)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[scan.ScanID] = copied
	return nil
}

// GetScan returns the scan record for scanID or ErrNotFound.
func (m *MemStore) GetScan(_ context.Context, scanID string) (ScanRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.scans[scanID]
	if !ok {
		return ScanRecord{}, ErrNotFound
	}
	rec.Targets = append([]core.TargetInfo(nil), rec.Targets...)
	return rec, nil
}

// ListScans returns all stored scans sorted by StartedAt descending, then ScanID.
func (m *MemStore) ListScans(_ context.Context) ([]ScanRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ScanRecord, 0, len(m.scans))
	for _, rec := range m.scans {
		copied := rec
		copied.Targets = append([]core.TargetInfo(nil), rec.Targets...)
		out = append(out, copied)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].ScanID < out[j].ScanID
	})
	return out, nil
}

// SaveFindings sanitizes every finding's evidence via Layer-2 redaction and
// enforces status invariants before persisting.
func (m *MemStore) SaveFindings(_ context.Context, scanID string, findings []core.Finding) error {
	if scanID == "" {
		return fmt.Errorf("scan id is required")
	}
	clean := make([]core.Finding, len(findings))
	for i, f := range findings {
		copied := f
		if len(f.RedactedEvidence) > 0 {
			san := m.redactor.SanitizePreservingAllowed(f.RedactedEvidence)
			copied.RedactedEvidence = san.Rows
		}
		hasEvidence := copied.Status != core.StatusPass || len(copied.RedactedEvidence) > 0 || copied.Kind == core.KindLifecycle || copied.Kind == core.KindAdvisory || copied.Kind == core.KindManual || copied.Kind == core.KindHost || copied.Reason != ""
		st, ec, reason, label := core.EnforceInvariants(copied.Kind, copied.Status, hasEvidence, copied.ErrorClass, copied.Reason)
		copied.Status = st
		copied.ErrorClass = ec
		copied.Reason = reason
		copied.AdvisoryLabel = label
		copied.References = append([]string(nil), f.References...)
		copied.BenchmarkRef = append([]string(nil), f.BenchmarkRef...)
		clean[i] = copied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findings[scanID] = clean
	return nil
}

// ListFindings returns a copy of findings stored for scanID.
func (m *MemStore) ListFindings(_ context.Context, scanID string) ([]core.Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.findings[scanID]
	out := make([]core.Finding, len(src))
	for i, f := range src {
		copied := f
		copied.References = append([]string(nil), f.References...)
		copied.BenchmarkRef = append([]string(nil), f.BenchmarkRef...)
		if f.RedactedEvidence != nil {
			copied.RedactedEvidence = make([]map[string]any, len(f.RedactedEvidence))
			for j, row := range f.RedactedEvidence {
				rc := make(map[string]any, len(row))
				for k, v := range row {
					rc[k] = v
				}
				copied.RedactedEvidence[j] = rc
			}
		}
		out[i] = copied
	}
	return out, nil
}

// SaveReportMeta records metadata for an exported report.
func (m *MemStore) SaveReportMeta(_ context.Context, rec ReportRecord) error {
	if rec.ReportID == "" {
		return fmt.Errorf("report id is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports[rec.ReportID] = rec
	return nil
}

// AppendAuditEvent appends ev to the hash-chained audit log.
func (m *MemStore) AppendAuditEvent(_ context.Context, ev AuditEvent) (AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := ""
	if len(m.audit) > 0 {
		prev = m.audit[len(m.audit)-1].EventHash
	}
	ev.Seq = int64(len(m.audit) + 1)
	ev.PrevHash = prev
	ev.EventHash = ComputeAuditHash(m.hmacKey, prev, ev)
	m.audit = append(m.audit, ev)
	return ev, nil
}

// ListAuditEvents returns a copy of all audit events in sequence order.
func (m *MemStore) ListAuditEvents(_ context.Context) ([]AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, len(m.audit))
	copy(out, m.audit)
	return out, nil
}

// VerifyAuditChain verifies the integrity of the stored audit log chain.
func (m *MemStore) VerifyAuditChain(_ context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return VerifyAuditEvents(m.hmacKey, m.audit)
}

// Close is a no-op for MemStore.
func (m *MemStore) Close() error {
	return nil
}

// TamperAuditDetailForTest alters an audit event detail directly to let unit
// tests verify tamper detection in VerifyAuditChain.
func (m *MemStore) TamperAuditDetailForTest(idx int, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit[idx].Detail = detail
}
