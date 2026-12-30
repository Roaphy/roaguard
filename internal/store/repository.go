// SPDX-License-Identifier: Apache-2.0

// Package store defines the persistence Repository interface, hash-chained
// audit-log helpers, and a thread-safe in-memory reference implementation.
// The SQLite WAL backing lives in internal/store/sqlite.
package store

import (
	"context"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
)

// TargetRecord stores non-secret target inventory metadata.
type TargetRecord struct {
	Name   string
	Engine string
	Flavor string
	Host   string
	Port   int
	Mode   core.ScanMode
}

// ScanRecord stores summary metadata for one scan run.
type ScanRecord struct {
	ScanID                  string
	RoaguardVersion         string
	StartedAt               time.Time
	FinishedAt              time.Time
	TLSVerificationDisabled bool
	CustomChecksEnabled     bool
	ScanDigestSHA256        string
	Targets                 []core.TargetInfo
}

// ReportRecord tracks exported report metadata.
type ReportRecord struct {
	ReportID  string
	ScanID    string
	Format    string
	Path      string
	Digest    string
	CreatedAt time.Time
}

// AuditEvent is an append-only hash-chained event record.
type AuditEvent struct {
	Seq       int64
	Timestamp time.Time
	Actor     string
	Action    string
	SourceIP  string
	Detail    string
	PrevHash  string
	EventHash string
}

// Repository abstracts scan persistence so the SQLite backend and a future
// PostgreSQL backend can share the same core contract.
type Repository interface {
	UpsertTarget(ctx context.Context, target TargetRecord) error
	ListTargets(ctx context.Context) ([]TargetRecord, error)
	SaveScan(ctx context.Context, scan ScanRecord) error
	GetScan(ctx context.Context, scanID string) (ScanRecord, error)
	ListScans(ctx context.Context) ([]ScanRecord, error)
	// SaveFindings replaces findings for an existing scan; SaveScan must be
	// called first.
	SaveFindings(ctx context.Context, scanID string, findings []core.Finding) error
	ListFindings(ctx context.Context, scanID string) ([]core.Finding, error)
	SaveReportMeta(ctx context.Context, rec ReportRecord) error
	AppendAuditEvent(ctx context.Context, ev AuditEvent) (AuditEvent, error)
	ListAuditEvents(ctx context.Context) ([]AuditEvent, error)
	VerifyAuditChain(ctx context.Context) error
	Close() error
}
