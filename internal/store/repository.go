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

	// Console (M5a) extensions. CredentialMode is one of "", "stored",
	// "password_env", "password_file", "vault_ref"; CredentialRef holds the
	// reference name for the non-stored modes and is never a secret value.
	Database       string
	Username       string
	TLSJSON        string
	LabelsJSON     string
	ParamsJSON     string
	CredentialMode string
	CredentialRef  string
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

// WaiverRecord is an explicit, expiring acceptance of one FAIL finding.
// Waivers are evaluated at read/render time: while now < ExpiresAt a matching
// FAIL finding is reported as WAIVED; once expired it evaluates as FAIL again.
type WaiverRecord struct {
	ID        string
	Target    string
	CheckID   string
	Owner     string
	Reason    string
	ExpiresAt time.Time
	CreatedAt time.Time
	CreatedBy string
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
	DeleteTarget(ctx context.Context, name string) error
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

	// M5d finding waivers (migration v3). Waivers are auditable records tied
	// to a target and check ID with a mandatory expiry date.
	CreateWaiver(ctx context.Context, waiver WaiverRecord) error
	ListWaivers(ctx context.Context) ([]WaiverRecord, error)
	DeleteWaiver(ctx context.Context, id string) error

	// M5a console state (migration v2). All credential/token/session values
	// are stored hashed or encrypted; raw secrets never enter these records.
	CreateAdmin(ctx context.Context, admin AdminRecord) error
	GetAdmin(ctx context.Context, username string) (AdminRecord, error)
	CreateSession(ctx context.Context, sess SessionRecord) error
	GetSession(ctx context.Context, sessionHash string) (SessionRecord, error)
	DeleteSession(ctx context.Context, sessionHash string) error
	CreateAPIToken(ctx context.Context, tok APITokenRecord) error
	GetAPITokenByHash(ctx context.Context, tokenHash string) (APITokenRecord, error)
	RevokeAPIToken(ctx context.Context, id string) error
	TouchAPIToken(ctx context.Context, id string, at time.Time) error
	UpsertCredential(ctx context.Context, cred CredentialRecord) error
	GetCredential(ctx context.Context, targetName string) (CredentialRecord, error)
	DeleteCredential(ctx context.Context, targetName string) error
	HasCredentials(ctx context.Context) (bool, error)
	Close() error
}
