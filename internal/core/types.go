// SPDX-License-Identifier: Apache-2.0

// Package core defines roaguard domain types and deterministic status algebra.
package core

import (
	"strings"
	"time"
)

// SchemaVersion is the current JSON report envelope schema version.
const SchemaVersion = 1

// AdvisoryLabel is the mandatory label attached to advisory findings.
const AdvisoryLabel = "unverified against OS/distro backports"

// ReadWriteCredentialWarningText stamps reports produced with a read-write
// credential tier (ProxySQL admin credentials, M6a full mode).
const ReadWriteCredentialWarningText = "WARNING: this scan authenticated to ProxySQL admin with read-write credentials (full mode); roaguard issued only curated SELECT statements, but the credential itself can modify proxy configuration"

// SentinelReadWriteCredentialWarningText stamps reports produced with a
// Sentinel full-mode credential holding SENTINEL CONFIG (M6c). Redis ACL
// cannot grant SENTINEL CONFIG GET without CONFIG SET, so that tier is a
// genuine read-write credential even though roaguard only reads.
const SentinelReadWriteCredentialWarningText = "WARNING: this scan authenticated to Sentinel with a credential holding SENTINEL CONFIG (full mode); roaguard issued only read-only audit statements, but the credential itself can change Sentinel configuration"

// ReadWriteCredentialWarning returns the report stamp for an engine/mode
// pair that uses a read-write credential tier, or "" when the credential
// is read-only by construction.
func ReadWriteCredentialWarning(engine string, mode ScanMode) string {
	if mode != ModeFull {
		return ""
	}
	switch {
	case strings.EqualFold(engine, "proxysql"):
		return ReadWriteCredentialWarningText
	case strings.EqualFold(engine, "sentinel"):
		return SentinelReadWriteCredentialWarningText
	}
	return ""
}

// Status is the deterministic verdict assigned to a check evaluation.
type Status string

const (
	// StatusPass means the assertion held on positive evidence.
	StatusPass Status = "PASS"
	// StatusFail means the assertion did not hold (forbidden for advisories).
	StatusFail Status = "FAIL"
	// StatusManual means human review is required by design.
	StatusManual Status = "MANUAL"
	// StatusSkipped means the check did not apply to the target.
	StatusSkipped Status = "SKIPPED"
	// StatusError means evaluation could not complete reliably.
	StatusError Status = "ERROR"
	// StatusWaived means a FAIL finding matched an active, unexpired waiver.
	// Waived findings stay visible in reports and never count as FAIL while the
	// waiver is active; expired waivers evaluate as FAIL again.
	StatusWaived Status = "WAIVED"
)

// Severity classifies finding risk.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// CheckKind classifies how a check is evaluated.
type CheckKind string

const (
	KindConfig    CheckKind = "config"
	KindLifecycle CheckKind = "lifecycle"
	KindAdvisory  CheckKind = "advisory"
	KindManual    CheckKind = "manual"
	KindHost      CheckKind = "host"
)

// ScanMode distinguishes zero-DDL default scanning from opt-in Mode B.
type ScanMode string

const (
	ModeDefault ScanMode = "default"
	ModeFull    ScanMode = "full"
)

// ErrorClass classifies deterministic evaluation errors.
type ErrorClass string

const (
	ErrPermissionDenied      ErrorClass = "permission_denied"
	ErrTimeout               ErrorClass = "timeout"
	ErrConnection            ErrorClass = "connection"
	ErrUnknownVariable       ErrorClass = "unknown_variable"
	ErrEmptyRequiredResult   ErrorClass = "empty_required_result"
	ErrRedactionViolation    ErrorClass = "redaction_violation"
	ErrLimitExceeded         ErrorClass = "limit_exceeded"
	ErrEvaluation            ErrorClass = "evaluation"
	ErrScannerOverprivileged ErrorClass = "scanner_overprivileged"
)

// TargetInfo summarizes a scanned database target in reports and storage.
type TargetInfo struct {
	Name        string   `json:"name"`
	Engine      string   `json:"engine"`
	Flavor      string   `json:"flavor,omitempty"`
	Mode        ScanMode `json:"mode"`
	Version     string   `json:"version"`
	Role        string   `json:"role,omitempty"`
	TLSVerified bool     `json:"tls_verified"`
}

// WaiverAnnotation records the active waiver applied to a FAIL finding.
type WaiverAnnotation struct {
	ID        string    `json:"id,omitempty"`
	Owner     string    `json:"owner"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Finding represents one deterministic check result for a target.
type Finding struct {
	CheckID          string           `json:"check_id"`
	Target           string           `json:"target"`
	Title            string           `json:"title"`
	Severity         Severity         `json:"severity"`
	Domain           string           `json:"domain"`
	Kind             CheckKind        `json:"kind"`
	Status           Status           `json:"status"`
	Reason           string           `json:"reason,omitempty"`
	ErrorClass       ErrorClass       `json:"error_class,omitempty"`
	AdvisoryLabel    string           `json:"advisory_label,omitempty"`
	RedactedEvidence []map[string]any `json:"redacted_evidence,omitempty"`
	Remediation      string           `json:"remediation"`
	References       []string         `json:"references,omitempty"`
	BenchmarkRef     []string         `json:"benchmark_ref,omitempty"`
	// Waiver is set only when a FAIL finding is temporarily waived. The
	// original stored status remains FAIL so expiry restores it automatically.
	Waiver *WaiverAnnotation `json:"waiver,omitempty"`
}

// ScanResult is the report envelope matching schemas/report.schema.json.
type ScanResult struct {
	SchemaVersion           int       `json:"schema_version"`
	RoaguardVersion         string    `json:"roaguard_version"`
	ScanID                  string    `json:"scan_id"`
	StartedAt               time.Time `json:"started_at"`
	FinishedAt              time.Time `json:"finished_at"`
	TLSVerificationDisabled bool      `json:"tls_verification_disabled"`
	CustomChecksEnabled     bool      `json:"custom_checks_enabled,omitempty"`
	// ReadWriteCredentialWarning is stamped when a scan used a read-write
	// credential tier (ProxySQL admin credentials in full mode, M6a).
	ReadWriteCredentialWarning string       `json:"read_write_credential_warning,omitempty"`
	ScanDigestSHA256           string       `json:"scan_digest_sha256,omitempty"`
	Targets                    []TargetInfo `json:"targets"`
	Findings                   []Finding    `json:"findings"`
}
