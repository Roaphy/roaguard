// SPDX-License-Identifier: Apache-2.0

// Package sarifreport renders deterministic SARIF 2.1.0 scan reports with the
// same redaction invariants and atomic 0600 writes as the JSON reporter.
package sarifreport

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
)

const schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  sarifRunProps     `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription,omitempty"`
	Help                 sarifText      `json:"help,omitempty"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Severity   string   `json:"severity"`
	Domain     string   `json:"domain"`
	CheckKind  string   `json:"check_kind"`
	References []string `json:"references,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	StartTimeUTC        string `json:"startTimeUtc"`
	EndTimeUTC          string `json:"endTimeUtc"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	RuleIndex    int                `json:"ruleIndex"`
	Kind         string             `json:"kind"`
	Level        string             `json:"level"`
	Message      sarifText          `json:"message"`
	Locations    []sarifLocation    `json:"locations"`
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	Properties   sarifResultProps   `json:"properties"`
}

// sarifSuppression is the standard SARIF 2.1.0 suppression object. Waivers
// are reported with kind "external" and status "accepted".
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifResultProps struct {
	Target           string           `json:"target"`
	Status           string           `json:"status"`
	Severity         string           `json:"severity"`
	Domain           string           `json:"domain"`
	CheckKind        string           `json:"check_kind"`
	Reason           string           `json:"reason,omitempty"`
	ErrorClass       string           `json:"error_class,omitempty"`
	AdvisoryLabel    string           `json:"advisory_label,omitempty"`
	RedactedEvidence []map[string]any `json:"redacted_evidence,omitempty"`
	WaiverOwner      string           `json:"waiver_owner,omitempty"`
	WaiverReason     string           `json:"waiver_reason,omitempty"`
	WaiverExpiresAt  string           `json:"waiver_expires_at,omitempty"`
}

type sarifRunProps struct {
	RoaguardVersion            string `json:"roaguard_version"`
	ScanDigestSHA256           string `json:"scan_digest_sha256"`
	TLSVerificationDisabled    bool   `json:"tls_verification_disabled"`
	CustomChecksEnabled        bool   `json:"custom_checks_enabled"`
	ReadWriteCredentialWarning string `json:"read_write_credential_warning,omitempty"`
}

// Marshal renders a deterministic SARIF 2.1.0 log with sanitized findings.
func Marshal(res core.ScanResult) ([]byte, error) {
	out, digest, err := reportutil.PrepareWithDigest(res)
	if err != nil {
		return nil, err
	}
	log, err := buildLog(out, digest)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sarif report: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteFile atomically writes the SARIF report to path with mode 0600.
func WriteFile(path string, res core.ScanResult) error {
	data, err := Marshal(res)
	if err != nil {
		return err
	}
	return reportutil.WriteFileAtomic(path, data)
}

func buildLog(out core.ScanResult, digest string) (sarifLog, error) {
	ruleByID := make(map[string]sarifRule)
	for _, f := range out.Findings {
		if _, exists := ruleByID[f.CheckID]; exists {
			continue
		}
		rule := sarifRule{
			ID:               f.CheckID,
			Name:             f.CheckID,
			ShortDescription: sarifText{Text: f.Title},
			FullDescription:  sarifText{Text: f.Title},
			Help:             sarifText{Text: f.Remediation},
			DefaultConfiguration: sarifConfig{
				Level: levelFor(f),
			},
			Properties: sarifRuleProps{
				Severity:   string(f.Severity),
				Domain:     f.Domain,
				CheckKind:  string(f.Kind),
				References: append([]string(nil), f.References...),
			},
		}
		for _, ref := range f.References {
			if len(ref) >= len("https://") && ref[:len("https://")] == "https://" {
				rule.HelpURI = ref
				break
			}
		}
		ruleByID[f.CheckID] = rule
	}
	ids := make([]string, 0, len(ruleByID))
	for id := range ruleByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	ruleIndex := make(map[string]int, len(ids))
	for i, id := range ids {
		rules = append(rules, ruleByID[id])
		ruleIndex[id] = i
	}

	results := make([]sarifResult, 0, len(out.Findings))
	for _, f := range out.Findings {
		message := f.Title + " [" + string(f.Status) + "]"
		if f.Reason != "" {
			message += ": " + f.Reason
		}
		if f.AdvisoryLabel != "" {
			message += " (" + f.AdvisoryLabel + ")"
		}
		props := sarifResultProps{
			Target:           f.Target,
			Status:           string(f.Status),
			Severity:         string(f.Severity),
			Domain:           f.Domain,
			CheckKind:        string(f.Kind),
			Reason:           f.Reason,
			ErrorClass:       string(f.ErrorClass),
			AdvisoryLabel:    f.AdvisoryLabel,
			RedactedEvidence: f.RedactedEvidence,
		}
		var suppressions []sarifSuppression
		if f.Waiver != nil {
			props.WaiverOwner = f.Waiver.Owner
			props.WaiverReason = f.Waiver.Reason
			props.WaiverExpiresAt = f.Waiver.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
			message += " (waived by " + f.Waiver.Owner + " until " + props.WaiverExpiresAt + ")"
			suppressions = []sarifSuppression{{
				Kind:          "external",
				Status:        "accepted",
				Justification: "Waived by " + f.Waiver.Owner + " until " + props.WaiverExpiresAt + ": " + f.Waiver.Reason,
			}}
		}
		result := sarifResult{
			RuleID:    f.CheckID,
			RuleIndex: ruleIndex[f.CheckID],
			Kind:      kindFor(f.Status),
			Level:     levelFor(f),
			Message:   sarifText{Text: message},
			Locations: []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{
					Name:               f.Target,
					FullyQualifiedName: f.Target,
					Kind:               "database",
				}},
			}},
			Suppressions: suppressions,
			Properties:   props,
		}
		results = append(results, result)
	}

	return sarifLog{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "RoaGuard",
				Version:        out.RoaguardVersion,
				InformationURI: "https://github.com/Roaphy/roaguard",
				Rules:          rules,
			}},
			Invocations: []sarifInvocation{{
				ExecutionSuccessful: true,
				StartTimeUTC:        out.StartedAt.UTC().Format("2006-01-02T15:04:05Z"),
				EndTimeUTC:          out.FinishedAt.UTC().Format("2006-01-02T15:04:05Z"),
			}},
			Results: results,
			Properties: sarifRunProps{
				RoaguardVersion:            out.RoaguardVersion,
				ScanDigestSHA256:           digest,
				TLSVerificationDisabled:    out.TLSVerificationDisabled,
				CustomChecksEnabled:        out.CustomChecksEnabled,
				ReadWriteCredentialWarning: out.ReadWriteCredentialWarning,
			},
		}},
	}, nil
}

// kindFor maps RoaGuard statuses to SARIF 2.1.0 result.kind values: "fail",
// "open", "review", "pass", or "notApplicable". Only a real FAIL or WAIVED
// finding uses "fail"; MANUAL uses "review", SKIPPED uses "notApplicable",
// and ERROR uses "open" (an unresolved evaluation error, paired with level
// "error"). A WAIVED finding keeps kind "fail" and carries a standard
// result.suppressions entry (kind "external", status "accepted") with level
// "note" so an accepted waiver stays visible without looking unwaived.
func kindFor(status core.Status) string {
	switch status {
	case core.StatusFail, core.StatusWaived:
		return "fail"
	case core.StatusError:
		return "open"
	case core.StatusManual:
		return "review"
	case core.StatusPass:
		return "pass"
	case core.StatusSkipped:
		return "notApplicable"
	default:
		return "open"
	}
}

func levelFor(f core.Finding) string {
	if f.Status == core.StatusError {
		return "error"
	}
	if f.Status == core.StatusPass || f.Status == core.StatusSkipped {
		return "none"
	}
	if f.Status == core.StatusWaived {
		return "note"
	}
	switch f.Severity {
	case core.SeverityCritical, core.SeverityHigh:
		return "error"
	case core.SeverityMedium, core.SeverityLow:
		return "warning"
	default:
		return "note"
	}
}
