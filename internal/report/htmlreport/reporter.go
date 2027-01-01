// SPDX-License-Identifier: Apache-2.0

// Package htmlreport renders a self-contained, auto-escaped HTML scan report
// with no external assets or scripts.
package htmlreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
)

type evidenceRow struct {
	Key   string
	Value string
}

type referenceView struct {
	Text   string
	IsLink bool
}

type findingView struct {
	CheckID       string
	Target        string
	Title         string
	Severity      string
	Status        string
	Domain        string
	Kind          string
	Reason        string
	ErrorClass    string
	AdvisoryLabel string
	Remediation   string
	SeverityClass string
	StatusClass   string
	Evidence      []evidenceRow
	References    []referenceView
	WaiverOwner   string
	WaiverReason  string
	WaiverExpires string
}

type targetView struct {
	Name        string
	Engine      string
	Flavor      string
	Mode        string
	Version     string
	Role        string
	TLSVerified bool
}

type countRow struct {
	Label string
	Count int
}

type reportView struct {
	Version                    string
	ScanID                     string
	StartedAt                  string
	FinishedAt                 string
	ScanDigest                 string
	TLSVerificationDisabled    bool
	CustomChecksEnabled        bool
	ReadWriteCredentialWarning string
	Targets                    []targetView
	Findings                   []findingView
	StatusCounts               []countRow
	SeverityCounts             []countRow
}

var severityClasses = map[core.Severity]string{
	core.SeverityCritical: "sev-critical",
	core.SeverityHigh:     "sev-high",
	core.SeverityMedium:   "sev-medium",
	core.SeverityLow:      "sev-low",
	core.SeverityInfo:     "sev-info",
}

var statusClasses = map[core.Status]string{
	core.StatusPass:    "st-pass",
	core.StatusFail:    "st-fail",
	core.StatusManual:  "st-manual",
	core.StatusSkipped: "st-skipped",
	core.StatusError:   "st-error",
	core.StatusWaived:  "st-waived",
}

// Marshal renders a deterministic, self-contained HTML report. All dynamic
// values pass through html/template's context-aware escaping; evidence is
// re-sanitized by reportutil.Prepare before rendering.
func Marshal(res core.ScanResult) ([]byte, error) {
	out, digest, err := reportutil.PrepareWithDigest(res)
	if err != nil {
		return nil, err
	}
	view := buildView(out, digest)
	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, view); err != nil {
		return nil, fmt.Errorf("render html report: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteFile atomically writes the HTML report to path with mode 0600.
func WriteFile(path string, res core.ScanResult) error {
	data, err := Marshal(res)
	if err != nil {
		return err
	}
	return reportutil.WriteFileAtomic(path, data)
}

func buildView(out core.ScanResult, digest string) reportView {
	view := reportView{
		Version:                    out.RoaguardVersion,
		ScanID:                     out.ScanID,
		StartedAt:                  out.StartedAt.UTC().Format("2006-01-02T15:04:05Z"),
		FinishedAt:                 out.FinishedAt.UTC().Format("2006-01-02T15:04:05Z"),
		ScanDigest:                 digest,
		TLSVerificationDisabled:    out.TLSVerificationDisabled,
		CustomChecksEnabled:        out.CustomChecksEnabled,
		ReadWriteCredentialWarning: out.ReadWriteCredentialWarning,
		Targets:                    make([]targetView, 0, len(out.Targets)),
		Findings:                   make([]findingView, 0, len(out.Findings)),
	}
	for _, t := range out.Targets {
		view.Targets = append(view.Targets, targetView{
			Name:        t.Name,
			Engine:      t.Engine,
			Flavor:      t.Flavor,
			Mode:        string(t.Mode),
			Version:     t.Version,
			Role:        t.Role,
			TLSVerified: t.TLSVerified,
		})
	}

	statusOrder := []core.Status{core.StatusFail, core.StatusWaived, core.StatusError, core.StatusManual, core.StatusPass, core.StatusSkipped}
	statusCounts := make(map[core.Status]int)
	severityOrder := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo}
	severityCounts := make(map[core.Severity]int)

	for _, f := range out.Findings {
		statusCounts[f.Status]++
		severityCounts[f.Severity]++
		fv := findingView{
			CheckID:       f.CheckID,
			Target:        f.Target,
			Title:         f.Title,
			Severity:      string(f.Severity),
			Status:        string(f.Status),
			Domain:        f.Domain,
			Kind:          string(f.Kind),
			Reason:        f.Reason,
			ErrorClass:    string(f.ErrorClass),
			AdvisoryLabel: f.AdvisoryLabel,
			Remediation:   f.Remediation,
			SeverityClass: severityClasses[f.Severity],
			StatusClass:   statusClasses[f.Status],
		}
		if fv.SeverityClass == "" {
			fv.SeverityClass = "sev-unknown"
		}
		if fv.StatusClass == "" {
			fv.StatusClass = "st-unknown"
		}
		if f.Waiver != nil {
			fv.WaiverOwner = f.Waiver.Owner
			fv.WaiverReason = f.Waiver.Reason
			fv.WaiverExpires = f.Waiver.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		for _, row := range f.RedactedEvidence {
			keys := make([]string, 0, len(row))
			for k := range row {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				encoded, err := json.Marshal(row[k])
				if err != nil {
					encoded = []byte(fmt.Sprintf("%v", row[k]))
				}
				fv.Evidence = append(fv.Evidence, evidenceRow{Key: k, Value: string(encoded)})
			}
		}
		for _, ref := range f.References {
			fv.References = append(fv.References, referenceView{
				Text:   ref,
				IsLink: strings.HasPrefix(ref, "https://"),
			})
		}
		view.Findings = append(view.Findings, fv)
	}
	for _, st := range statusOrder {
		view.StatusCounts = append(view.StatusCounts, countRow{Label: string(st), Count: statusCounts[st]})
	}
	for _, sev := range severityOrder {
		view.SeverityCounts = append(view.SeverityCounts, countRow{Label: string(sev), Count: severityCounts[sev]})
	}
	return view
}

var reportTemplate = template.Must(template.New("roaguard-html-report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>RoaGuard scan report {{.ScanID}}</title>
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 1.5rem; background: #f6f7f9; color: #17212b; line-height: 1.45; }
main { max-width: 1200px; margin: 0 auto; }
h1 { margin: 0 0 .25rem; font-size: 1.6rem; }
h2 { margin-top: 2rem; font-size: 1.2rem; }
.meta { color: #4b5a68; font-size: .9rem; overflow-wrap: anywhere; }
.flags { margin: .75rem 0; }
.flag { display: inline-block; padding: .15rem .5rem; border-radius: 999px; background: #e5e7eb; color: #111827; font-size: .8rem; margin-right: .35rem; }
.cards { display: flex; flex-wrap: wrap; gap: .75rem; margin: 1rem 0; }
.card { background: #fff; border: 1px solid #d9dee5; border-radius: .5rem; padding: .65rem .9rem; min-width: 7rem; }
.card .label { font-size: .75rem; text-transform: uppercase; letter-spacing: .04em; color: #4b5a68; }
.card .value { font-size: 1.45rem; font-weight: 700; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d9dee5; margin-top: .75rem; }
th, td { text-align: left; vertical-align: top; padding: .55rem .65rem; border-bottom: 1px solid #e5e9ef; font-size: .88rem; overflow-wrap: anywhere; }
th { background: #eef2f6; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }
tr:last-child td { border-bottom: 0; }
.badge { display: inline-block; padding: .12rem .45rem; border-radius: 999px; font-size: .75rem; font-weight: 700; color: #fff; white-space: nowrap; }
.sev-critical, .st-fail, .st-error { background: #b42318; }
.sev-high { background: #c4320a; }
.sev-medium, .st-manual { background: #b54708; }
.sev-low, .st-pass { background: #1f6f43; }
.sev-info, .st-skipped { background: #5b6b7a; }
.st-waived { background: #6d28d9; }
.warning { margin: .75rem 0; padding: .55rem .75rem; border-radius: .4rem; background: #7c2d12; color: #fff; font-weight: 600; font-size: .85rem; }
.sev-unknown, .st-unknown { background: #374151; }
details { margin-top: .3rem; }
summary { cursor: pointer; color: #1d4ed8; font-size: .8rem; }
.evidence { margin: .35rem 0 0; padding: 0; list-style: none; }
.evidence li { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .78rem; background: #f3f5f8; border-radius: .25rem; padding: .18rem .35rem; margin-top: .2rem; overflow-wrap: anywhere; }
.remediation { margin-top: .3rem; }
.refs { margin: .25rem 0 0; padding-left: 1rem; font-size: .78rem; }
.refs a { color: #1d4ed8; overflow-wrap: anywhere; }
.nowrap { white-space: nowrap; }
@media (prefers-color-scheme: dark) {
  body { background: #0f141a; color: #e6edf3; }
  .meta, .card .label { color: #9fb0c0; }
  .card, table { background: #161d26; border-color: #2a3440; }
  th { background: #1c2632; }
  th, td { border-color: #26313d; }
  .flag { background: #2a3440; color: #e6edf3; }
  .evidence li { background: #1f2935; }
  summary, .refs a { color: #8ab4f8; }
}
</style>
</head>
<body>
<main>
<header>
<h1>RoaGuard scan report</h1>
<div class="meta">Scan <strong>{{.ScanID}}</strong> · Roaguard {{.Version}} · {{.StartedAt}} to {{.FinishedAt}}</div>
<div class="meta">Digest: {{.ScanDigest}}</div>
<div class="flags">
{{if .TLSVerificationDisabled}}<span class="flag">TLS verification disabled</span>{{end}}
{{if .CustomChecksEnabled}}<span class="flag">Custom checks enabled</span>{{end}}
</div>
{{if .ReadWriteCredentialWarning}}<div class="warning" role="note">{{.ReadWriteCredentialWarning}}</div>{{end}}
</header>

<section aria-label="Status summary">
<h2>Status summary</h2>
<div class="cards">
{{range .StatusCounts}}<div class="card"><div class="label">{{.Label}}</div><div class="value">{{.Count}}</div></div>
{{end}}</div>
<h2>Severity summary</h2>
<div class="cards">
{{range .SeverityCounts}}<div class="card"><div class="label">{{.Label}}</div><div class="value">{{.Count}}</div></div>
{{end}}</div>
</section>

<section aria-label="Targets">
<h2>Targets ({{len .Targets}})</h2>
<table>
<thead><tr><th>Name</th><th>Engine</th><th>Version</th><th>Mode</th><th>Role</th><th>TLS verified</th></tr></thead>
<tbody>
{{range .Targets}}<tr><td>{{.Name}}</td><td>{{.Engine}}{{if .Flavor}} / {{.Flavor}}{{end}}</td><td>{{.Version}}</td><td>{{.Mode}}</td><td>{{if .Role}}{{.Role}}{{else}}—{{end}}</td><td>{{if .TLSVerified}}yes{{else}}no{{end}}</td></tr>
{{else}}<tr><td colspan="6">No targets reported.</td></tr>{{end}}
</tbody>
</table>
</section>

<section aria-label="Findings">
<h2>Findings ({{len .Findings}})</h2>
<table>
<thead><tr><th>Check</th><th>Target</th><th>Severity</th><th>Status</th><th>Details</th></tr></thead>
<tbody>
{{range .Findings}}<tr>
<td><strong>{{.CheckID}}</strong><div class="meta">{{.Domain}} / {{.Kind}}</div></td>
<td>{{.Target}}</td>
<td><span class="badge {{.SeverityClass}}">{{.Severity}}</span></td>
<td><span class="badge {{.StatusClass}}">{{.Status}}</span></td>
<td>
<div><strong>{{.Title}}</strong></div>
{{if .Reason}}<div>{{.Reason}}</div>{{end}}
{{if .ErrorClass}}<div class="meta">Error class: {{.ErrorClass}}</div>{{end}}
{{if .AdvisoryLabel}}<div class="meta">Advisory: {{.AdvisoryLabel}}</div>{{end}}
{{if .WaiverOwner}}<div class="meta">WAIVED by {{.WaiverOwner}} until {{.WaiverExpires}}: {{.WaiverReason}}</div>{{end}}
{{if .Remediation}}<div class="remediation"><strong>Remediation:</strong> {{.Remediation}}</div>{{end}}
{{if .Evidence}}<details><summary>Evidence ({{len .Evidence}})</summary><ul class="evidence">{{range .Evidence}}<li><strong>{{.Key}}</strong>: {{.Value}}</li>{{end}}</ul></details>{{end}}
{{if .References}}<ul class="refs">{{range .References}}<li>{{if .IsLink}}<a href="{{.Text}}" rel="noopener noreferrer">{{.Text}}</a>{{else}}{{.Text}}{{end}}</li>{{end}}</ul>{{end}}
</td>
</tr>
{{else}}<tr><td colspan="5">No findings reported.</td></tr>{{end}}
</tbody>
</table>
</section>
</main>
</body>
</html>
`))
