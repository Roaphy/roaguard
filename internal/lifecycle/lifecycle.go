// SPDX-License-Identifier: Apache-2.0

// Package lifecycle evaluates release support windows (EOL), latest known
// minor versions, and advisory CVE ranges deterministically from dated data.
// Advisories never emit FAIL.
package lifecycle

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/core"
)

const (
	defaultStaleDays = 180
	dateLayout       = "2006-01-02"
)

// Line describes support metadata for one release cycle (e.g. "8.4", "26.7", "18").
type Line struct {
	Cycle            string `json:"cycle" yaml:"cycle"`
	LTS              bool   `json:"lts,omitempty" yaml:"lts,omitempty"`
	Supported        *bool  `json:"supported,omitempty" yaml:"supported,omitempty"`
	ReleaseDate      string `json:"release_date,omitempty" yaml:"release_date,omitempty"`
	EOLDate          string `json:"eol_date,omitempty" yaml:"eol_date,omitempty"`
	LatestKnownMinor string `json:"latest_known_minor,omitempty" yaml:"latest_known_minor,omitempty"`
}

// Dataset mirrors one data/lifecycle/*.yaml file.
type Dataset struct {
	Engine            string   `json:"engine" yaml:"engine"`
	Flavors           []string `json:"flavors,omitempty" yaml:"flavors,omitempty"`
	AsOf              string   `json:"as_of" yaml:"as_of"`
	Source            string   `json:"source" yaml:"source"`
	UpstreamReference string   `json:"upstream_reference,omitempty" yaml:"upstream_reference,omitempty"`
	SourceKind        string   `json:"source_kind,omitempty" yaml:"source_kind,omitempty"`
	StaleAfterDays    int      `json:"stale_after_days,omitempty" yaml:"stale_after_days,omitempty"`
	Lines             []Line   `json:"lines" yaml:"lines"`
}

// Advisory represents an upstream CVE/security advisory entry.
type Advisory struct {
	ID           string `json:"id" yaml:"id"`
	Engine       string `json:"engine" yaml:"engine"`
	VersionRange string `json:"version_range" yaml:"version_range"`
	FixedVersion string `json:"fixed_version,omitempty" yaml:"fixed_version,omitempty"`
	Summary      string `json:"summary" yaml:"summary"`
	Reference    string `json:"reference" yaml:"reference"`
}

// Outcome is the result of a lifecycle or advisory evaluation.
type Outcome struct {
	Status        core.Status
	Reason        string
	AdvisoryLabel string
	Evidence      []map[string]any
}

// Catalog indexes lifecycle datasets by engine and optional flavor.
type Catalog struct {
	byEngine map[string]Dataset
	byFlavor map[string]Dataset
}

// NewCatalog builds a Catalog from one or more datasets.
func NewCatalog(datasets ...Dataset) (*Catalog, error) {
	c := &Catalog{
		byEngine: make(map[string]Dataset),
		byFlavor: make(map[string]Dataset),
	}
	for _, ds := range datasets {
		if ds.Engine == "" {
			return nil, fmt.Errorf("lifecycle dataset missing engine")
		}
		if _, err := time.Parse(dateLayout, ds.AsOf); err != nil {
			return nil, fmt.Errorf("lifecycle dataset %q invalid as_of %q: %w", ds.Engine, ds.AsOf, err)
		}
		// Index by engine unconditionally, and additionally by each
		// declared flavor. Flavor-first lookup still wins in lookup();
		// indexing by engine as well keeps plain engine lookups working
		// for datasets that also declare flavors (for example the Redis
		// dataset declaring flavor "redis", which Sentinel scans resolve
		// against through flavor-first lookup).
		c.byEngine[strings.ToLower(ds.Engine)] = ds
		for _, f := range ds.Flavors {
			c.byFlavor[strings.ToLower(f)] = ds
		}
	}
	return c, nil
}

// LoadJSONBytes decodes a JSON array of lifecycle datasets into a Catalog.
func LoadJSONBytes(data []byte) (*Catalog, error) {
	var datasets []Dataset
	if err := json.Unmarshal(data, &datasets); err != nil {
		return nil, fmt.Errorf("decode lifecycle datasets: %w", err)
	}
	return NewCatalog(datasets...)
}

func (c *Catalog) lookup(engine, flavor string) (Dataset, bool) {
	if flavor != "" {
		if ds, ok := c.byFlavor[strings.ToLower(flavor)]; ok {
			return ds, true
		}
	}
	ds, ok := c.byEngine[strings.ToLower(engine)]
	return ds, ok
}

// EvaluateEOL determines whether ver's release cycle is within vendor support
// at scanTime. Stale datasets or unknown cycles return MANUAL (never PASS).
func (c *Catalog) EvaluateEOL(engine, flavor string, ver checks.Version, scanTime time.Time) Outcome {
	ds, ok := c.lookup(engine, flavor)
	if !ok {
		return Outcome{Status: core.StatusManual, Reason: fmt.Sprintf("no lifecycle dataset for %s/%s", engine, flavor)}
	}
	if stale, ageDays := isStale(ds, scanTime); stale {
		return Outcome{
			Status: core.StatusManual,
			Reason: fmt.Sprintf("lifecycle data stale (%d days old), update roaguard", ageDays),
		}
	}
	cycle := ver.Cycle(engine)
	line, found := findLine(ds, cycle)
	if !found {
		return Outcome{
			Status:   core.StatusManual,
			Reason:   fmt.Sprintf("unknown release cycle %q for %s", cycle, engine),
			Evidence: []map[string]any{{"cycle": cycle, "version": ver.String()}},
		}
	}
	evRow := map[string]any{
		"cycle":   cycle,
		"version": ver.String(),
		"as_of":   ds.AsOf,
	}
	if line.EOLDate != "" {
		evRow["eol_date"] = line.EOLDate
		eolTime, err := time.Parse(dateLayout, line.EOLDate)
		if err != nil {
			return Outcome{Status: core.StatusError, Reason: fmt.Sprintf("invalid eol_date %q: %v", line.EOLDate, err)}
		}
		scanDate := time.Date(scanTime.UTC().Year(), scanTime.UTC().Month(), scanTime.UTC().Day(), 0, 0, 0, 0, time.UTC)
		if scanDate.After(eolTime) {
			return Outcome{
				Status:   core.StatusFail,
				Reason:   fmt.Sprintf("cycle %s reached EOL on %s", cycle, line.EOLDate),
				Evidence: []map[string]any{evRow},
			}
		}
		return Outcome{
			Status:   core.StatusPass,
			Reason:   fmt.Sprintf("cycle %s supported until %s", cycle, line.EOLDate),
			Evidence: []map[string]any{evRow},
		}
	}
	if line.Supported != nil {
		if *line.Supported {
			return Outcome{
				Status:   core.StatusPass,
				Reason:   fmt.Sprintf("cycle %s is currently supported", cycle),
				Evidence: []map[string]any{evRow},
			}
		}
		return Outcome{
			Status:   core.StatusFail,
			Reason:   fmt.Sprintf("cycle %s is marked unsupported", cycle),
			Evidence: []map[string]any{evRow},
		}
	}
	return Outcome{
		Status:   core.StatusManual,
		Reason:   fmt.Sprintf("cycle %s lacks eol_date and supported flag", cycle),
		Evidence: []map[string]any{evRow},
	}
}

// EvaluateLatestMinor compares ver against the cycle's latest known minor.
// Returns MANUAL with AdvisoryLabel (never FAIL) when behind.
func (c *Catalog) EvaluateLatestMinor(engine, flavor string, ver checks.Version, scanTime time.Time) Outcome {
	ds, ok := c.lookup(engine, flavor)
	if !ok {
		return Outcome{Status: core.StatusManual, AdvisoryLabel: core.AdvisoryLabel, Reason: "no lifecycle dataset"}
	}
	if stale, ageDays := isStale(ds, scanTime); stale {
		return Outcome{
			Status:        core.StatusManual,
			AdvisoryLabel: core.AdvisoryLabel,
			Reason:        fmt.Sprintf("lifecycle data stale (%d days old), update roaguard", ageDays),
		}
	}
	cycle := ver.Cycle(engine)
	line, found := findLine(ds, cycle)
	if !found || line.LatestKnownMinor == "" {
		return Outcome{
			Status:        core.StatusManual,
			AdvisoryLabel: core.AdvisoryLabel,
			Reason:        fmt.Sprintf("no latest_known_minor recorded for cycle %s", cycle),
		}
	}
	latest, err := checks.ParseVersion(engine, line.LatestKnownMinor)
	if err != nil {
		return Outcome{Status: core.StatusError, AdvisoryLabel: core.AdvisoryLabel, Reason: err.Error()}
	}
	evRow := map[string]any{
		"cycle":              cycle,
		"version":            ver.String(),
		"latest_known_minor": line.LatestKnownMinor,
	}
	if checks.Compare(ver, latest) >= 0 {
		return Outcome{
			Status:        core.StatusPass,
			AdvisoryLabel: core.AdvisoryLabel,
			Reason:        fmt.Sprintf("version %s is at or above latest known minor %s", ver.String(), latest.String()),
			Evidence:      []map[string]any{evRow},
		}
	}
	return Outcome{
		Status:        core.StatusManual,
		AdvisoryLabel: core.AdvisoryLabel,
		Reason:        fmt.Sprintf("version %s is behind latest known minor %s", ver.String(), latest.String()),
		Evidence:      []map[string]any{evRow},
	}
}

// EvaluateAdvisories checks whether ver matches any advisory range.
// Matching advisories always emit MANUAL with core.AdvisoryLabel (never FAIL).
func EvaluateAdvisories(engine string, advisories []Advisory, ver checks.Version) Outcome {
	var hits []map[string]any
	for _, adv := range advisories {
		if !strings.EqualFold(adv.Engine, engine) {
			continue
		}
		vr, err := checks.ParseRange(engine, adv.VersionRange)
		if err != nil {
			return Outcome{
				Status:        core.StatusError,
				AdvisoryLabel: core.AdvisoryLabel,
				Reason:        fmt.Sprintf("advisory %s invalid range: %v", adv.ID, err),
			}
		}
		if vr.Matches(ver) {
			hits = append(hits, map[string]any{
				"advisory_id":   adv.ID,
				"version_range": adv.VersionRange,
				"fixed_version": adv.FixedVersion,
				"reference":     adv.Reference,
			})
		}
	}
	if len(hits) == 0 {
		return Outcome{
			Status:        core.StatusPass,
			AdvisoryLabel: core.AdvisoryLabel,
			Reason:        "no matching upstream advisories in embedded dataset",
		}
	}
	return Outcome{
		Status:        core.StatusManual,
		AdvisoryLabel: core.AdvisoryLabel,
		Reason:        fmt.Sprintf("%d upstream advisory match(es); %s", len(hits), core.AdvisoryLabel),
		Evidence:      hits,
	}
}

func isStale(ds Dataset, scanTime time.Time) (bool, int) {
	asOf, err := time.Parse(dateLayout, ds.AsOf)
	if err != nil {
		return true, 0
	}
	maxAge := ds.StaleAfterDays
	if maxAge <= 0 {
		maxAge = defaultStaleDays
	}
	age := int(scanTime.UTC().Sub(asOf).Hours() / 24)
	return age > maxAge, age
}

func findLine(ds Dataset, cycle string) (Line, bool) {
	for _, line := range ds.Lines {
		if line.Cycle == cycle {
			return line, true
		}
	}
	return Line{}, false
}
