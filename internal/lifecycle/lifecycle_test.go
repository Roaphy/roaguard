// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/core"
)

func boolPtr(b bool) *bool { return &b }

func testCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat, err := NewCatalog(
		Dataset{
			Engine:         "mysql",
			AsOf:           "2026-12-29",
			Source:         "https://endoflife.date/mysql",
			StaleAfterDays: 180,
			Lines: []Line{
				{Cycle: "8.0", LTS: true, EOLDate: "2026-04-30", LatestKnownMinor: "8.0.46"},
				{Cycle: "8.4", LTS: true, EOLDate: "2032-04-30", LatestKnownMinor: "8.4.13"},
				{Cycle: "26.7", Supported: boolPtr(false), EOLDate: "2026-10-20", LatestKnownMinor: "26.7.1"},
				{Cycle: "26.10", Supported: boolPtr(true), LatestKnownMinor: "26.10.0"},
			},
		},
		Dataset{
			Engine:         "percona",
			Flavors:        []string{"percona", "pxc"},
			AsOf:           "2026-12-29",
			Source:         "https://www.percona.com/services/policies/percona-software-support-lifecycle",
			StaleAfterDays: 180,
			Lines: []Line{
				{Cycle: "8.0", LTS: true, EOLDate: "2026-04-30"},
				{Cycle: "8.4", LTS: true, EOLDate: "2032-04-30"},
			},
		},
		Dataset{
			Engine:         "postgresql",
			AsOf:           "2026-12-29",
			Source:         "https://www.postgresql.org/support/versioning/",
			StaleAfterDays: 180,
			Lines: []Line{
				{Cycle: "14", Supported: boolPtr(false), EOLDate: "2026-11-12", LatestKnownMinor: "14.25"},
				{Cycle: "15", Supported: boolPtr(true), EOLDate: "2027-11-11", LatestKnownMinor: "15.20"},
				{Cycle: "18", Supported: boolPtr(true), EOLDate: "2030-11-14", LatestKnownMinor: "18.7"},
				{Cycle: "19", Supported: boolPtr(true), EOLDate: "2031-11-19", LatestKnownMinor: "19.0"},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func TestEvaluateEOL(t *testing.T) {
	cat := testCatalog(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		engine string
		flavor string
		ver    string
		when   time.Time
		want   core.Status
	}{
		{engine: "mysql", flavor: "mysql", ver: "8.0.46", when: now, want: core.StatusFail},
		{engine: "mysql", flavor: "mysql", ver: "8.4.13", when: now, want: core.StatusPass},
		{engine: "mysql", flavor: "mysql", ver: "26.7.1", when: now, want: core.StatusFail},
		{engine: "mysql", flavor: "mysql", ver: "26.10.0", when: now, want: core.StatusPass},
		{engine: "mysql", flavor: "percona", ver: "8.0.46-10", when: now, want: core.StatusFail},
		{engine: "mysql", flavor: "pxc", ver: "8.4.10-10.1", when: now, want: core.StatusPass},
		{engine: "postgresql", flavor: "postgresql", ver: "14.25", when: now, want: core.StatusFail},
		{engine: "postgresql", flavor: "postgresql", ver: "15.20", when: now, want: core.StatusPass},
		{engine: "postgresql", flavor: "postgresql", ver: "18.7", when: now, want: core.StatusPass},
		{engine: "postgresql", flavor: "postgresql", ver: "19.0", when: now, want: core.StatusPass},
		{engine: "mysql", flavor: "mysql", ver: "27.1.0", when: now, want: core.StatusManual},
		{engine: "mysql", flavor: "mysql", ver: "8.4.13", when: now.Add(200 * 24 * time.Hour), want: core.StatusManual},
	}
	for _, tc := range tests {
		t.Run(tc.engine+"/"+tc.flavor+"/"+tc.ver, func(t *testing.T) {
			v, err := checks.ParseVersion(tc.engine, tc.ver)
			if err != nil {
				t.Fatal(err)
			}
			out := cat.EvaluateEOL(tc.engine, tc.flavor, v, tc.when)
			if out.Status != tc.want {
				t.Fatalf("status = %q (%s), want %q", out.Status, out.Reason, tc.want)
			}
		})
	}
}

func TestLatestMinorAndAdvisoriesNeverFail(t *testing.T) {
	cat := testCatalog(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	vOld, err := checks.ParseVersion("mysql", "8.4.10")
	if err != nil {
		t.Fatal(err)
	}
	lm := cat.EvaluateLatestMinor("mysql", "mysql", vOld, now)
	if lm.Status != core.StatusManual || lm.AdvisoryLabel != core.AdvisoryLabel {
		t.Fatalf("latest minor behind = %+v, want MANUAL with advisory label", lm)
	}

	vCur, err := checks.ParseVersion("mysql", "8.4.13")
	if err != nil {
		t.Fatal(err)
	}
	if got := cat.EvaluateLatestMinor("mysql", "mysql", vCur, now); got.Status != core.StatusPass {
		t.Fatalf("latest minor current = %+v, want PASS", got)
	}

	advs := []Advisory{
		{
			ID:           "CVE-EXAMPLE-0001",
			Engine:       "mysql",
			VersionRange: ">=8.4.0 <8.4.12",
			FixedVersion: "8.4.12",
			Summary:      "Example advisory",
			Reference:    "https://example.com/advisory",
		},
	}
	hit := EvaluateAdvisories("mysql", advs, vOld)
	if hit.Status != core.StatusManual || hit.AdvisoryLabel != core.AdvisoryLabel {
		t.Fatalf("advisory hit = %+v, want MANUAL with advisory label (never FAIL)", hit)
	}
	miss := EvaluateAdvisories("mysql", advs, vCur)
	if miss.Status != core.StatusPass || miss.AdvisoryLabel != core.AdvisoryLabel {
		t.Fatalf("advisory miss = %+v, want PASS with advisory label", miss)
	}
}

// TestFlavorAndEngineIndexing covers the M6c Sentinel lifecycle resolution:
// a dataset that declares flavors must still resolve by engine, and
// sentinel scans (engine "sentinel", flavor "redis"/"valkey") must resolve
// through flavor-first lookup to the upstream dataset.
func TestFlavorAndEngineIndexing(t *testing.T) {
	cat, err := NewCatalog(Dataset{
		Engine:         "redis",
		Flavors:        []string{"redis"},
		AsOf:           "2026-12-29",
		Source:         "https://example.com/redis",
		StaleAfterDays: 3650,
		Lines:          []Line{{Cycle: "8.2", EOLDate: "2030-09-01"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	v, err := checks.ParseVersion("redis", "8.2.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ engine, flavor string }{
		{engine: "redis", flavor: "redis"},
		{engine: "redis", flavor: ""},
		{engine: "sentinel", flavor: "redis"},
	} {
		out := cat.EvaluateEOL(tc.engine, tc.flavor, v, now)
		if out.Status != core.StatusPass {
			t.Fatalf("%s/%s = %+v, want PASS", tc.engine, tc.flavor, out)
		}
	}
}
