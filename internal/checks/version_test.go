// SPDX-License-Identifier: Apache-2.0

package checks

import "testing"

func TestParseVersion(t *testing.T) {
	tests := []struct {
		name      string
		engine    string
		raw       string
		wantMaj   int
		wantMin   int
		wantPatch int
		wantCal   bool
		wantCycle string
		wantErr   bool
	}{
		{name: "mysql 8.0 semver", engine: "mysql", raw: "8.0.46", wantMaj: 8, wantMin: 0, wantPatch: 46, wantCycle: "8.0"},
		{name: "mysql 8.4 distro suffix", engine: "mysql", raw: "8.4.13-0ubuntu0.24.04.1", wantMaj: 8, wantMin: 4, wantPatch: 13, wantCycle: "8.4"},
		{name: "percona 8.4 suffix", engine: "percona", raw: "8.4.10-10.1", wantMaj: 8, wantMin: 4, wantPatch: 10, wantCycle: "8.4"},
		{name: "mysql 9.7 lts", engine: "mysql", raw: "9.7.4", wantMaj: 9, wantMin: 7, wantPatch: 4, wantCycle: "9.7"},
		{name: "mysql calver 26.7", engine: "mysql", raw: "26.7", wantMaj: 26, wantMin: 7, wantPatch: 0, wantCal: true, wantCycle: "26.7"},
		{name: "mysql calver 26.7.1", engine: "mysql", raw: "26.7.1", wantMaj: 26, wantMin: 7, wantPatch: 1, wantCal: true, wantCycle: "26.7"},
		{name: "mysql calver 26.10.0", engine: "mysql", raw: "26.10.0", wantMaj: 26, wantMin: 10, wantPatch: 0, wantCal: true, wantCycle: "26.10"},
		{name: "mysql calver prerelease", engine: "mysql", raw: "27.1.0-rc1", wantMaj: 27, wantMin: 1, wantPatch: 0, wantCal: true, wantCycle: "27.1"},
		{name: "mysql calver invalid month 0", engine: "mysql", raw: "26.0.0", wantErr: true},
		{name: "mysql calver invalid month 13", engine: "mysql", raw: "26.13.0", wantErr: true},
		{name: "mysql calver invalid short month 13", engine: "mysql", raw: "26.13", wantErr: true},
		{name: "percona calver invalid month 13", engine: "percona", raw: "26.13.0", wantErr: true},
		{name: "pxc calver invalid month 13", engine: "pxc", raw: "26.13.0", wantErr: true},
		{name: "postgres minor > 12 allowed", engine: "postgresql", raw: "26.13", wantMaj: 26, wantMin: 13, wantPatch: 0, wantCal: false, wantCycle: "26"},
		{name: "clickhouse minor > 12 allowed", engine: "clickhouse", raw: "26.13.1", wantMaj: 26, wantMin: 13, wantPatch: 1, wantCal: false, wantCycle: "26.13"},
		{name: "mariadb minor > 12 allowed", engine: "mariadb", raw: "26.13.0", wantMaj: 26, wantMin: 13, wantPatch: 0, wantCal: false, wantCycle: "26.13"},
		{name: "postgres 15.20", engine: "postgresql", raw: "15.20", wantMaj: 15, wantMin: 20, wantCycle: "15"},
		{name: "postgres 17 debian banner", engine: "postgresql", raw: "17.12 (Debian 17.12-1.pgdg120+1)", wantMaj: 17, wantMin: 12, wantCycle: "17"},
		{name: "postgres 19.0", engine: "postgresql", raw: "19.0", wantMaj: 19, wantMin: 0, wantCycle: "19"},
		{name: "empty version", engine: "mysql", raw: "", wantErr: true},
		{name: "garbage version", engine: "mysql", raw: "not-a-version", wantErr: true},
		{name: "trailing junk", engine: "mysql", raw: "8.4.13foo", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseVersion(tc.engine, tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseVersion(%q, %q) succeeded (%+v), want error", tc.engine, tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseVersion(%q, %q) unexpected error: %v", tc.engine, tc.raw, err)
			}
			if got.Major != tc.wantMaj || got.Minor != tc.wantMin || got.Patch != tc.wantPatch {
				t.Fatalf("version tuple = (%d,%d,%d), want (%d,%d,%d)", got.Major, got.Minor, got.Patch, tc.wantMaj, tc.wantMin, tc.wantPatch)
			}
			if got.IsCalVer != tc.wantCal {
				t.Fatalf("IsCalVer = %v, want %v", got.IsCalVer, tc.wantCal)
			}
			if cyc := got.Cycle(tc.engine); cyc != tc.wantCycle {
				t.Fatalf("Cycle = %q, want %q", cyc, tc.wantCycle)
			}
		})
	}
}

func TestCompareOrdering(t *testing.T) {
	ordered := []string{
		"8.0.46",
		"8.4.10-10",
		"8.4.13",
		"9.7.4",
		"26.7",
		"26.7.1",
		"26.10.0-alpha1",
		"26.10.0-rc1",
		"26.10.0",
		"27.1.0",
	}
	parsed := make([]Version, len(ordered))
	for i, s := range ordered {
		v, err := ParseVersion("mysql", s)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", s, err)
		}
		parsed[i] = v
	}
	for i := 0; i < len(parsed)-1; i++ {
		if cmp := Compare(parsed[i], parsed[i+1]); cmp >= 0 {
			t.Fatalf("expected %s < %s, got cmp=%d", ordered[i], ordered[i+1], cmp)
		}
		if cmp := Compare(parsed[i+1], parsed[i]); cmp <= 0 {
			t.Fatalf("expected %s > %s, got cmp=%d", ordered[i+1], ordered[i], cmp)
		}
	}
	// Verify numeric CalVer month comparison explicitly.
	v2610, err := ParseVersion("mysql", "26.10.0")
	if err != nil {
		t.Fatal(err)
	}
	v2671, err := ParseVersion("mysql", "26.7.1")
	if err != nil {
		t.Fatal(err)
	}
	if Compare(v2610, v2671) <= 0 {
		t.Fatalf("expected 26.10.0 > 26.7.1")
	}
	// Verify vendor packaging suffix compares equal to base version.
	base, err := ParseVersion("percona", "8.4.10")
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := ParseVersion("percona", "8.4.10-10.1")
	if err != nil {
		t.Fatal(err)
	}
	if Compare(base, pkg) != 0 {
		t.Fatalf("expected 8.4.10 == 8.4.10-10.1")
	}
	// Verify 2-component CalVer 26.7 equals 26.7.0.
	shortV, err := ParseVersion("mysql", "26.7")
	if err != nil {
		t.Fatal(err)
	}
	fullV, err := ParseVersion("mysql", "26.7.0")
	if err != nil {
		t.Fatal(err)
	}
	if Compare(shortV, fullV) != 0 {
		t.Fatalf("expected 26.7 == 26.7.0")
	}
}

func TestVersionRange(t *testing.T) {
	tests := []struct {
		engine  string
		expr    string
		ver     string
		want    bool
		wantErr bool
	}{
		{engine: "mysql", expr: ">=8.0.0 <9.0.0", ver: "8.4.13", want: true},
		{engine: "mysql", expr: ">=8.0.0 <9.0.0", ver: "9.7.4", want: false},
		{engine: "mysql", expr: ">=8.4.0 <9.0.0 || >=26.7.0", ver: "8.0.46", want: false},
		{engine: "mysql", expr: ">=8.4.0 <9.0.0 || >=26.7.0", ver: "8.4.13", want: true},
		{engine: "mysql", expr: ">=8.4.0 <9.0.0 || >=26.7.0", ver: "9.7.4", want: false},
		{engine: "mysql", expr: ">=8.4.0 <9.0.0 || >=26.7.0", ver: "26.7.1", want: true},
		{engine: "mysql", expr: ">=8.4.0 <9.0.0 || >=26.7.0", ver: "26.10.0", want: true},
		{engine: "mysql", expr: "26.7.x", ver: "26.7.1", want: true},
		{engine: "mysql", expr: "26.7.x", ver: "26.10.0", want: false},
		{engine: "mysql", expr: "26.*", ver: "26.10.0", want: true},
		{engine: "mysql", expr: "*", ver: "8.0.46", want: true},
		{engine: "mysql", expr: "!=8.0.46", ver: "8.0.46", want: false},
		{engine: "mysql", expr: "!=8.0.46", ver: "8.4.13", want: true},
		{engine: "postgresql", expr: ">=15.0", ver: "18.7", want: true},
		{engine: "postgresql", expr: ">=15.0", ver: "14.25", want: false},
		{engine: "postgresql", expr: ">=26.13", ver: "26.13", want: true},
		{engine: "clickhouse", expr: "26.13.x", ver: "26.13.1", want: true},
		{engine: "mariadb", expr: "26.13.x", ver: "26.13.0", want: true},
		{engine: "mysql", expr: ">=26.13.0", ver: "26.10.0", wantErr: true},
		{engine: "mysql", expr: "26.13.x", ver: "26.10.0", wantErr: true},
		{engine: "percona", expr: ">=26.13.0", ver: "26.10.0", wantErr: true},
		{engine: "pxc", expr: "26.13.x", ver: "26.10.0", wantErr: true},
		{engine: "mysql", expr: ">=26.7.x", ver: "26.7.1", wantErr: true},
		{engine: "mysql", expr: "", ver: "8.4.13", wantErr: true},
		{engine: "mysql", expr: ">=8.0 || ", ver: "8.4.13", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.engine+"|"+tc.expr+"|"+tc.ver, func(t *testing.T) {
			vr, err := ParseRange(tc.engine, tc.expr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseRange(%q, %q) succeeded, want error", tc.engine, tc.expr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRange(%q, %q): %v", tc.engine, tc.expr, err)
			}
			v, err := ParseVersion(tc.engine, tc.ver)
			if err != nil {
				t.Fatalf("ParseVersion(%q, %q): %v", tc.engine, tc.ver, err)
			}
			if got := vr.Matches(v); got != tc.want {
				t.Fatalf("Matches(%q) = %v, want %v (range=%q)", tc.ver, got, tc.want, tc.expr)
			}
		})
	}
}
