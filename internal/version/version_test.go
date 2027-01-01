// SPDX-License-Identifier: Apache-2.0

package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String()
	for _, want := range []string{"roaguard ", Version, Commit, Date, "ui=" + UI} {
		if !strings.Contains(got, want) {
			t.Fatalf("String() = %q, want substring %q", got, want)
		}
	}
	if UI != "stub" && UI != "embedded" {
		t.Fatalf("UI = %q, want stub or embedded", UI)
	}
}
