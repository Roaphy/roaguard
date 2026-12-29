// SPDX-License-Identifier: Apache-2.0

package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String()
	for _, want := range []string{"roaguard ", Version, Commit, Date} {
		if !strings.Contains(got, want) {
			t.Fatalf("String() = %q, want substring %q", got, want)
		}
	}
}
