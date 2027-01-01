// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/rules"
	"github.com/Roaphy/roaguard/internal/secrets"
)

func TestProxySQLFullModeStampsReadWriteWarning(t *testing.T) {
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	lc, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	fake := collector.NewFakeCollector("proxysql")
	fake.Sessions["proxy1"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "proxysql", Flavor: "proxysql", Version: "3.0.7"},
		Caps: collector.Capabilities{},
	}
	spec := collector.TargetSpec{
		Name: "proxy1", Engine: "proxysql", Host: "127.0.0.1", Port: 6032,
		Auth: secrets.NewStoredAuthSpec("roaguard_admin", "secret"),
	}
	run := func(mode core.ScanMode) core.ScanResult {
		s := spec
		s.Mode = mode
		r := &Runner{
			Version:    "test",
			Registry:   reg,
			Collectors: map[string]collector.Collector{"proxysql": fake},
			Evaluator:  rules.NewEvaluator(),
			Redactor:   evidence.NewRedactor(),
			Lifecycle:  lc,
			Now:        func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) },
		}
		result, err := r.Run(context.Background(), "scan-px-1", []collector.TargetSpec{s})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	full := run(core.ModeFull)
	if !strings.Contains(full.ReadWriteCredentialWarning, "read-write credentials") {
		t.Fatalf("full-mode warning = %q", full.ReadWriteCredentialWarning)
	}
	def := run(core.ModeDefault)
	if def.ReadWriteCredentialWarning != "" {
		t.Fatalf("default-mode warning = %q, want empty", def.ReadWriteCredentialWarning)
	}
}
