// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/eval/harness_test.go
//  Description:  The evaluation as a regression test: every scripted
//                malicious scenario must reach medium or higher, and no
//                benign one may. A change that trades one for the other fails
//                the build.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package eval

import (
	"testing"

	"palamedes/eval"
	"palamedes/internal/scenario"
)

func TestScenarios(t *testing.T) {
	scs, err := scenario.Load(eval.FS, eval.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scs) < 20 {
		t.Fatalf("want at least 20 scenarios, found %d", len(scs))
	}
	rep, err := Run(scs, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if !r.Correct {
			t.Errorf("%s (%s): alerted=%v, top %q at %.2f", r.ID, r.Label, r.Alerted, r.TopFinding, r.MaxScore)
		}
	}
	if rep.Metrics.BenignInterrupts > 3 {
		t.Errorf("benign scenarios interrupted the user %d times", rep.Metrics.BenignInterrupts)
	}
}
