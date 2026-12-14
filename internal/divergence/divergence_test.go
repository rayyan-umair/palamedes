// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/divergence/divergence_test.go
//  Description:  Tests for divergence scoring: the same behaviour scores
//                differently under different intents, lineage matters, and
//                uncertainty damps the score.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package divergence

import (
	"testing"

	b "palamedes/internal/behaviour"
	"palamedes/internal/intent"
)

var script = b.Behaviour{Class: b.ScriptExec, Summary: "x started powershell.exe"}

func TestSameBehaviourDifferentIntent(t *testing.T) {
	dev := Score(intent.Intent{Label: "developing", Class: intent.Develop, Confidence: 0.8}, script, Lineage{Self: "powershell.exe", Parent: "code.exe"})
	doc := Score(intent.Intent{Label: "documents", Class: intent.Documents, Confidence: 0.8}, script, Lineage{Self: "powershell.exe", Parent: "acrord32.exe"})
	if dev.Score >= 0.3 {
		t.Fatalf("a script host while developing should score low, got %.2f", dev.Score)
	}
	if doc.Score < 0.8 {
		t.Fatalf("a PDF reader starting PowerShell should score high, got %.2f", doc.Score)
	}
}

func TestUncertaintyDampsTheScore(t *testing.T) {
	sure := Score(intent.Intent{Class: intent.Browse, Confidence: 0.9}, script, Lineage{})
	unsure := Score(intent.Intent{Class: intent.Browse, Confidence: 0.2}, script, Lineage{})
	if unsure.Score >= sure.Score {
		t.Fatalf("low confidence must damp divergence: sure %.2f, unsure %.2f", sure.Score, unsure.Score)
	}
}

func TestBackgroundServicesAreExplained(t *testing.T) {
	net := b.Behaviour{Class: b.NetworkOut, Summary: "svc connected"}
	fg := Score(intent.Intent{Class: intent.Idle, Confidence: 0.8}, net, Lineage{})
	bg := Score(intent.Intent{Class: intent.Idle, Confidence: 0.8}, net, Lineage{Background: true})
	if bg.Score >= fg.Score {
		t.Fatalf("service traffic while away should diverge less: %.2f vs %.2f", bg.Score, fg.Score)
	}
}

func TestCredentialAccessNeverFits(t *testing.T) {
	for _, c := range []intent.Class{intent.Develop, intent.Browse, intent.Documents, intent.Idle, intent.Admin} {
		if v := Compatibility(c, b.CredentialAccess); v > 0.15 {
			t.Fatalf("%s should not explain credential access (%.2f)", c, v)
		}
	}
}
