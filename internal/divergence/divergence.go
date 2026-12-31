// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/divergence/divergence.go
//  Description:  The signature feature (milestone M4). Given what the user
//                appears to be doing (an intent estimate) and what the machine
//                just did (a classified behaviour plus where it came from), it
//                scores how badly the two disagree, from 0 to 1, and says why
//                in plain language. A signal, not a verdict: the Security
//                Engine weighs it with the baseline and conventional detections.
//
//                score = (1 − best compatibility) × (0.4 + 0.6 × confidence)
//                        + lineage adjustment, clamped to [0, 1]
//
//                Compatibility comes from a fixed, reviewable table of how
//                well each activity explains each behaviour. Low-confidence
//                intent damps the score: Palamedes does not shout about a gap
//                between behaviour and an intent it is unsure of.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package divergence scores the gap between intent and behaviour.
package divergence

import (
	"fmt"
	"math"

	b "palamedes/internal/behaviour"
	"palamedes/internal/intent"
)

// Result is a scored, explained divergence.
type Result struct {
	Score         float64     `json:"score"`
	Compatibility float64     `json:"compatibility"` // best fit across expected activities
	Behaviour     b.Behaviour `json:"behaviour"`
	Intent        string      `json:"intent"`
	Confidence    float64     `json:"confidence"`
	Explanation   string      `json:"explanation"`
	Reasons       []string    `json:"reasons"`
}

// Lineage tells the scorer where the behaviour came from.
type Lineage struct {
	Self       string // executable name of the acting process
	Parent     string // executable name of the direct parent
	Origin     string // user-facing origin (first non-system ancestor)
	Background bool   // the chain is rooted in services, not the user session

	// The next three relax the score for ordinary work. The caller sets them
	// only for events that no detection rule matched.
	Installed  bool // every known program in the chain is where only administrators can install
	UserOpened bool // the person just opened it: from the desktop or a terminal, with nothing to run in the command
	Itself     bool // an installed program manages its own start-up entry or service
}

// installedFloor is how well routine work of installed software is explained
// by its being installed, whatever the person is doing at the moment.
var installedFloor = map[b.Class]float64{
	b.ProcessExec: .8, b.NetworkOut: .8, b.FileDrop: .75, b.Install: .75, b.ScriptExec: .65,
}

// compat[activity][behaviour] is how well an activity explains a behaviour,
// from 0 (never) to 1 (expected). Missing entries default to 0.1.
var compat = map[intent.Class]map[b.Class]float64{
	intent.Develop: {
		b.ScriptExec: .85, b.ProcessExec: .9, b.NetworkOut: .85, b.FileDrop: .75,
		b.Discovery: .55, b.Install: .55, b.Persistence: .2, b.CredentialAccess: .05, b.DefenseEvasion: .05,
	},
	intent.Terminal: {
		b.ScriptExec: .9, b.ProcessExec: .9, b.NetworkOut: .75, b.FileDrop: .6,
		b.Discovery: .85, b.Install: .55, b.Persistence: .35, b.CredentialAccess: .05, b.DefenseEvasion: .1,
	},
	intent.Admin: {
		b.ScriptExec: .8, b.ProcessExec: .9, b.NetworkOut: .65, b.FileDrop: .5,
		b.Discovery: .9, b.Install: .75, b.Persistence: .6, b.CredentialAccess: .1, b.DefenseEvasion: .25,
	},
	intent.Install: {
		b.Install: .95, b.ProcessExec: .9, b.FileDrop: .9, b.NetworkOut: .85,
		b.Persistence: .75, b.ScriptExec: .55, b.Discovery: .25, b.CredentialAccess: .05, b.DefenseEvasion: .1,
	},
	intent.Browse: {
		b.NetworkOut: .95, b.ProcessExec: .6, b.FileDrop: .55, b.Install: .35,
		b.ScriptExec: .1, b.Discovery: .05, b.Persistence: .05, b.CredentialAccess: .03, b.DefenseEvasion: .02,
	},
	intent.Documents: {
		b.ProcessExec: .7, b.NetworkOut: .6, b.FileDrop: .3,
		b.ScriptExec: .05, b.Discovery: .05, b.Persistence: .03, b.CredentialAccess: .02, b.DefenseEvasion: .02,
	},
	intent.Communicate: {
		b.NetworkOut: .95, b.ProcessExec: .6, b.FileDrop: .45,
		b.ScriptExec: .08, b.Discovery: .05, b.Persistence: .03, b.CredentialAccess: .02, b.DefenseEvasion: .02,
	},
	intent.Files: {
		b.ProcessExec: .85, b.FileDrop: .6, b.NetworkOut: .6, b.Install: .55,
		b.ScriptExec: .3, b.Discovery: .1, b.Persistence: .1, b.CredentialAccess: .03, b.DefenseEvasion: .02,
	},
	intent.Media: {
		b.NetworkOut: .9, b.ProcessExec: .55, b.FileDrop: .3,
		b.ScriptExec: .05, b.Discovery: .03, b.Persistence: .03, b.CredentialAccess: .02, b.DefenseEvasion: .02,
	},
	intent.Security: {
		b.ScriptExec: .85, b.ProcessExec: .9, b.NetworkOut: .85, b.Discovery: .9, b.FileDrop: .7,
		b.Install: .6, b.Persistence: .4, b.CredentialAccess: .3, b.DefenseEvasion: .3,
	},
	intent.Idle: {
		b.NetworkOut: .35, b.ProcessExec: .35, b.FileDrop: .15, b.Install: .2,
		b.ScriptExec: .05, b.Discovery: .03, b.Persistence: .03, b.CredentialAccess: .02, b.DefenseEvasion: .02,
	},
}

// backgroundFloor raises compatibility for routine work done by services when
// the chain never touches the user session (updates, sync, indexing).
var backgroundFloor = map[b.Class]float64{
	b.ProcessExec: .7, b.NetworkOut: .7, b.FileDrop: .45, b.Install: .6, b.ScriptExec: .35,
}

// Compatibility returns how well activity a explains behaviour c.
func Compatibility(a intent.Class, c b.Class) float64 {
	if a == intent.Unknown {
		return 0.5 // no information: neither expected nor unexpected
	}
	if row, ok := compat[a]; ok {
		if v, ok := row[c]; ok {
			return v
		}
	}
	return 0.1
}

// Score compares one behaviour against the current intent.
func Score(in intent.Intent, bh b.Behaviour, ln Lineage) Result {
	r := Result{Behaviour: bh, Intent: in.Label, Confidence: in.Confidence}
	if bh.Class == b.None {
		r.Compatibility = 1
		r.Explanation = "Not a behaviour Palamedes scores."
		return r
	}

	// Best compatibility over every activity still in play.
	best, bestFrom := 0.0, intent.Unknown
	for cls, w := range in.Expected() {
		if v := Compatibility(cls, bh.Class) * w; v > best {
			best, bestFrom = v, cls
		}
	}
	if ln.Background {
		if f, ok := backgroundFloor[bh.Class]; ok && f > best {
			best = f
			r.Reasons = append(r.Reasons, "came from a background system service, not the user session")
		}
		// Windows servicing (TrustedInstaller, msiexec under services)
		// legitimately installs files, services and autoruns.
		if b.Installers[ln.Self] && (bh.Class == b.Persistence || bh.Class == b.Install || bh.Class == b.FileDrop) && best < 0.8 {
			best = 0.8
			r.Reasons = append(r.Reasons, ln.Self+" is Windows' own installer running as a service")
		}
	}
	if f := installedFloor[bh.Class]; ln.Installed && !b.UserLaunchers[ln.Parent] && f > best {
		best = f
		r.Reasons = append(r.Reasons, "routine work of software installed on this computer")
	}
	if ln.UserOpened && best < 0.85 {
		best = 0.85
		r.Reasons = append(r.Reasons, "opened by hand a moment ago")
	}
	if ln.Itself && best < 0.8 {
		best = 0.8
		r.Reasons = append(r.Reasons, ln.Self+" is installed software managing its own start-up")
	}
	// The application the user is working in (or a helper it started) doing
	// ordinary work: opening connections, launching helpers. Script hosts
	// are deliberately excluded; that case is handled by lineage below.
	if in.App != "" && (ln.Self == in.App || ln.Parent == in.App) &&
		(bh.Class == b.ProcessExec || bh.Class == b.NetworkOut) && best < 0.75 {
		best = 0.75
		r.Reasons = append(r.Reasons, "done by the application in front ("+in.App+") or a helper it started")
	}
	r.Compatibility = round2(best)

	score := (1 - best) * (0.4 + 0.6*in.Confidence)

	// Lineage: an app that opens untrusted content starting a script host is
	// the textbook "opened a file and something ran" pattern.
	if bh.Class == b.ScriptExec && b.UserLaunchers[ln.Parent] {
		score += 0.25
		r.Reasons = append(r.Reasons, fmt.Sprintf("%s opens documents, web pages or mail; it does not normally start %s", ln.Parent, ln.Self))
	}
	if !ln.Background && ln.Origin != "" && ln.Origin != ln.Self && b.UserLaunchers[ln.Origin] && bh.Class != b.ScriptExec &&
		(bh.Class == b.NetworkOut || bh.Class == b.Persistence || bh.Class == b.CredentialAccess || bh.Class == b.DefenseEvasion) {
		score += 0.15
		r.Reasons = append(r.Reasons, fmt.Sprintf("the activity traces back to %s", ln.Origin))
	}
	r.Score = round2(math.Max(0, math.Min(1, score)))

	pct := int(in.Confidence*100 + 0.5)
	fit := "does not fit that"
	switch {
	case r.Compatibility >= 0.7:
		fit = "fits that"
	case r.Compatibility >= 0.4:
		fit = "partly fits that"
	}
	r.Explanation = fmt.Sprintf("You appear to be %s (%d%% confidence). The machine just saw: %s, which %s.",
		in.Label, pct, bh.Summary, fit)
	if bestFrom != in.Class && bestFrom != intent.Unknown && r.Compatibility >= 0.4 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("explained by recent or declared activity: %s", bestFrom))
	}
	return r
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }
