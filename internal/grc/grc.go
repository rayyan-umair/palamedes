// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/grc/grc.go
//  Description:  Governance as a first-class feature. Each finding is mapped
//                to the controls it bears on in NIST CSF 2.0, ISO/IEC
//                27001:2022 Annex A and CIS Controls v8.1, and given a risk
//                rating in the style of ISO/IEC 27005:2022 (likelihood ×
//                impact on a 5 × 5 matrix). The mapping is a reviewable table,
//                not a model: an auditor can read why a control was cited.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package grc maps findings to control frameworks and rates their risk.
package grc

import (
	"math"
	"sort"

	b "palamedes/internal/behaviour"
)

// Framework names.
const (
	NIST = "NIST CSF 2.0"
	ISO  = "ISO/IEC 27001:2022"
	CIS  = "CIS Controls v8.1"
)

// Control is one framework control or subcategory.
type Control struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Name      string `json:"name"`
}

// Risk is an ISO/IEC 27005-style rating.
type Risk struct {
	Likelihood int    `json:"likelihood"` // 1 … 5
	Impact     int    `json:"impact"`     // 1 … 5
	Score      int    `json:"score"`      // likelihood × impact, 1 … 25
	Level      string `json:"level"`      // low, medium, high
	Asset      string `json:"asset"`      // what is at risk
	Threat     string `json:"threat"`     // the threat realized
}

// Every finding concerns monitoring and analysis of the endpoint.
var common = []Control{
	{NIST, "DE.CM-09", "Computing hardware and software, runtime environments, and their data are monitored"},
	{NIST, "DE.AE-02", "Potentially adverse events are analyzed to better understand associated activities"},
	{ISO, "A.8.16", "Monitoring activities"},
	{CIS, "8.2", "Collect audit logs"},
}

// byBehaviour adds the controls specific to a behaviour class.
var byBehaviour = map[b.Class][]Control{
	b.CredentialAccess: {
		{NIST, "PR.AA-01", "Identities and credentials for authorized users, services, and hardware are managed"},
		{ISO, "A.5.17", "Authentication information"},
		{ISO, "A.8.7", "Protection against malware"},
		{CIS, "10.1", "Deploy and maintain anti-malware software"},
	},
	b.DefenseEvasion: {
		{NIST, "PR.PS-04", "Log records are generated and made available for continuous monitoring"},
		{ISO, "A.8.15", "Logging"},
		{ISO, "A.8.7", "Protection against malware"},
		{CIS, "8.3", "Ensure adequate audit log storage"},
		{CIS, "10.1", "Deploy and maintain anti-malware software"},
	},
	b.Persistence: {
		{NIST, "PR.PS-01", "Configuration management practices are established and applied"},
		{ISO, "A.8.9", "Configuration management"},
		{CIS, "4.1", "Establish and maintain a secure configuration process"},
	},
	b.ScriptExec: {
		{NIST, "PR.PS-05", "Installation and execution of unauthorized software are prevented"},
		{ISO, "A.8.7", "Protection against malware"},
		{CIS, "2.7", "Allowlist authorized scripts"},
	},
	b.Install: {
		{NIST, "PR.PS-05", "Installation and execution of unauthorized software are prevented"},
		{ISO, "A.8.19", "Installation of software on operational systems"},
		{CIS, "2.5", "Allowlist authorized software"},
	},
	b.FileDrop: {
		{NIST, "PR.PS-05", "Installation and execution of unauthorized software are prevented"},
		{ISO, "A.8.7", "Protection against malware"},
		{CIS, "10.1", "Deploy and maintain anti-malware software"},
	},
	b.NetworkOut: {
		{NIST, "DE.CM-01", "Networks and network services are monitored to find potentially adverse events"},
		{ISO, "A.8.20", "Networks security"},
		{CIS, "13.1", "Centralize security event alerting"},
	},
	b.Discovery: {
		{NIST, "DE.CM-03", "Personnel activity and technology usage are monitored to find potentially adverse events"},
		{ISO, "A.8.16", "Monitoring activities"},
	},
	b.ProcessExec: {
		{NIST, "DE.CM-03", "Personnel activity and technology usage are monitored to find potentially adverse events"},
	},
}

// Response controls apply once an action is taken on a finding.
var Response = []Control{
	{NIST, "RS.MI-01", "Incidents are contained"},
	{ISO, "A.5.26", "Response to information security incidents"},
	{CIS, "17.4", "Establish and maintain an incident response process"},
}

// Controls returns the de-duplicated controls for a set of behaviour classes,
// ordered by framework then ID.
func Controls(classes ...b.Class) []Control {
	seen := map[string]bool{}
	var out []Control
	add := func(cs []Control) {
		for _, c := range cs {
			k := c.Framework + "|" + c.ID
			if !seen[k] {
				seen[k] = true
				out = append(out, c)
			}
		}
	}
	add(common)
	for _, c := range classes {
		add(byBehaviour[c])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Framework != out[j].Framework {
			return out[i].Framework < out[j].Framework
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// impact rates the worst plausible consequence of a behaviour class, 1 … 5.
var impact = map[b.Class]struct {
	n             int
	asset, threat string
}{
	b.CredentialAccess: {5, "user and system credentials", "credential theft"},
	b.DefenseEvasion:   {5, "detection and audit capability", "loss of visibility"},
	b.Persistence:      {4, "system integrity", "unauthorized persistent code"},
	b.NetworkOut:       {4, "data on the endpoint", "remote control or exfiltration"},
	b.ScriptExec:       {3, "system integrity", "unauthorized code execution"},
	b.Install:          {3, "system integrity", "unauthorized software"},
	b.FileDrop:         {3, "system integrity", "malware staging"},
	b.Discovery:        {2, "system information", "reconnaissance"},
	b.ProcessExec:      {2, "system integrity", "unexpected execution"},
}

// Rate turns a 0…1 finding score and the worst behaviour class into a risk.
func Rate(score float64, worst b.Class) Risk {
	im, ok := impact[worst]
	if !ok {
		im = impact[b.ProcessExec]
	}
	l := int(math.Ceil(score * 5))
	l = max(1, min(5, l))
	r := Risk{Likelihood: l, Impact: im.n, Score: l * im.n, Asset: im.asset, Threat: im.threat}
	switch {
	case r.Score >= 15:
		r.Level = "high"
	case r.Score >= 8:
		r.Level = "medium"
	default:
		r.Level = "low"
	}
	return r
}

// Worst returns the most impactful class in the list.
func Worst(classes []b.Class) b.Class {
	best, worst := -1, b.ProcessExec
	for _, c := range classes {
		if im, ok := impact[c]; ok && im.n > best {
			best, worst = im.n, c
		}
	}
	return worst
}
