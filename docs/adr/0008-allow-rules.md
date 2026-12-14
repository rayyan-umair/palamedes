<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0008-allow-rules.md
  Description:  Architecture decision record 0008: allow rules never hide intrinsic detections.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0008: Allow rules never hide intrinsic detections

Status: accepted · December 2026

**Decision.** Users can write allow rules (program, optional behaviour classes, optional expiry).
A rule stops matching activity from becoming a finding, but:

1. it never applies when an **intrinsic** detection fired (credential theft, log clearing,
   recovery inhibition and the like are suspicious whatever the intent);
2. rules for `credential_access` or `defense_evasion` are refused outright;
3. covered activity is still journalled and still trains the baseline;
4. every rule, and every change to one, is written to the evidence chain, and each rule counts its hits.

**Why.** False positives are what make people turn security tools off. A one-click way to say
"this is fine, always" keeps Palamedes on. But an allow rule is also the first thing an intruder would
want, so the rules that matter most (the intrinsic ones) are out of its reach, and every rule is
auditable.

**Consequence.** A program that legitimately dumps memory (a debugger) will keep raising findings.
That is accepted; answering "That was me" teaches the baseline instead.
