<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0006-evidence-anchoring.md
  Description:  Architecture decision record 0006: Hash chain plus signed, off-machine checkpoints.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0006: Hash chain plus signed, off-machine checkpoints

Status: accepted · December 2026

A hash chain alone proves nothing against an attacker with admin rights: they can delete the log
and build a new, internally consistent one.

**Decision.** Each record's hash covers its sequence, time, kind, previous hash and the SHA-256 of
its data, and every record is fsynced. Every 24 hours and at shutdown, Palamedes signs the chain
head with an Ed25519 key, sealed with DPAPI on Windows. The checkpoint is meant to be copied off the
machine (`palamedes checkpoint --out E:\`, or the dashboard download). `verify` checks the chain
and then every checkpoint against it.

**Consequences.** A rebuilt chain cannot reproduce an anchored head, and a forged checkpoint needs
the sealed key. From M7 the network observer stores checkpoints automatically. Tested in
`internal/evidence/evidence_test.go`, including the rebuilt-chain attack.
