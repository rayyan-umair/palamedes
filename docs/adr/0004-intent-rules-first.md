<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0004-intent-rules-first.md
  Description:  Architecture decision record 0004: Intent from explicit rules first, learned models later.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0004: Intent from explicit rules first, learned models later

Status: accepted · December 2026

**Decision.** Intent Engine v1 is rule-based: foreground category, input recency, dwell time, recent
activities (five-minute window) and declared tasks, each contributing to a confidence value with a
reason string.

**Why.** Deterministic and explainable before learned. Every estimate can be read and argued with.

**Later.** Add small models (logistic regression, shallow trees) trained offline in Python and
scored in pure Go from exported weights, so the binary stays static. ONNX Runtime only if a model
outgrows that.
