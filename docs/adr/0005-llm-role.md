<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0005-llm-role.md
  Description:  Architecture decision record 0005: LLMs never detect or act.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0005: LLMs never detect or act

Status: accepted · December 2026

**Decision.** No language model is in the detection or action path. If one is ever added, it
will be optional, local and used only to rephrase explanations that the deterministic engine has
already produced.

**Why.** Detection must be fast, deterministic and testable. The evaluation suite depends on it.
