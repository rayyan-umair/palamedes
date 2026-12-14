<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0009-local-narration.md
  Description:  Architecture decision record 0009: optional narration by a loopback-only model.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0009: Optional narration, loopback only

Status: superseded by ADR 0011 · December 2026 · refines ADR 0005

**Decision.** A finding can be retold in plain words by a language model served by Ollama, on request
only, from the Case tab. It is off by default. The model receives only the finding's own explanation
lines (already privacy-reduced), and its answer is shown beside them, labelled as a retelling. The
address must be `127.0.0.1`, `localhost` or `[::1]`; anything else is rejected when settings are saved.

**Why.** Some people understand a story better than a list of reasons. ADR 0005 allowed exactly this
role: optional, local, rephrasing only. Loopback-only keeps the privacy promise that nothing leaves
the machine.

**Consequence.** The model is never in the detection or action path, so the evaluation is unaffected.
