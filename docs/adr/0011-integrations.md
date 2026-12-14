<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0011-integrations.md
  Description:  Architecture decision record 0011: opt-in integrations (AI providers and alert destinations).
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0011: Opt-in integrations, sealed secrets, recorded egress

Status: accepted · December 2026 · supersedes ADR 0009, refines ADR 0005

**Decision.** Palamedes can send data off the computer in exactly two ways, both off by default:

1. **AI summaries** from Ollama (on this computer), any OpenAI-compatible endpoint, or Anthropic.
   A provider off the computer needs HTTPS and an explicit consent flag that is saved with the
   settings; validation refuses the settings without it. Only the finding's title, severity and
   explanation are sent, and only when a person asks for a summary of that finding.
2. **Alert destinations**: webhook (signed with HMAC-SHA256 over `timestamp.body`), Slack, Microsoft
   Teams and RFC 5424 syslog over UDP, TCP or TLS. Up to ten, each with a minimum severity. They
   receive summary fields of new and escalated findings, never raw events, command lines or evidence.

Keys and signing secrets live in `secrets.json`, each value sealed with DPAPI for the current user.
They are write-only: settings responses carry only `has_key` / `has_secret`, and test endpoints use
the saved value on the server. `settings.json` never contains one. Every delivery and every remote AI
request appends an `egress` evidence record with the destination's host, and the Privacy page lists
every configured egress with its delivery counts.

Delivery is asynchronous: a bounded queue (256, oldest dropped and counted) and two retries (2 s,
8 s), so a slow SIEM never delays detection.

**Why.** Companies want findings where their analysts already work, and some want the plain-language
summaries a hosted model writes better than a small local one. Both are reasonable, but the privacy
promise must stay checkable: data leaves only by an explicit choice, the person can see where and how
often, and the evidence chain proves it after the fact.

**Consequences.** The LLM is still never in the detection, scoring or action path (ADR 0005), so the
evaluation is unaffected. The 0.3 `narration` settings migrate to an Ollama provider on load.
Outbound connections now exist when configured; documentation no longer says there are none.
