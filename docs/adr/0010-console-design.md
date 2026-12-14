<!--
  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
  File:         docs/adr/0010-console-design.md
  Description:  Architecture decision record 0010: the console's design system.
  Author:       Rayyan Umair
  Copyright:    © 2026 Rayyan Umair. All rights reserved.
-->

# ADR 0010: The console's design system

Status: accepted · December 2026

**Context.** The 0.2 dashboard was dark, gold and decorative. It demonstrated well but did not read
as a tool a security team would run all day: a ring gauge, glow, upper-case micro-labels, and colour
doing the work that shape and words should.

**Decision.**

1. **Type.** IBM Plex Sans for text and Plex Mono for identifiers, hashes and paths, bundled as
   woff2 (latin, five weights, about 100 KB) under the SIL Open Font License. The Content Security
   Policy already forbids remote fonts; bundling keeps the console fully offline.
2. **Colour.** A neutral slate scale and one blue accent. Status colours (critical, high, medium,
   low, ok) appear only where they mean status, and always with a shape and a word. Categorical
   colours (intent) come from a palette run through a colour-vision validator in both themes; twelve
   intent classes fold into seven categories so the palette never needs an eighth hue. Magnitudes
   (event counts) use a single-hue sequential ramp.
3. **Structure.** Masthead, rail, page header, content, status bar: the layout of operations
   consoles. Numbers sit in summary bars, not scattered tiles. Findings are investigated in a split
   workspace with deep links, not in a drawer over a list.
4. **Charts.** Solid hairline grids, thin marks, one crosshair per chart that reads every series,
   and a Chart / Table switch on every chart panel so no number is reachable only by hovering.
5. **Light and dark** follow the operating system; dark values are chosen and validated for the
   dark surface, not inverted.

**Consequences.** The binary grows by about 100 KB of fonts. Severity glyphs and labels make some
rows slightly wider. Every new chart must use the categorical, sequential or status sets as above.
