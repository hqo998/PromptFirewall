---
name: Prompt Firewall
description: Calm, hairline-divided dark operator console with sharp semantic signals for real-time LLM prompt inspection.
colors:
  signal-cobalt: "#3b82f6"
  signal-cobalt-text: "#93c5fd"
  signal-cobalt-tint: "rgba(59, 130, 246, 0.12)"
  signal-cobalt-border: "rgba(59, 130, 246, 0.32)"
  obsidian-canvas: "#0b0e14"
  slate-surface: "#111620"
  slate-elevated: "#161c28"
  slate-hover: "#1b2232"
  recessed-well: "#0d1119"
  hairline-border: "#202836"
  hairline-strong: "#313d52"
  frost-ink: "#eef2f7"
  mist-ink: "#98a4b8"
  ash-ink: "#7e8ba1"
  emerald-pass: "#34d399"
  emerald-pass-tint: "rgba(52, 211, 153, 0.1)"
  amber-warn: "#fbbf24"
  amber-warn-tint: "rgba(251, 191, 36, 0.1)"
  rose-block: "#fb7185"
  rose-block-tint: "rgba(251, 113, 133, 0.1)"
typography:
  headline:
    fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "1.65rem"
    fontWeight: 600
    lineHeight: 1.15
    letterSpacing: "-0.025em"
  title:
    fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
    fontSize: "0.95rem"
    fontWeight: 600
    lineHeight: 1.5
    letterSpacing: "-0.015em"
  body:
    fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.5
    letterSpacing: "0.02em"
  mono:
    fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.79rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
rounded:
  sm: "4px"
  md: "6px"
  lg: "8px"
spacing:
  xs: "0.35rem"
  sm: "0.65rem"
  md: "1rem"
  lg: "1.25rem"
  xl: "1.5rem"
components:
  button-primary:
    backgroundColor: "{colors.signal-cobalt}"
    textColor: "#ffffff"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "0.42rem 0.8rem"
  button-primary-hover:
    backgroundColor: "#2563eb"
  button-secondary:
    backgroundColor: "{colors.slate-elevated}"
    textColor: "{colors.frost-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "0.42rem 0.8rem"
  button-secondary-hover:
    backgroundColor: "{colors.slate-hover}"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.mist-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "0.42rem 0.8rem"
  input-field:
    backgroundColor: "{colors.recessed-well}"
    textColor: "{colors.frost-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "0.38rem 0.65rem"
  surface-panel:
    backgroundColor: "{colors.slate-surface}"
    textColor: "{colors.frost-ink}"
    rounded: "{rounded.lg}"
    padding: "1.15rem 1.25rem"
  tag-pass:
    backgroundColor: "{colors.emerald-pass-tint}"
    textColor: "{colors.emerald-pass}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "0.12rem 0.45rem"
  tag-block:
    backgroundColor: "{colors.rose-block-tint}"
    textColor: "{colors.rose-block}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "0.12rem 0.45rem"
---

# Design System: Prompt Firewall

## Overview

**Creative North Star: "The Control Tower"**

Prompt Firewall is built for calm situational awareness during sustained engineering and security operations. The interface stays quiet across neutral dark surfaces so that verdicts, risk spikes, and flagged prompts register immediately without competing with decorative chrome.

Visual hierarchy relies on crisp 1px hairline divisions, tabular numeric alignment, and a single interactive accent rather than glowing shadows, gradient fills, or multi-hue badge clutter. Every surface is flat by default and disappears into the inspection task.

**Brand Mark:** A 3-pass lamellar gate icon (`BrandMark` & `/favicon.svg`) featuring two Frost Ink outer vanes (`#eef2f7`) flanking an offset Signal Cobalt threshold vane (`#3b82f6`) with `1.85px`/`2.1px` rounded strokes, encoding normalizer, regex, and vector inspection stages without cybersecurity clichés.

**Key Characteristics:**
- Neutral obsidian-slate surfaces (`#0b0e14` to `#161c28`) bounded by quiet 1px hairlines (`#202836`)
- Signal Cobalt (`#3b82f6`) reserved strictly for primary actions, active navigation, and focus states
- Semantic pass, warn, and block hues (`#34d399`, `#fbbf24`, `#fb7185`) applied only to traffic verdicts, risk thresholds, and triage outcomes
- Dense, scannable tabular telemetry paired with progressive disclosure in a native modal slide-over drawer

## Colors

The palette pairs restrained obsidian-slate neutrals with a single interactive accent and three semantic traffic states.

### Primary
- **Signal Cobalt** (`#3b82f6`): Primary call-to-action buttons, active navigation tab underline, and native form `accent-color` for sliders and checkboxes.
- **Cobalt Ice** (`#93c5fd`): Text and `:focus-visible` outlines paired with translucent cobalt fills (`rgba(59, 130, 246, 0.12)`) and borders (`rgba(59, 130, 246, 0.32)`) on active filter toggles and info alerts.

### Neutral
- **Obsidian Canvas** (`#0b0e14`): Root viewport background, sticky header bar, and inspector drawer header.
- **Slate Surface** (`#111620`): Primary container surface for the KPI strip, category panels, tables, and the inspector drawer body.
- **Slate Elevated** (`#161c28`): Secondary buttons, segmented-control active pills, and neutral count tags.
- **Slate Hover** (`#1b2232`): Interactive row and secondary button hover surface.
- **Recessed Well** (`#0d1119`): Form inputs, search fields, table header rows, collapsible filter strips, and monospace code blocks.
- **Hairline Border** (`#202836`): Primary 1px divider between KPI cells, pipeline stages, table rows, and container edges.
- **Hairline Strong** (`#313d52`): Hover-state border emphasis on inputs and secondary buttons, plus scrollbar thumbs.
- **Frost Ink** (`#eef2f7`): Primary headings, KPI values, active tab labels, and prompt text.
- **Mist Ink** (`#98a4b8`): Table cell data, inactive tab labels, form labels, and secondary descriptions.
- **Ash Ink** (`#7e8ba1`): Column headers, timestamps, counts, placeholders, and passive metadata.

### Semantic Traffic States
- **Emerald Pass** (`#34d399` over `rgba(52, 211, 153, 0.1)`): `PASSED` verdicts, `Normal` session badges, live SSE connection dot, benign anchors, and false-positive resolution actions.
- **Amber Warn** (`#fbbf24` over `rgba(251, 191, 36, 0.1)`): `REDACTED` verdicts, `Probing` session states, pending review queue counts, length-limit warnings, obfuscation flags, and muted rule chips.
- **Rose Block** (`#fb7185` over `rgba(251, 113, 133, 0.1)`): `BLOCKED` verdicts, `Escalated` session states, high-risk scores, matched rule IDs, category hit meters, and threat confirmation actions.

### Named Rules
**The Quiet Chrome Rule.** Never use semantic traffic colors (pass, warn, block) or glowing box-shadows as decoration on neutral navigation, headings, or healthy baseline labels.
**The Single Accent Rule.** Reserve Signal Cobalt (`#3b82f6`) for interactive controls, active view indicators, and keyboard focus; never stack indigo, cyan, and purple accents together.

## Typography

**Display / Numeric Font:** `JetBrains Mono` (with `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace` fallback)
**Body / UI Font:** `Inter` (with `-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif` fallback)

**Character:** Clean geometric sans-serif prose paired with crisp monospace telemetry so timestamps, risk scores, rule identifiers, and prompt payloads align vertically without visual jitter.

### Hierarchy
- **Headline / KPI Metric** (600, `1.65rem`, line-height `1.15`, tracking `-0.025em`, `JetBrains Mono`): Top-level numerical readouts in the 4-column KPI strip.
- **Title** (600, `0.88rem`–`0.95rem`, line-height `1.5`, tracking `-0.015em`): Brand wordmark (`0.95rem`) and panel headings (`0.88rem`).
- **Body** (400, `0.875rem` / `14px` root, `0.83rem` in dense data tables, line-height `1.5`): Standard UI copy, table cells, and drawer descriptions.
- **Label** (500–600, `0.73rem`–`0.8rem`, line-height `1.5`): KPI labels, table column headers (`0.73rem`, tracking `0.02em`), form labels, and compact controls.
- **Mono Data** (400–500, `0.76rem`–`0.79rem`, line-height `1.5`, `JetBrains Mono`): Prompt previews, code blocks, timestamps, and rule IDs.

### Named Rules
**The Tabular Numerals Rule.** Every numerical column, KPI value, character count, and slider multiplier must render with `font-variant-numeric: tabular-nums` so live SSE updates never shift adjacent columns.

## Layout

Content lives inside a centered `1440px` maximum-width viewport (`1.5rem` outer padding on desktop, `1rem` below `720px`) anchored by a sticky `52px` top navigation bar. Sections stack vertically with a consistent `1.25rem` gap (`1rem` within tightly coupled forms or traces).

Multi-metric summaries (the 4-column KPI strip and 4-column Playground pipeline trace) share a single outer container divided internally by 1px hairlines rather than floating as separate cards. Secondary panels (`Threat Categories` and `Traffic Timeline`) sit in a balanced 2-column grid (`1.25rem` gap), while the Profile Editor (`ProfileManager`) and Runtime Configuration (`SettingsPanel`) use an asymmetric `1.2fr 1fr` split (`.profile-editor-grid`).

At `1024px` and below, 4-column strips collapse to `2×2` grids and 2-column panels stack to a single column. At `900px` and below, the top navigation wraps the tab strip onto a scrollable second row; at `768px` and below, all multi-column grids collapse to single-column stacks.

## Elevation & Depth

This system uses **flat tonal layering** with zero box-shadows on resting panels, cards, or buttons. Depth between canvas (`#0b0e14`), surface (`#111620`), and elevated controls (`#161c28`) comes strictly from surface step contrast and 1px hairline borders (`#202836`).

### Shadow Vocabulary
- **Drawer Overlay** (`box-shadow: -12px 0 32px rgba(0, 0, 0, 0.55)`): Applied exclusively to the modal slide-over inspector `<dialog>` above a dimmed `rgba(5, 8, 13, 0.72)` backdrop.

### Named Rules
**The Flat-By-Default Rule.** Surfaces and controls carry zero resting shadows and zero `backdrop-filter` blur; only the top-layer inspector drawer casts a directional shadow.

## Shapes

Containers and controls follow a tight, utilitarian radius scale with `1px solid` borders (`#202836`) and no rounded pill overload:
- **Subtle Surface Radius** (`8px`): Outer panels, data table containers, KPI strip, and pipeline trace grid.
- **Control Radius** (`6px`): Buttons, inputs, selects, segmented control groups, code blocks, and alert bars.
- **Tag Radius** (`4px`): Verdict tags, status indicators, and inner segmented buttons.

## Components

Controls are compact, hairline-framed, and consistent across every view, relying on native HTML semantics (`<dialog>`, `<th scope="col" aria-sort>`, `accent-color` ranges/checkboxes) over custom-painted widgets.

### Buttons
- **Shape:** Slightly rounded rectangular controls (`6px` radius).
- **Primary:** Solid Cobalt (`#2563eb`) with crisp white text (WCAG AA ~5.17:1 contrast) and `0.42rem 0.8rem` padding; darkens to `#1d4ed8` on hover.
- **Secondary / Ghost:** Slate Elevated (`#161c28`) with a 1px hairline border (`#202836`) brightening to `#313d52` on hover; Ghost buttons stay transparent until hovered (`#1b2232`).
- **Semantic Actions:** Pass (`#34d399`) and Danger (`#fb7185`) actions use translucent tinted fills (`0.1` opacity) and matching borders rather than solid neon blocks; compact table/toolbar actions scale down to `0.25rem 0.55rem` padding.
- **Focus:** `2px solid` Cobalt Ice (`#93c5fd`) outline with `2px` offset on `:focus-visible`.

### Segmented Controls & Filter Toggles
- **Segmented Group:** Recessed Well (`#0d1119`) track with 1px hairline border and `2px` inner padding; the active segment shifts to Slate Elevated (`#161c28`) with Frost Ink (`#eef2f7`) text.
- **Filter Toggle:** Matches input height (`6px` radius); switches to translucent Signal Cobalt (or Amber Warn when flagging) with `aria-pressed` / `aria-expanded` state.

### Inputs / Fields
- **Style:** Recessed Well (`#0d1119`) background, 1px hairline border (`#202836`), `6px` radius, `0.38rem 0.65rem` padding.
- **Focus:** Border shifts cleanly to Signal Cobalt (`#3b82f6`) without outer glow halos.
- **Native Ranges & Checkboxes:** Inherit root `accent-color: #3b82f6` under `color-scheme: dark`.

### Navigation
- **Top Bar:** Sticky `52px` header on Obsidian Canvas (`#0b0e14`) with a 1px bottom border; 8 primary tabs (`Dashboard`, `Review Queue`, `Sessions`, `Playground`, `Risk Profiles`, `Topics`, `Vector Corpus`, `Settings`) sit flush with a `2px` Signal Cobalt bottom indicator on the active route and a compact numeric badge on Review Queue only when pending items exceed zero.

### Tables & Inspector Drawer
- **Sortable Tables:** Full-width `<tbody>` rows on Slate Surface (`#111620`) with Recessed Well (`#0d1119`) headers; sortable headers render full-cell `<button>` elements inside `<th scope="col" aria-sort>`, and data rows are directly clickable (`#1b2232` hover) to open the inspector (`EventLogTable` includes a sortable/filterable `Type` column for `prompt_category`, and `SessionsPanel` expands rows inline to inspect linked turn history).
- **Inspector Drawer:** Native modal `<dialog>` (`660px` width, `100dvh` height) anchored to the right edge with `0.18s cubic-bezier(0.16, 1, 0.3, 1)` slide-in (`animation: none` under `prefers-reduced-motion: reduce`), collapsing duplicate raw/normalized prompt diffs when unchanged.

## Do's and Don'ts

### Do:
- **Do** separate grouped metrics or pipeline stages with internal `1px solid` hairlines (`#202836`) inside one container instead of wrapping every metric in a separate shadowed card.
- **Do** apply `tabular-nums` to all numeric KPIs, timestamps, risk scores, character counts, and multipliers.
- **Do** use native `<dialog>` for modal drawers and semantic `<th scope="col" aria-sort><button>` for sortable columns.
- **Do** hide zero-hit categories and empty vector cards by default so only active signals occupy operator attention.

### Don't:
- **Don't** add thick `border-left` / `border-right` side-tab accent stripes (`> 1px`) to cards, alerts, or code snippets.
- **Don't** use gradient fills, neon `box-shadow` halos, or `backdrop-filter` blur on buttons, status dots, or overlays.
- **Don't** stack redundant status badges (`Real-time`, `Nominal`, `Fast`, `SOC Console`) or numbered `Section 1/2/3` scaffolding onto headings.
- **Don't** block operator workflows with `window.alert()` / `window.confirm()` dialogs or unnecessary modals when an inline toggle or confirmation suffices.
