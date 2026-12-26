# model-audit UI Design Contract

This dashboard follows the combined guidance of the installed skills:
`ui-ux-pro-max`, `design-system`, `ui-styling`, `taste-skill`, `taste-copywriting`,
`unslop`, `emil-design-eng`, `animate`, `animation-performance`, `fix-layout-shift`, and `break-ui`.

## Direction (`unslop`)

- **Product.** Local security and forensic audit dashboard for open-weight LLMs.
- **Character.** Exact, calm, diagnostic.
- **World.** Lab instrument and security terminal on a graphite desk.
- **Moments.** (1) The report verdict strip with policy violations, and (2) threshold comparison bars showing each metric against its policy limit.
- **Signature.** Hairline stage status dots and monospace `tabular-nums` threshold markers paired with copyable Merkle roots.

## Pattern & Layout (`ui-ux-pro-max` + `unslop`)

- App Shell: fixed 240px left sidebar (collapses cleanly on mobile) + fluid content area capped at 1440px.
- 4px spacing grid (`4, 8, 12, 16, 20, 24, 32`).
- Dense dashboard density (`8/10`): 32–36px nav rows, 20–24px card padding, 24–32px page edges.
- Five routes: `/` Overview, `/scan` New scan, `/runs/:jobId` Live run, `/reports/:name` Report, `/history` History (+ `/compare?a=..&b=..`).

## Color Tokens (Graphite dark ramp — `unslop` + `ui-ux-pro-max`)

Neutral surfaces carry zero hue tint so semantic pass/warn/fail colors read instantly without glow:

| Token | Value | Role |
| --- | --- | --- |
| `--bg` | `#0E0F11` | App canvas |
| `--surface` | `#151619` | Sidebar and raised cards |
| `--surface-2` | `#1C1E22` | Active nav row, table header, hover surface |
| `--surface-3` | `#24272C` | Recessed inputs and bar tracks |
| `--border` | `rgba(244, 245, 247, 0.08)` | Quiet 1px hairlines |
| `--border-strong` | `rgba(244, 245, 247, 0.14)` | Focused/active borders |
| `--text` | `#F4F5F7` | Primary text |
| `--text-secondary` | `#A6ABB4` | Secondary text, labels |
| `--text-muted` | `#6F7580` | Muted metadata, units, placeholders |
| `--primary-btn-bg` | `#F4F5F7` | Primary action button (off-white on dark) |
| `--primary-btn-fg` | `#0E0F11` | High-contrast dark ink on primary button |
| `--pass` | `#34B26C` | Toned-down emerald (pass / within limit) |
| `--warn` | `#D9A13B` | Toned-down amber (near limit / medium) |
| `--fail` | `#E05252` | Toned-down crimson (fail / critical / high) |
| `--info` | `#6B9BD2` | Subtle steel blue (running / info) |

No hue gradients, no gradient text, no glowing borders or colored shadows, no pulsing dots on static items.

## Typography (`ui-ux-pro-max` + `unslop`)

- UI family: `IBM Plex Sans` (fallback: system sans).
- Mono family: `JetBrains Mono` (fallback: ui-monospace) for Merkle roots, file paths, rule IDs, raw JSON, and numeric values.
- Weights: `400`, `500`, `600` only (no 700–900).
- Sentence case everywhere (no `UPPERCASE` tracked labels).
- `font-variant-numeric: tabular-nums` on every metric, count, and timestamp.
- Middle-truncate long paths and hashes where needed; never truncate numbers or dates.

## Copy (`taste-copywriting` + `unslop`)

- Plain B2 English, familiar verbs, 2–4 word buttons naming action + object (`Start scan`, `Download SARIF`, `Compare reports`, `Copy hash`).
- No exclamation marks, no trailing periods on short strings, no greetings, no hype words.
- Explain limits beside controls (e.g., Stage 3 and 4 load models onto the GPU and take about a minute).
- Reconcile filtered finding counts (`Showing X of Y findings`).

## Motion (`emil-design-eng` + `animate` + `animation-performance`)

- Strong ease-out curve: `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`.
- Explicit property transitions only (never `transition: all`).
- Button press: `transform: scale(0.97)` at `140ms var(--ease-out)`.
- UI transitions `150ms–220ms`; respect `@media (prefers-reduced-motion: reduce)` and `@media (hover: hover) and (pointer: fine)`.
- Reserve dimensions for async cards/rows to prevent layout shift (`fix-layout-shift`).
- Guard flex/grid children with `min-width: 0`, `flex-shrink: 0` on icons/badges, `overflow-wrap: anywhere` on long strings (`break-ui`).
