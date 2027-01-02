# DevTool CLI & Desktop Accessibility Design Guide (Workspace-Scoped Reference)

Instructional-only design standards synthesized for ULVO and UTAVO desktop and CLI surfaces.
Zero executable scripts; compatible with Gemini Web workspace-scoped design workflows alongside
`user:frontend-and-design-engineering` and `user:workctl-native-desktop-design`.

## 1. Desktop UI & Accessibility Checklist
- **Themes**: Quiet Graphite dark (`#0d1117` / `#151b23` / `#1c2430`) and Clean Slate light (`#f5f7fb` / `#ffffff` / `#eef2f7`).
- **Distinct Product Accents**: ULVO Cobalt Steel (`#3b82f6` / `#2563eb`), UTAVO Verification Violet (`#8b5cf6` / `#6d28d9`).
- **Keyboard Focus**: Visible `2px solid var(--accent)` `:focus-visible` outline on all interactive elements; `aria-current="page"` on active navigation tabs.
- **Anti-Slop**: Zero neon glow shadows; structured `.eng-empty-state` callouts instead of raw `[]`; raw JSON tucked inside `<details class="eng-disclosure">`.
- **Verdict Integrity (UTAVO)**: Never collapse the 8 distinct verdict states (`passed`, `failed`, `inconclusive`, `no_tests`, `blocked`, `cancelled`, `timeout`, `unsupported`).

## 2. CLI Presentation Standards (OpenClaw / Gum Inspired)
- **Human-Readable Default**: Compact section headers, aligned key-value pairs, concise next-step hints, ASCII-safe fallback for legacy Windows code pages.
- **Machine-Readable Purity**: `--json` responses MUST emit strictly valid UTF-8 JSON with zero ANSI escape sequences and zero decorative headers.
- **Environment Contracts**: Respect `NO_COLOR=1`, narrow terminals (`COLUMNS=60`), redirected pipes, and non-interactive execution across PowerShell 5.1, PowerShell 7, `cmd.exe`, and Linux shells.

## 3. Upstream Attributions & Licenses
- Anthropic `frontend-design` (`anthropics/skills`, commit `719bc4d77075`, Apache-2.0)
- `vercel-labs/agent-skills` (`web-design-guidelines`, commit `18e8440f8e9e`, MIT)
- `pbakaus/impeccable` (commit `a4c486206b5f`, Apache-2.0)
- `radix-ui/primitives` (commit `c86dc05ec93f`, MIT)
- `openclaw/openclaw` (commit `dea47ef80507`, MIT)
- `charmbracelet/gum` (commit `6f10b879e7bc`, MIT)
