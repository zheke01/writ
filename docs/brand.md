# Writ brand

**Name:** Writ — a formal written order under seal. Lowercase wordmark: `writ`.
**Tagline:** Signed mandates for AI agents.
**Hero line:** Your agent can do anything you can. Writ proves what you allowed.
**Concept:** ink, paper, and a wax seal. The seal is the guard: a signed scope that a prompt cannot argue with.

## Palette

Use the light variant on dark surfaces and the dark variant on light surfaces. Contrast ratios are WCAG, computed against Ink `#0E1116` / Paper `#F5F0E6`.

| Token | Role | On dark | On light |
|---|---|---|---|
| `--ink` | Primary dark surface, body text on light | `#0E1116` | — |
| `--slate` | Raised dark surface (cards) | `#1A1F27` | — |
| `--paper` | Primary light surface, body text on dark | `#F5F0E6` (16.7:1) | — |
| `--mist` | Secondary text on dark | `#8B93A1` (6.1:1) | — |
| `--seal` | Brand accent, logo, DENY | `#E0533D` (4.9:1) | `#B8321F` (5.3:1) |
| `--verified` | ALLOW, intact chain | `#2FB37E` (7.1:1) | `#1E7A55` (4.7:1) |
| `--quill` | Links, primary actions | `#6E8BFF` (6.1:1) | `#3451D1` (5.7:1) |
| `--amber` | Human-edited values, REVOKE | `#F2B33D` (10.2:1) | use as background only |

Rules: the seal colour means "stopped by the signature". Never use it for decoration next to a DENY. Green only ever means a verified ALLOW or an intact chain.

## Type

- Display: a serif with ink character (Fraunces, fallback `Georgia, serif`). Headlines only.
- UI and body: `Inter, system-ui, sans-serif`.
- Code, clauses, hashes: `JetBrains Mono, ui-monospace, monospace`.

## Logo

A wax-seal disc in `--seal` with a lowercase `w` debossed in `--paper`. The last stroke of the `w` finishes as a check mark. Wordmark `writ` sits to the right in the display serif. Files: `site/assets/logo.svg` (mark plus wordmark), `site/assets/mark.svg` (disc only, favicon).
