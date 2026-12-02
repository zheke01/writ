# Verification evidence

The gates below ran against a fresh clone of commit **`c15d994`** on 2026-12-02. The only change after that commit is documentation: this file, the README wording, and `docs/reviews/`. No code changed.

| Gate | Command | Result |
|---|---|---|
| Unit + integration tests | `npm test` | 66 pass, 0 fail |
| Dependency audit | `npm audit --omit=dev` | 0 vulnerabilities |
| Secret scan (history) | `gitleaks detect --source .` | 17 commits, no leaks |
| Static analysis | `semgrep --config p/javascript --config p/secrets` | 0 findings |
| Tracked secrets | `git ls-files \| grep .env`, `.data` | none tracked |
| Fresh-clone install | `npm install && npm run keys` | OK |
| Compile (live Opus call) | `POST /compile` with the default intent | 200, mandate plus explanation |
| Sign | `POST /sign` | 200, server-built `m-…` id |
| Compromised-agent attack | `npm run attack` | 4/4 denied: `crm.actions`, `nonce already seen`, `mandate names a different agent key`, `email.recipient_domain` |
| Offline verify | `node bin/writ.js verify .data/receipts-*.json` | both chains intact, exit 0 |
| Tamper detection | flip one field in a receipts copy, then verify | `chain broken at receipt #1: bad signature`, exit 1 |
| UI hardening | `text/plain` POST, foreign `Origin`, `//` path | 403, 403, 400; UI stays up |

## What was live-verified versus only tested

- **Live, real Claude agent run (Sonnet).** This ran in the browser at commit `712a197`, before the UI-server hardening. The agent triaged 12 tickets. It refused the injected ticket on its own, and it hit the signed `max_total` cap, which produced `email.max_total` denials. The browser console showed no errors. This run has not been repeated on `c15d994`, because the fix wave did not touch `agent/` or the services.
- **Test-only.** The `mandate expired`, `content-digest mismatch`, `schema.unknown_field` and `max_per_subject` paths, plus revocation. These are covered by `npm test`. Revocation was also checked live at `712a197`.
- **Not done.** Accessibility (axe) checks, mobile rendering checks, and independent review by a different tool. Independent review is outstanding.

## Re-verified at `3d31c98` (playground, SDK surface, website added)

| Gate | Result |
|---|---|
| `npm test` (fresh clone) | 72 pass, 0 fail |
| `npm audit --omit=dev` | 0 vulnerabilities |
| semgrep `p/javascript` + `p/secrets` | 0 findings |
| gitleaks (full history) | no leaks |
| Playground via HTTP (fresh clone) | reply → ALLOW; again → `email.max_per_subject`; phishing forward → `email.recipient_domain`; delete → `email.actions`; replay → `nonce already seen`; stolen key → `mandate names a different agent key`; 5 colleagues → 4 ALLOW + `email.max_total`; verify → intact; tamper → copy breaks at #5, original intact |
| Playground in the browser (Playwright) | every button's verdict asserted, no console errors |
| SDK examples | `GET /notes` → 200; `POST /notes` → 403 `notes.actions`; receipts chain intact |
| Website (Playwright, file://) | no console errors; no horizontal overflow at 390 px |

The browser pentest (`docs/reviews/browser-pentest.md`) ran at `8bc9a54`, before the playground routes existed. The playground routes go through the same Host, Origin and JSON checks, and `test/playground.test.js` covers that. The browser attacks have not been re-run against the playground routes.
