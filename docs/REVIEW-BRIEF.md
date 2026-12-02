# Independent review brief — Writ

For an external reviewer (Antigravity, Codex). Review `main` as-is; do not rely on the authors' summaries.

## What it claims

A user signs a closed-schema mandate (Ed25519, canonical JSON). The agent signs every HTTP request (RFC 9421-compatible subset: `"@method" "@target-uri" "content-digest" "writ-mandate-digest"`, params `created`/`expires`/`nonce`/`keyid`). Each service verifies locally with public keys only, enforces the mandate, and appends a signed, hash-chained receipt for every allow and deny. `bin/writ.js verify` checks receipts offline.

## Where to look hardest

1. `src/verifier.js` — can any request get ALLOW without a user-signed mandate naming the signing agent key? Check order, nonce handling, expiry, digest binding.
2. `src/policy.js` — constraint semantics: `recipient_domain` (single address only), `max_total`, `max_per_subject` (send only), `time_window` (all actions).
3. `src/sig.js` — signature-base construction and Signature-Input parsing (tested against RFC 9421 B.2.6).
4. `ui/server.js` — holds the user private key; must only sign server-built mandates for localhost JSON requests.
5. `README.md` — flag any claim the code does not support.

## Already found and fixed (see `git log`)

- Multi-address `to` bypassing `recipient_domain`.
- Services loading every private key.
- List actions metered as sends.
- UI CSRF / client-chosen mandate fields; 24h cap not bound to clock; `//` path crashing the UI.

## Known, accepted limits

In-memory nonces/counters/revocations; demo keys in one file; `writ verify` does not pin the service key and cannot detect tail truncation; revocation is pushed, not polled.

## How to run

`npm install && npm run keys && npm test` (no API key needed for tests). Full flow: README Quick Start (needs `ANTHROPIC_API_KEY`).

Report: findings ranked Critical/Important/Minor with file:line and a concrete failure scenario.
