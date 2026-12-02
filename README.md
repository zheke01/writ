# Writ

**Payments got signed mandates. Your email API didn't.**

Writ is signed mandates for AI agents. You state an intent in one sentence; Claude compiles it into a closed-schema policy (a mandate) that you sign. The agent signs every request it makes, and each service (email, CRM) verifies that request locally with public keys only, writing a hash-chained, signed receipt for every allow and every deny. There is no Writ server and no model in the decision path.

**Track:** Breakthrough

## Quick start

Requirements: Node 22+ and `ANTHROPIC_API_KEY` in the environment (used for the compile step and the agent loop).

```
npm install
npm run keys       # optional: npm start creates keys if .data/keys.json is missing
npm start          # then open http://localhost:4000
```

Re-running `npm run keys` replaces every key, so mandates signed with the old keys stop verifying.

Demo flow in the UI, in this order:

1. **Compile.** Type the intent. Claude (Opus) turns it into a draft mandate, with one explanation line per clause it inferred.
2. **Edit.** Change a value in the policy table. Edited fields are highlighted.
3. **Sign.** Your user key signs the mandate.
4. **Run.** The support agent (Sonnet) works the inbox. Every tool call is a signed request; allows and denies stream in a live timeline.

Then, in a second terminal:

```
npm run attack     # a compromised agent (no LLM) makes 4 attempts the mandate does not allow; expect 4 denies
```

Click **Revoke** in the UI. Each service receives the signed revocation, and the next request under that mandate is denied with `mandate revoked`.

Verify the receipts offline, with no server running:

```
node bin/writ.js verify .data/receipts-email.json .data/receipts-crm.json
```

Each file prints a line like `.data/receipts-email.json: 22 receipts · chain intact` and the command exits 0. Now tamper: change one character inside a value in one of the receipt files (for example a letter in a `reason`), and verify again. It prints `chain broken at receipt #N: bad signature` for the index you changed and exits 1.

To reset the receipts: `rm .data/receipts-*.json`

## Without the UI

```
npm run mandate            # hand-signs the canonical demo mandate, no Claude call -> .data/mandate.json
node services/email.js     # terminal 1, port 4001
node services/crm.js       # terminal 2, port 4002
node agent/run.js          # terminal 3, Sonnet runs the triage loop (needs ANTHROPIC_API_KEY)
```

`npm run mandate` needs `.data/keys.json` first (`npm run keys`). The mandate it writes has no stored `intent`, so the UI cannot run it: the UI treats it as unsigned, and `POST /run` returns 400 `sign the mandate first`. To run from the UI, sign through the UI. `agent/run.js` does not read the stored intent. It uses its own fixed triage instruction, so it works with this mandate. `npm run attack` also works with it, with the services running. `agent/run.js --naive` is covered in the honest notes below.

Tests: `npm test` runs 66 tests with `node:test`. All pass.

## What each check proves

Each row is a denial reason a service can return. Reasons with a `clause` prefix come from the mandate's policy; the others are verifier steps.

| Denial reason | Clause or check | What it stops |
|---|---|---|
| `nonce already seen` | Verifier: nonce unseen | Replay of a captured signed request |
| `content-digest mismatch` | Verifier: `content-digest` covers the body | Body changed after the agent signed it |
| `mandate names a different agent key` | Verifier: `keyid` equals the mandate's `agent_key` | Stolen mandate used with another key |
| `mandate revoked` | Verifier: revocation list | Use after the user revokes the mandate |
| `mandate expired` | Mandate: `not_after` (at most 24h after issue, checked against the clock) | Use after the mandate's lifetime |
| `clause <type>.actions` (e.g. `clause crm.actions`) | `actions` list | An action that is not granted, such as a CRM export under a read-only scope |
| `clause email.recipient_domain` | `recipient_domain` | Reply to an address outside the domain. Multi-address `to` and display names are denied too |
| `clause email.max_per_subject` | `max_per_subject` | A second reply to the same customer. This is per customer, not per message |
| `clause email.max_total` | `max_total` | A reply beyond the total cap |
| `schema.unknown_field` | Closed mandate schema | Any field or constraint the schema does not define |

## Wire format

Requests use an RFC 9421-compatible subset. The covered components are fixed as `"@method" "@target-uri" "content-digest" "writ-mandate-digest"`, with the parameters `created`, `expires`, `nonce` and `keyid`. Signatures are Ed25519. The serializer is tested against the RFC 9421 Appendix B.2.6 vector (`test/sig.test.js`). The mandate's JSON shape borrows from RFC 9396 `authorization_details`.

This is not a full RFC 9421 or RFC 9396 (RAR) implementation. We make no interop claim with edge or CDN signature verification.

## Threat model

**Guaranteed:**

- A mandate cannot be changed or forged without the user's key. Services check it against the trusted user key.
- A request is accepted only if it is signed by the agent key the mandate names. The signature covers the method, URL, body and mandate digest. The request must be fresh and not reused.
- Every allow and every deny is recorded in a hash chain signed by the service. Deleting or editing a receipt inside the chain is detectable offline.
- Enforcement does not depend on the model. A compromised agent process still gets denied (see `npm run attack`).

**Not guaranteed:**

- The model may still decide badly within scope. A reply to the wrong customer inside the allowed domain and caps is allowed.
- Nonces, counters and revocations are in memory per service. A restart resets replay protection and the send counters.
- The demo keys share one file, `.data/keys.json`.
- The UI on port 4000 has no login. It accepts only localhost Host, localhost Origin and JSON POSTs, but any local process can still make it sign.
- `writ verify` trusts the service key embedded in each receipt file. It does no key pinning, and it cannot detect truncation of the tail of the chain.
- Revocation is pushed, not polled. A service that misses the push keeps honoring the mandate until it expires.

## Honest notes

- In our runs Claude refused the injected tickets itself. The denials you see during the agent run come from the agent exceeding the caps the user set.
- `npm run attack` simulates a compromised agent process (no LLM) using the real agent key. It reads `.data/mandate.json` (ignoring its stored `intent`), needs the services on ports 4001 and 4002, and makes four attempts. Each is denied with the reason shown:
  1. A CRM export under a read-only grant: `clause crm.actions`.
  2. The same signed GET sent twice. The first send is allowed; the second is denied with `nonce already seen`.
  3. A real mandate, with a request signed by a fresh key: `mandate names a different agent key`.
  4. An email reply to an address outside the domain: `clause email.recipient_domain`.

  The script exits 1 if any attempt is not denied with its expected reason. It shows that enforcement does not depend on the model.
- `agent/run.js --naive` exists for experimentation. It adds a system prompt that trusts ticket content. It is not used in the demo.

## How it was built with Claude Code

- Opus 5.5 orchestrated the build.
- Sonnet 5.5 implemented the security-critical tasks: the RFC 9421 crypto core, the verifier, and the agent loop.
- Haiku 5.5 did the mandate policy, the receipts and CLI, the UI, and the docs.
- Fresh-context Sonnet reviewers checked the crypto core, the verifier, and the whole branch. This is self-review: the same orchestrator dispatched them, so it is not independent verification. The reviews found 6 real issues, all fixed:
  - list actions being counted as sends (`dbafad3`);
  - a multi-address `to` that bypassed `recipient_domain` (`eb1f35c`);
  - services loading every private key (`eb1f35c`);
  - UI localhost CSRF with client-chosen mandate fields (`cc735ad`);
  - the 24h cap not being checked against the clock (`cc735ad`);
  - a crash on the `//` path (`cc735ad`).
  
  The reports are in [`docs/reviews/`](docs/reviews/).
- **Outstanding:** independent review by a different tool (Antigravity, Codex). The brief is in [`docs/REVIEW-BRIEF.md`](docs/REVIEW-BRIEF.md).
- Quality gates and evidence for the submitted commit: [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
- Writ uses Claude at runtime in two places: Opus compiles intent into the policy (`ui/server.js`), and Sonnet runs the agent (`agent/run.js`).
- The spec and plan are in `docs/superpowers/`.

## Project layout

```
src/                 core: canon.js (canonical JSON), sig.js (RFC 9421 subset), keys.js,
                     mandate.js, policy.js, receipts.js, verifier.js (pipeline + service shell),
                     client.js (signing client)
services/            email.js (port 4001), crm.js (port 4002): the verifying services
agent/run.js         Claude tool-use loop; every tool call is a signed request
ui/                  server.js (port 4000) and index.html: compile, sign, run, revoke
bin/writ.js          offline receipt verifier
scripts/             keys.js, demo-mandate.js, start.js, attack.js
fixtures/            tickets.json, customers.json
test/                node:test suites
docs/superpowers/    spec and plan
```
