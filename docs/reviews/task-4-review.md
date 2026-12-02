# Task 4 review (d174064..dbafad3)

### Spec Compliance
- ✅ Spec compliant. Check order in src/verifier.js:334-376 matches the brief exactly (headers, decode, digest, verifyRequest by keyid, keyid===agent_key, verifyMandate, revoked, time, nonce, content-digest, evaluate, counters). Controller rulings honored: created/expires/nonce/keyid required (verifier.js:359-360), recipient/cap constraints send-only (policy.js:274-291), time_window all actions, revocation writes a receipt (verifier.js:387-390).
- ⚠️ `subject` in check() opts is ignored (recipient is used); brief lists it as optional. Revocation is per-service (each service holds its own in-memory set); later tasks must POST /writ/revoke to both.

### Focus-area findings (attacker ALLOW without user-signed mandate naming the agent key)
No path to ALLOW found. Checked:
- Key used for request signature: `keyids[0][1]` from the signed signature-input text (verifier.js:343-348). It is compared to `mandate.agent_key` at :351 using `v.params.keyid`. Duplicate params and multiple keyid matches are rejected (:345), so the verification key and the compared keyid cannot diverge. A `;keyid=` smuggled inside a nonce string either trips the duplicate-name check or fails publicFromRaw, so it fails closed. Non-canonical base64url keyids differ as strings from agent_key and are denied.
- Header mandate is the covered one: digest is computed from the decoded header mandate (:338), compared to the header at :339, and `writ-mandate-digest` is a covered component (sig.js COVERED), so verifyMandate at :352 judges the exact mandate the agent signed over. The mandate is validated with the trusted user key and issuer_key equality (mandate.js verifyMandate).
- Target URI is `location + req.url` with location taken from server.address() (:414), never from Host. Cross-service replay therefore fails the signature.
- Unauthenticated endpoints: only GET /writ/receipts (read-only, per brief) and POST /writ/revoke (user-signed). Nothing else skips check(). Route 400 and 404 paths return before check() but never reach respond().
- Counters: check() is fully synchronous (evaluate, then increment, then receipt, no awaits), so there is no check/increment race in-process. Counters are incremented only on allowed sends, before respond(). A throw in respond() or appendReceipt gives 500 with the counter consumed and fails closed.
- Nonce burning: the nonce is added only after the signature, agent-key, mandate, revocation and time checks pass, so an attacker without the agent key cannot burn nonces. Residual case (Minor-2) below.
- Private keys: see Important-2.

### Strengths
- Fail-closed throughout (missing params, malformed headers, unknown keyid), with a dedicated test for each param case.
- Single `decide` choke point guarantees a receipt on every decision.
- Location pinned server-side; mandate/signature ordering is tight and tested, including forged-mandate, digest-mismatch, wrong-key and revoke flows.
- Canonical demo mandate test exercises the policy fix end to end (12 lists, capped sends).

### Issues

#### Critical
none

#### Important
1. services/email.js:246-247 with src/policy.js:5-8 (`domainOf`): `recipient_domain` bypass. `to` only has to be a string, and the domain is whatever follows the last `@`. I ran `evaluate` with `to: "evil@evil.io, a@acme-customer.com"` and with `"a@acme-customer.com;evil@evil.io>@acme-customer.com"`, and both returned allow:true. Any real mailer would deliver to evil.io, which defeats the headline constraint (the subtle-injection demo). Fix: in the email route (or domainOf), require a single plain address, e.g. `/^[^@\s,;<>"()]+@[^@\s,;<>"()]+$/`, else 400 or deny; add a test with a multi-address `to`.
2. src/verifier.js:399, 414-415: violates the global constraint "services load only public keys of user and their own service private key". serve() reads the whole keys.json (user, agent and both services' private PEMs) and keeps the parsed `keys` object alive in the request-handler closure for the server's lifetime. Only `keys.user.pub`, `keys[type].priv` and `keys[type].pub` are used. Minimum fix: `const { user, [type]: own } = JSON.parse(...)`, build the private KeyObject once, and retain nothing else. The brief's single-file format means the file is still read; if the constraint is meant literally, have scripts/keys.js also write split files (e.g. per-service private + shared public).

#### Minor
1. scripts/keys.js:11 writes private keys with default mode (0644) and silently overwrites existing keys (which invalidates existing receipt chains and mandates). Use `{ mode: 0o600 }` and refuse to overwrite without a flag.
2. src/verifier.js:365-366: the nonce is recorded before the content-digest check (brief-mandated order). An on-path attacker who captures a valid request can resend it with an altered body, get 401 content-digest mismatch, and have burned the nonce so the original is rejected. Swapping the two lines is strictly safer. The nonce set is also never pruned (grows with authenticated requests only).
3. Unauthenticated garbage appends a receipt each (spec-mandated), and appendReceipt rewrites the entire file each time, so a flood costs O(n^2) disk I/O and is unbounded. Replayed valid revoke bodies also append a receipt each time. There is no body-size cap or timeout in serve() (:405-409). Acceptable for a demo; note it.
4. Nonces, revocations and counters are in memory, so a restart un-revokes mandates and resets caps. It is flagged by a shortcut comment (:317), but revocation loss is the security-relevant part.
5. test/verifier.test.js:670: the receipts test depends on earlier tests having run (shared state, order-coupled). There are no tests for an expired mandate or for the nonce-burn behaviour.
6. A 500 from an unexpected throw (e.g. appendReceipt I/O) leaves no receipt. Fail-closed, but the decision is unrecorded.

### Assessment

**Task quality:** Needs fixes (two small Important items; no Critical)

**Reasoning:** The verifier pipeline is sound and correctly ordered; I found no way to get an allow without a user-signed mandate naming the signing agent key. The recipient-parsing hole (multi-address `to`) and the services holding all private keys are cheap to fix and should be fixed before the demo.
