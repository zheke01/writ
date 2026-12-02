# Writ final whole-branch review (bc10ad3..HEAD)

Scope: ui/server.js, agent/run.js + src/client.js + services seam, JSON parsing on the network edge, README claims, spec coverage.
Not repeated: findings already in task-1-review.md and task-4-review.md (the multi-address `to` and own-key-only issues are confirmed fixed in eb1f35c: policy.js:150-167, verifier.js:101).
Method: read all code in range, `npm test` (57/57 pass), plus two throwaway probes (run from /tmp, never touched `.data/`, no Anthropic call). Results are quoted below as "confirmed".

## Critical

none

## Important

### I-1. `/sign` signs whatever mandate the HTTP caller supplies; no origin/host/content-type check, so a web page can mint and run a mandate (localhost CSRF + DNS rebinding)
- ui/server.js:140-147 (`sign`), 182-211 (handler), 69-77 (`readBody`), src/mandate.js:247-277 (`validateMandate`)
- `sign()` takes `body.mandate` verbatim. It only runs `validateMandate`, which checks the closed key set and the 24h span between two caller-supplied dates. It does not check `id`, `issuer_key`, `agent_key`, `issued_at` or `not_after` against server state. The server does own those fields in `buildMandate` (ui/server.js:55-65), but that is only on the `/compile` path. `/sign` does not re-apply it. Nothing ties the signed mandate to a mandate the server compiled.
- Nothing checks `Origin`, `Host` or `Content-Type`. `readBody` ignores Content-Type, so a cross-origin `fetch(..., {method:'POST', mode:'no-cors', headers:{'content-type':'text/plain'}, body: JSON.stringify(...)})` is a CORS "simple request" with no preflight.
- Confirmed: I started the UI server on a spare port and POSTed `text/plain` with an `Origin: http://evil.example` header. It returned 200 and wrote a signed mandate with `id: 5` (a number), `issuer_key: "x"`, `issued_at: 2099-...` and unconstrained `email.send`. A `Host: evil.example:4999` request to `GET /mandate` also returned 200 with the signed mandate (a DNS-rebinding read works, because there is no Host allowlist).
- Scenario (realistic for a localhost demo):
  1. The user has the demo running and visits any web page.
  2. The page blind-POSTs `/sign` with `{mandate:{... agent_key: <public, server's agent key>, issuer_key: <user pub>, constraints:{} , email send/list, crm export ...}, intent:"<attacker prompt>"}`.
  3. The page then POSTs `/run`.
  4. The server's own Sonnet agent now acts under a validly user-signed, unconstrained mandate with an attacker-chosen prompt. It spends the user's API credit and can send to any recipient and export the CRM. The services will ALLOW these, because the mandate really is signed by the user's key.
  5. A rebinding page can additionally read `/mandate` and obtain a transferable signed mandate. Rebinding also gives the attacker the user and agent public keys.
  6. Any page can POST `/revoke` as well, revoking the demo mandate on both services. That is an unauthenticated state change.
- Also a seam: `validateMandate` never type-checks `id`, `issuer_key`, `agent_key` or `issued_at`. A numeric `id` (confirmed accepted) can never be revoked: `verifier.revoke` requires `typeof id === 'string'` (verifier.js:82-83), while the UI would send the numeric id.
- Rank: Important for a demo that holds a private key and signs. Not Critical, because it needs the victim's browser on the same machine. It is exactly the "agent is only as safe as the signer" hole the project's pitch is about, so a judge poking at it will find it.
- Fix (small):
  1. In the handler, reject any request whose `Host` is not `localhost:4000` or `127.0.0.1:4000`, and any POST with an `Origin` that is not `http://localhost:4000`. Also require `content-type: application/json` on POST, which forces a preflight that the server never answers.
  2. In `sign()`, rebuild the mandate instead of trusting the body: `buildMandate({authorization_details: body.mandate.authorization_details, not_after: body.mandate.not_after}, keys)`. Keep only the grants and the capped expiry from the client; the server sets `id`, keys and `issued_at`.
  3. In `validateMandate`, type-check `id`, `issuer_key`, `agent_key` and `issued_at` as strings.

### I-2. The 24h `not_after` cap is not enforced against the clock anywhere; a signer can mint a mandate that lasts decades (README overclaims)
- src/mandate.js:252-253 and 291; ui/server.js:55-65, 140-147; README.md ("`mandate expired` ... at most 24h after issue")
- The only cap is `not_after - issued_at <= 24h`, and `issued_at` is a caller-supplied string. `verifyMandate` checks only `now < not_after`. There is no `issued_at <= now` check and no `not_after <= now + 24h` check. `compile()` caps against now (server.js:62), but `/sign` accepts any mandate that passes `validateMandate`, so the cap is not enforced.
- Confirmed: `issued_at 2099-01-01T00:00Z`, `not_after 2099-01-01T23:00Z`, signed with the user key, passes `verifyMandate` right now with `{ok:true}`. It is valid for about 73 years.
- Scenario: any `/sign` caller (see I-1, or a user editing the request) gets a mandate that never expires in practice. Revocation is in memory and lost on restart (documented), so the baseline protection "expiry" that the README and spec rely on is absent for such a mandate. Normal UI use cannot produce this, because compile caps it. The README states it as a property of the system, and the code does not enforce it.
- Fix: in `verifyMandate`, add `Date.parse(m.issued_at) <= Date.now() + SKEW` and `Date.parse(m.not_after) <= Date.now() + DAY_MS + SKEW`. In `sign()`, enforce the same relative to `Date.now()` (or use the rebuild from I-1). Add a test with a future `issued_at`.

### I-3. UI server process crashes on a request path such as `//` (unhandled rejection)
- ui/server.js:182-183
- `new URL(req.url, 'http://x')` runs before the `try`. `req.url === '//'` makes it throw `ERR_INVALID_URL`. The handler is `async`, so this becomes an unhandled promise rejection, and Node 22 exits the process.
- Confirmed: after `GET //` the probe process died with `TypeError: Invalid URL` (exit). Any local process, or any web page that can emit that path, kills the UI mid-demo. `scripts/start.js:121` then stops the email and CRM services too ("a child that exits takes the others down").
- The services are fine: their `new URL` calls are inside the `try` (verifier.js:119-136 and the route code), so a bad path gives 500.
- Fix: move the `new URL` line inside the `try`, or `let pathname; try { ({pathname} = new URL(...)) } catch { return json(res, 400, ...) }`. Also add `process.on('unhandledRejection', ...)` only as a backstop if wanted.

## Minor

1. ui/server.js:200, 203-204. `JSON.parse('null')` makes `readBody` resolve `null`; then `.intent` or `.mandate` throws a TypeError. It is caught by the outer `try` and returns 500, so there is no crash (confirmed). It should be a 400. Fix: in `readBody`, `if (!isObj(v)) reject(httpError(400, ...))`.
2. ui/server.js:69-77 and verifier.js:107-111. There is no body size cap or timeout on any network JSON read (UI, email, CRM). A large body is buffered whole and then `JSON.parse`d. This is DoS only; stated for completeness since item 3 of the brief asks. Every other service-side parse is inside a `try` (verifier.js:36, 124; email.js:230) and fails closed with 400/401/500. `fetch` response parsing in the UI (`pollReceipts`, `revoke`) is wrapped (server.js:97, 166-175). The `pollReceipts` loop would throw on a receipt array containing `null` (`r.sig`, server.js:102), but the data comes from the local services, not an attacker.
3. ui/server.js:114-117, 140-145, agent/run.js:389, scripts/attack.js:47 (the `intent` sibling). Answer to brief item 2: it never enters signed or verified data in a way that breaks verification. `readSigned()` and the CLI/attack destructure `{mandate, sig}`, so `intent` is stripped before `signHeaders` (client.js:307-308), `canon` and the digest. Verification still passes even if the whole stored object were sent: `verifyMandate` ignores extra top-level keys and the digest is computed over the received object on both sides. But the receipt `mandate_digest` would then differ from the UI fingerprint. Latent footgun only.
   However, `intent` is not signed. `sign()` stores whichever `intent` string the caller sends, regardless of the mandate (see I-1), and `/run` feeds it to the agent as the user message. The UI presents "intent + fingerprint" as if bound. The mandate still bounds what the agent can do, so this is not an escalation. Say "stored next to" not "bound to the signature" in docs/commit wording. Fix if wanted: include `sha256(intent)` in the signed mandate, or drop the claim.
4. src/verifier.js:82-83 and ui/server.js:164. The revoke signature is over `canon({revoke:id})` with no domain-separation prefix. It cannot collide with a mandate signature, because mandates have a closed schema (a `{revoke}` object fails `validateMandate`). It is safe today. The shapes would collide if a future signed object type were added without a tag. Hardening only.
5. src/policy.js:166-168. The single-address check only runs when `recipient_domain` is set. With only `max_per_subject` set, `to: "a@x.com,b@x.com"` counts as one subject. Edge case; the compile prompt makes a mandate with `max_per_subject` but no domain unlikely.
6. verifier.js:63-66 (task-4 Minor-2, still open). The nonce is burned before the content-digest check, so a MITM can re-send with an altered body and invalidate the original request. Swap the two lines.
7. Reliability, not security: ui/server.js:108 `setInterval(pollReceipts, 1000)` runs for every `createUiServer` call and is never cleared; no test covers server.js endpoints (see spec gaps).

## README claims vs code (brief item 4)

Checked line by line. Supported unless noted.
- "57 tests, all pass": true (`npm test`, 57 pass).
- "`mandate expired` ... `not_after` (at most 24h after issue)": overclaims. See I-2. The 24h limit is relative to the signer-written `issued_at`, not the clock.
- "A mandate cannot be changed or forged without the user's key": true for the signature, but the UI's `/sign` signs whatever it is handed (I-1). The README's Threat model says nothing about the UI as a signing oracle. Add a "Not guaranteed: the localhost UI has no auth; anything that can reach port 4000 can make it sign" line, or fix I-1.
- "Enforcement does not depend on the model. A compromised agent process still gets denied (see `npm run attack`)": true for the four attempts shown. They use the real agent key and real services. It is a compromised agent process, not a compromised signer.
- "services ... public keys only": services also read the full keys.json at startup and keep their own private key for receipts (verifier.js:100-101). The README says "demo keys share one file", so this is disclosed. The "services that loaded every private key ... fixed (eb1f35c)" statement is accurate only in that they now retain just their own key (`all` is not captured by the handler closure). The file is still read in full. Minor wording.
- "Deleting or editing a receipt inside the chain is detectable offline": true, with the truncation and key-pinning caveats already stated.
- "Each service receives the signed revocation ... next request ... `mandate revoked`": true, subject to the stated in-memory limit.
- "expect 4 denies" for `npm run attack`: item 2 sends one allowed request and then a denied replay, which the list describes correctly. Fine.
- "Re-running `npm run keys` replaces every key": true (scripts/keys.js:12, no overwrite guard, writes mode 0644, task-4 Minor-1).
- "no Writ server and no model in the decision path": true; verifier.js and policy.js never call a model.
- "Opus 5.5 / Sonnet 5.5 / Haiku 5.5 did X" and "commit eb1f35c": the commit exists. Model attributions cannot be verified from the repo.
- "In our runs Claude refused the injected tickets itself": cannot be verified from the repo; it is an honest-disclosure claim.
- Spec says COMPILE_MODEL "Opus 5.5" and code uses `claude-opus-5-5` (server.js:11) and `claude-sonnet-5-5` (run.js:338). These are consistent with the repo's stated model names; I did not call the API to verify the ids exist.
- README says `npm run mandate` mandate has no `intent` so the UI answers 400 on `/run`: true (server.js:152).

## Spec compliance gaps (brief item 5)

Goals and acceptance tests:
1. B.2.6 byte-exact vector: covered (sig.test.js:8).
2. Same nonce twice: covered (verifier.test.js:119, client.test.js:39).
3. One body byte changed: covered (verifier.test.js:127).
4. Wrong agent key: covered (verifier.test.js:135).
5. Action outside scope names the clause: covered (policy.test.js:55, verifier.test.js:157).
6. Per-subject and total caps: covered (policy.test.js:64, 78; verifier.test.js:84, 109).
7. Revocation pushed then deny: covered at the service level (verifier.test.js:163). The UI's push path (`revoke()` in server.js:160-178) is untested.
8. One edited byte fails offline verify at that index: covered (receipts.test.js:36, CLI tests).
9. End-to-end real agent run with two distinct denials (email recipient domain, CRM write on read-only): NOT covered by any test or automated check, and the README itself says in recorded runs the model refused the injections and the denials came from caps. Mitigation exists: `npm run attack` produces both denial types deterministically with the real keys and services (scripts/attack.js:58, 74-75). The spec's Open risk fallback (`--naive`) exists. Not a code bug; make sure the video does not present attack.js as the agent run.
- UI goal "editable policy table with the human-edited field highlighted": implemented (index.html constraintRow). Only constraint values are editable; actions and locations are display-only, which matches the spec.
- No tests at all for ui/server.js endpoints. The only server tests are `parseDraft` / `buildMandate` (compile.test.js). `sign`, `run`, `revoke`, the guards, and the I-3 crash are untested.
- Spec "not_after (<= 24h)" is only partially implemented (I-2).
- UI XSS check: index.html uses `textContent` / `el(tag, cls, text)` for all dynamic text (agent output, receipt reasons, explanation strings); no `innerHTML`/`eval`. No stored-XSS path from ticket text or model output.

## Things checked that are fine

- `/revoke` takes no request fields; it signs `{revoke: <stored mandate id>}` only. No arbitrary revocation payload is reachable (the harm there is CSRF triggering, covered in I-1).
- `/compile` request field `intent` only reaches the Opus prompt (user's own input); the server forces `id`, `issuer_key`, `agent_key`, `issued_at` and caps `not_after` at now+24h (server.js:55-65, tested in compile.test.js:32). The model cannot choose those.
- agent/run.js tool inputs: URL parts use `encodeURIComponent`; body fields are placed in a fixed-shape JSON; the signed request covers the exact bytes sent (client.js:304, 322).
- `scripts/start.js`, `bin/writ.js`: no shell use, file paths from argv/fixed.
