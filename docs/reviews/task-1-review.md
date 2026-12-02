### Spec Compliance

- ✅ Spec compliant. All six listed files exist with the specified interfaces. Reasons strings match the brief. Test list matches, with extras (tamper, mismatch, keys roundtrip). B.2.6 vector is unmodified and the base string is asserted exactly.
- ⚠️ Cannot verify from diff: `@target-uri` equals the full absolute URL string. Task 2 must reconstruct the same absolute URL server-side. `req.url` is path-only and would never verify.
- ⚠️ Cannot verify from diff: `package.json` scripts `keys` and `start` point at scripts that do not exist yet. Presumably later tasks create them.

### Strengths

- Same serializer path: `signRequest` builds its base with `paramsString` + `signatureBase` (sig.js:216-217). The B.2.6 test exercises those same two functions (test:263-264). The verifier uses `signatureBase` too (sig.js:236).
- Verifier is sound against base drift. The base is rebuilt from the request's own method, url and headers, plus the received params text verbatim (sig.js:236). Component lines always come from the fixed `COVERED` list, never from attacker-supplied names. So a signature can only verify over exactly the base the verifier computes. Header and URL values cannot carry newlines over HTTP, so line-injection is not reachable.
- Params parsing is anchored. `INPUT_RE` tokenizes the whole string, and the second-pass `matchAll` consumes quoted strings whole. A nonce such as `x;expires=9` cannot smuggle a param. I probed injection at sign time (`nonce='a";expires=1'`): the verifier rejects it as malformed.
- The signature header is strictly parsed (`writ=:b64:`). Multi-label or multi-signature headers are rejected. Wrong-length signatures return false via try/catch.
- Failures are fail-closed. Missing covered header gives bad signature. Garbage input does not throw (tested on 4 inputs).

### Issues

#### Critical (Must Fix)
none

#### Important (Should Fix)
none

#### Minor (Nice to Have)

1. sig.js:229-232 — the covered-components check is looser than it looks. `split(' ').map(s => s.slice(1,-1))` lets a single quoted string with inner spaces pass the names check. Probe: `("@method! !@target-uri! !content-digest! !writ-mandate-digest")` reaches `bad signature`, not `covered components mismatch`. It is not exploitable, because the verbatim text is part of the signed base and the component lines come from `COVERED`. Fix: compare directly with `m[1] === COVERED.map(n => `"${n}"`).join(' ')`. That is shorter and exact.
2. sig.js:213-219 and 197-202 — `verifyRequest` returns `ok:true` when `created`, `expires`, `nonce` and `keyid` are all absent. I confirmed that `signRequest` without them gives a valid, perpetually replayable signature (`params: {keyid:'k'}`). A downstream check like `params.expires < now` is false when `expires` is `undefined`, so it fails open. Mitigation: have `signRequest` require `expires` and `nonce`, or have Task 2 explicitly reject missing `expires`/`nonce`. Record this as a Task 2 acceptance item.
3. sig.js:231 — `expires=<400 digits>` parses to `Infinity`. It needs a valid signature, so only the key holder can do it, but the caller's expiry check would treat it as never expiring. Fix: reject non-safe integers, or cap the digit count in the regex (`\d{1,15}`).
4. sig.js:197-202 — `nonce` and `keyid` are not escaped or validated. A value containing `"` or `\` produces a malformed or ambiguous header. The verifier rejects it, so this is a producer-side footgun only. Validate the charset in `signRequest`, e.g. `/^[\w.-]+$/`.
5. sig.js:209 — `method.toUpperCase()` normalizes case, but RFC 9421 `@method` is case-sensitive. Confirmed that `post` verifies against a signature over `POST`. This is a mild deviation from the "RFC 9421-compatible" claim. It also throws a TypeError, instead of returning a reason, if `method` is undefined. Header values are not whitespace-trimmed as the RFC says; Node already trims on ingress.
6. src/canon.js:3-8 — edge semantics diverge from `JSON.stringify`. `canon([undefined])` is `'[]'` and collides with `canon([])`. `canon(new Date(0))` is `'{}'` because `toJSON` is ignored. `canon(undefined)` returns `undefined`, not a string. This is harmless for parsed JSON, but canon will feed mandate digests. Treat `undefined` in arrays as `null`, and throw on non-plain objects.
7. Tests — no negative test for the parser edge cases that matter to the security model: duplicate params, extra params (`alg`, `tag`), a quoted string containing `;expires=`, non-canonical component quoting, and a params-reorder tamper. A tamper-params test would be cheap: change `keyid` or `expires` in the header while keeping the signature, and expect `bad signature`.
8. API note for Task 2 — `verifyRequest` takes `publicKey`, so the caller must read `keyid` from `signature-input` before verification. There is no exported pre-verify parser. Task 2 should either add one or call `verifyRequest` and only trust `params.keyid` after `ok:true`. A body-vs-`content-digest` check is also correctly left to the caller (tested only as a non-assertion).

### Assessment

**Task quality:** Approved

**Reasoning:** The signing and verifying paths share one serializer, and B.2.6 validates it. The verifier rebuilds the base from request data plus verbatim params text, so I found no way to make it verify a base different from the one it reconstructs. Remaining findings are hardening items, mainly the fail-open absence of `expires`/`nonce`, to carry into Task 2.
