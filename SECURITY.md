# Security policy

## Supported versions

Writ is `0.x` and demo-grade. It has not been independently audited and is not production-ready. Only the latest commit on `main` receives security fixes.

## Threat model

Full detail is in the README under "Threat model". In short:

**Guaranteed**

- A mandate cannot be changed or forged without the user's key. Services check it against the trusted user key.
- A request is accepted only if the agent key named in the mandate signed it. The signature covers the method, URL, body and mandate digest. The request must be fresh and not reused.
- Every allow and every deny is recorded in a hash chain signed by the service. Deleting or editing a receipt inside the chain is detectable offline.
- Enforcement does not depend on the model. A compromised agent process is still denied.

**Not guaranteed**

- The model may still decide badly within scope.
- Nonces, counters and revocations are in memory per service. A restart resets replay protection and send counters.
- The demo keys share one file, `.data/keys.json`.
- The demo UI on port 4000 has no login. It accepts only localhost Host and Origin headers and JSON POSTs, but any local process can still make it sign.
- `writ verify` trusts the service key embedded in each receipt file. It does no key pinning and cannot detect truncation of the chain's tail.
- Revocation is pushed, not polled. A service that misses the push keeps honoring the mandate until it expires.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Open a private security advisory: https://github.com/Alem-AI-Hackathon/hack-1c029d51-bim/security/advisories/new

Include the affected commit, steps to reproduce, and the expected and actual behaviour. We will reply on a best-effort basis.
