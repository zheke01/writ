# How to use Writ

Writ lets you sign what your AI agent is allowed to do. Every API it calls checks that signature, so a prompt injection can't talk its way past the rules.

## 1. Try it in the browser (no install)

- Website with a live sandbox: **https://writ-xi.vercel.app**. Scroll to "Try to break it — live".
- Click the attempts. One is ALLOWED. The others are BLOCKED, each with a plain-English reason.
- Click **Take it back** to revoke the rule. Then **Verify** checks the receipt log, and **Tamper 1 byte** shows a forged log failing.

> The live sandbox runs on a demo VM behind a temporary tunnel. If it shows "offline", use option 2.

## 2. Run the playground locally (no API key needed)

```bash
git clone https://github.com/zheke01/writ.git && cd writ
npm install
npm start
```

Open **http://localhost:4000/playground**. It's the same sandbox: real signatures and the real verifier, with no model calls.

## 3. Full demo with a real Claude agent

Needs Node 22+ and `ANTHROPIC_API_KEY`.

1. `npm start`, then open **http://localhost:4000**.
2. **Compile.** Type what the agent may do, for example "Reply only to @acme-customer.com, max 10, 1 per customer, read-only CRM". Claude turns it into a policy table.
3. **Edit and sign.** Change a value (say max 10 → 8), then click **Sign**.
4. **Run agent.** The agent triages 12 support tickets. The services allow or deny every request, and DENY rows show the exact rule that fired.
5. **Attack.** In a second terminal, run `npm run attack`: 4 compromised-agent attempts, all denied.
6. **Revoke**, then run the attack again: every attempt is denied with `mandate revoked`.
7. **Verify offline:** `node bin/writ.js verify .data/receipts-email.json .data/receipts-crm.json`
8. **Reset:** `rm .data/receipts-*.json`

## 4. Use it in your own API

```js
import { createVerifier, signedFetch } from 'writ';
```

- API side: see `examples/protect-your-api.js`. It checks each request and returns 403 with the reason.
- Agent side: see `examples/agent-client.js`. It signs every request with the agent key.
- Run both: see `examples/README.md`.

## 5. Check our claims

- `npm test` runs 80 tests. Nothing in them calls the Anthropic API.
- Evidence: `docs/VERIFICATION.md`. Reviews and the pentest: `docs/reviews/`.
- Limits and threat model: `SECURITY.md`.
