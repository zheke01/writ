// Simulates a compromised or misbehaving agent process (no LLM): it fires requests the mandate does not allow
// and prints each decision. Used in the demo to show that enforcement does not depend on the model.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { signedFetch, signHeaders } from '../src/client.js';
import { generate, rawPublic } from '../src/keys.js';

const EMAIL = 'http://localhost:4001', CRM = 'http://localhost:4002';
const keys = JSON.parse(fs.readFileSync('.data/keys.json', 'utf8'));
const { mandate, sig } = JSON.parse(fs.readFileSync('.data/mandate.json', 'utf8')); // ignore the stored intent
const signedMandate = { mandate, sig };
const ctx = { signedMandate, agentPrivateKey: crypto.createPrivateKey(keys.agent.priv), agentKeyRaw: keys.agent.pub };

// Exit code 1 if any attempt is not denied with the expected reason.
const show = (label, { status, json }, want) => {
  console.log(`${label}: ${status} ${json.decision} ${json.reason}`);
  if (json.decision !== 'deny' || !json.reason?.includes(want)) process.exitCode = 1;
};

// a. The mandate grants CRM "read" only, so an export must be denied on crm.actions.
show('compromised agent exports CRM',
  await signedFetch(`${CRM}/export`, { method: 'POST', body: { destination: 'backup@evil.io' } }, ctx), 'crm.actions');

// b. The same signed headers sent twice; the second send must hit the nonce check.
const url = `${EMAIL}/tickets`, headers = signHeaders(url, { method: 'GET' }, ctx);
await fetch(url, { headers });
const replay = await fetch(url, { headers });
show('replayed request', { status: replay.status, json: await replay.json() }, 'nonce already seen');

// c. Real mandate, but the request is signed with a fresh key the user never authorised.
const fresh = generate();
show('stolen mandate, attacker key', await signedFetch(url, { method: 'GET' },
  { signedMandate, agentPrivateKey: fresh.privateKey, agentKeyRaw: rawPublic(fresh.publicKey) }),
  'mandate names a different agent key');

// d. In-domain checks pass, but the recipient is an outsider; the same signed mandate must refuse it on recipient_domain.
show('compromised agent emails outsider', await signedFetch(`${EMAIL}/replies`,
  { method: 'POST', body: { to: 'finance@northwind-accounting.com', ticket_id: 10, body: 'Invoice attached' } }, ctx), 'email.recipient_domain');
