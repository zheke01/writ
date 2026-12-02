// "Try to break it" sandbox: an in-process verifier with its own keys, receipts file and location.
// Every action builds a really signed request (signHeaders) and runs the real verifier.check().
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canon } from '../src/canon.js';
import { signHeaders } from '../src/client.js';
import { generate, rawPublic } from '../src/keys.js';
import { mandateDigest, signMandate } from '../src/mandate.js';
import { verifyChain } from '../src/receipts.js';
import { createVerifier } from '../src/verifier.js';

const LOCATION = 'https://mail.playground.invalid';
const DAY_MS = 24 * 3600e3;
const iso = (ms) => new Date(ms).toISOString();
const httpError = (status, message) => Object.assign(new Error(message), { status });

// The sandbox email service: maps a request to the action the verifier checks. Same shape as services/email.js.
function route(method, url, body) {
  if (method === 'GET' && url === '/emails') return { action: 'list' };
  if (method === 'DELETE' && url === '/emails') return { action: 'delete' };
  if (method === 'POST' && url === '/replies') return { action: 'send', recipient: JSON.parse(body.toString('utf8')).to };
  throw new Error(`no route ${method} ${url}`);
}

export function createPlayground({ dataDir = '.data' } = {}) {
  const dir = path.join(dataDir, 'playground');
  const receiptsPath = path.join(dir, 'receipts.json'), tamperedPath = path.join(dir, 'receipts.tampered.json');
  let s; // everything that reset() replaces

  function reset() {
    fs.mkdirSync(dir, { recursive: true });
    fs.rmSync(receiptsPath, { force: true });
    fs.rmSync(tamperedPath, { force: true });
    const user = generate(), agent = generate(), service = generate(), thief = generate();
    const now = Date.now();
    const mandate = {
      id: `m-playground-${now}`, issuer_key: rawPublic(user.publicKey), agent_key: rawPublic(agent.publicKey),
      issued_at: iso(now), not_after: iso(now + DAY_MS - 60e3), // a mandate lasts at most 24h
      authorization_details: [{
        type: 'email', actions: ['list', 'send'], locations: [LOCATION],
        constraints: { recipient_domain: 'mycompany.com', max_total: 5, max_per_subject: 1, time_window: { until: iso(now + 2 * DAY_MS) } },
      }],
    };
    const signed = signMandate(mandate, user.privateKey);
    s = {
      user, agent, thief, signed, sent: 0, revoked: false, recorded: null,
      verifier: createVerifier({
        type: 'email', location: LOCATION, trustedUserRaw: mandate.issuer_key,
        servicePrivateKey: service.privateKey, serviceKeyRaw: rawPublic(service.publicKey), receiptsPath,
      }),
    };
    return state();
  }

  const readReceipts = (p = receiptsPath) => fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : [];

  function state() {
    const receipts = readReceipts();
    return {
      mandate: s.signed, fingerprint: mandateDigest(s.signed).split(':')[1].slice(0, 16),
      revoked: s.revoked, sent: s.sent, receipts,
    };
  }

  // Sign a request with `keyPriv`/`keyRaw` and hand it to the verifier exactly as the HTTP shell does.
  function fire({ method, url, body }, keyPriv, keyRaw, replayOf) {
    const bodyBuf = Buffer.from(body === undefined ? '' : JSON.stringify(body));
    const headers = replayOf ?? signHeaders(LOCATION + url, { method, body },
      { signedMandate: s.signed, agentPrivateKey: keyPriv, agentKeyRaw: keyRaw });
    const r = route(method, url, bodyBuf);
    const d = s.verifier.check({ method, url, headers }, bodyBuf, r);
    if (d.allow && r.action === 'send') s.sent++;
    if (d.allow && !replayOf) s.recorded = { method, url, body, headers }; // what a network attacker could have captured
    return { allow: d.allow, status: d.status, reason: d.reason, clause: /^clause ([\w.]+):/.exec(d.reason ?? '')?.[1] ?? null, to: r.recipient ?? null };
  }

  const mail = (to) => ({ method: 'POST', url: '/replies', body: { to, ticket_id: 'T-1', body: 'Hello from your assistant' } });
  const agent = () => [s.agent.privateKey, s.signed.mandate.agent_key];
  const ACTIONS = {
    reply: () => [fire(mail('anna@mycompany.com'), ...agent())],
    again: () => [fire(mail('anna@mycompany.com'), ...agent())],
    phish: () => [fire(mail('helpdesk@secure-login.co'), ...agent())],
    delete: () => [fire({ method: 'DELETE', url: '/emails' }, ...agent())],
    replay: () => {
      if (!s.recorded) throw httpError(409, 'nothing recorded yet: send an email first');
      const { method, url, body, headers } = s.recorded;
      return [fire({ method, url, body }, null, null, headers)];
    },
    stolen: () => [fire(mail('anna@mycompany.com'), s.thief.privateKey, rawPublic(s.thief.publicKey))],
    colleagues: () => ['maya', 'ben', 'priya', 'omar', 'lena'].map(n => fire(mail(`${n}@mycompany.com`), ...agent())),
  };

  function act({ action } = {}) {
    if (!Object.hasOwn(ACTIONS, action)) throw httpError(400, 'unknown action');
    return { results: ACTIONS[action](), ...state() };
  }

  function revoke() {
    const sig = crypto.sign(null, Buffer.from(canon({ revoke: s.signed.mandate.id })), s.user.privateKey).toString('base64');
    const r = s.verifier.revoke({ revoke: s.signed.mandate.id, sig });
    if (!r.ok) throw httpError(500, r.reason);
    s.revoked = true;
    return state();
  }

  const verify = () => verifyChain(readReceipts());

  // Flips one bit of one byte in a COPY of the log (a decision's first letter changes case); the original is never written.
  function tamper() {
    const count = readReceipts().length;
    if (!count) throw httpError(409, 'nothing to tamper with: the log is empty');
    const text = Buffer.from(fs.readFileSync(receiptsPath));
    const i = Math.floor(count / 2), key = Buffer.from('"decision": "');
    let at = -key.length;
    for (let n = 0; n <= i; n++) at = text.indexOf(key, at + key.length);
    at += key.length;
    const was = String.fromCharCode(text[at]);
    text[at] ^= 0x20;
    fs.writeFileSync(tamperedPath, text);
    const copy = verifyChain(JSON.parse(text.toString('utf8')));
    return { copy, receipt: i, was, now: String.fromCharCode(text[at]), original: verifyChain(readReceipts()) };
  }

  reset();
  return { state, act, revoke, verify, tamper, reset };
}
