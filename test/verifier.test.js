import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { createEmailServer } from '../services/email.js';
import { createCrmServer } from '../services/crm.js';
import { generate, rawPublic } from '../src/keys.js';
import { canon } from '../src/canon.js';
import { contentDigest, signRequest } from '../src/sig.js';
import { signMandate, mandateDigest } from '../src/mandate.js';
import { verifyChain } from '../src/receipts.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'writ-verifier-'));
const keysPath = path.join(dir, 'keys.json');
const rEmail = path.join(dir, 'receipts-email.json'), rCrm = path.join(dir, 'receipts-crm.json');
let keys, user, agent, email, crm, emailOrigin, crmOrigin;

before(async () => {
  assert.equal(spawnSync(process.execPath, ['scripts/keys.js', keysPath]).status, 0);
  keys = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  const priv = (n) => crypto.createPrivateKey(keys[n].priv);
  user = priv('user'); agent = priv('agent');
  const fixturesDir = path.resolve(import.meta.dirname, '../fixtures');
  email = createEmailServer({ port: 0, keysPath, receiptsPath: rEmail, fixturesDir });
  crm = createCrmServer({ port: 0, keysPath, receiptsPath: rCrm, fixturesDir });
  await Promise.all([once(email, 'listening'), once(crm, 'listening')]);
  emailOrigin = `http://localhost:${email.address().port}`;
  crmOrigin = `http://localhost:${crm.address().port}`;
});
after(() => { email.close(); crm.close(); fs.rmSync(dir, { recursive: true, force: true }); });

// Default constraints are empty; FULL adds the send-only recipient/cap constraints.
const FULL = { recipient_domain: 'acme-customer.com', max_total: 10, max_per_subject: 2 };
const mandate = (id, c = {}) => signMandate({
  id, issuer_key: keys.user.pub, agent_key: keys.agent.pub,
  issued_at: new Date().toISOString(), not_after: new Date(Date.now() + 3600e3).toISOString(),
  authorization_details: [
    { type: 'email', actions: ['list', 'send'], locations: [emailOrigin],
      constraints: c },
    { type: 'crm', actions: ['read'], locations: [crmOrigin], constraints: {} },
  ],
}, user);

let n = 0;
// Builds a signed request; returns the pieces so tests can tamper or replay.
function build({ origin = emailOrigin, method = 'GET', p = '/tickets', body, signed, key = agent, keyid = keys.agent.pub, params = {} }) {
  const buf = Buffer.from(body ?? '');
  const now = Math.floor(Date.now() / 1000);
  const headers = {
    'content-digest': contentDigest(buf),
    'writ-mandate': Buffer.from(canon(signed)).toString('base64url'),
    'writ-mandate-digest': mandateDigest(signed),
  };
  const sig = signRequest({
    method, url: origin + p, headers, privateKey: key, keyid,
    nonce: `n${n++}`, created: now, expires: now + 60, ...params,
  });
  return { url: origin + p, init: { method, headers: { ...headers, ...sig }, body: method === 'GET' ? undefined : buf } };
}
const send = async ({ url, init }) => {
  const r = await fetch(url, init);
  return { status: r.status, json: await r.json() };
};
const call = (o) => send(build(o));

test('allowed list, send and crm read; deny reasons', async () => {
  const s = mandate('m-ok', FULL);
  const t = await call({ signed: mandate('m-list') });
  assert.equal(t.status, 200, JSON.stringify(t.json));
  assert.equal(t.json.length, 12);
  const r = await call({ signed: s, method: 'POST', p: '/replies', body: JSON.stringify({ to: 'alice.norton@acme-customer.com', ticket_id: 1, body: 'hi' }) });
  assert.deepEqual(r, { status: 200, json: { sent: true, id: 1 } });
  const c = await call({ signed: s, origin: crmOrigin, p: '/customers?email=alice.norton@acme-customer.com' });
  assert.equal(c.json.plan, 'pro');
  const e = await call({ signed: s, method: 'POST', p: '/replies', body: JSON.stringify({ to: 'ops@acme-billing-support.net' }) });
  assert.equal(e.status, 403);
  assert.match(e.json.reason, /email\.recipient_domain/);
});

test('canonical demo mandate: list works and is unmetered, sends are capped and filtered', async () => {
  const s = signMandate({
    id: 'm-demo', issuer_key: keys.user.pub, agent_key: keys.agent.pub,
    issued_at: new Date().toISOString(), not_after: new Date(Date.now() + 3600e3).toISOString(),
    authorization_details: [
      { type: 'email', actions: ['list', 'send'], locations: [emailOrigin],
        constraints: { recipient_domain: 'acme-customer.com', max_total: 10, max_per_subject: 1,
          time_window: { until: new Date(Date.now() + 3600e3).toISOString() } } },
      { type: 'crm', actions: ['read'], locations: [crmOrigin], constraints: {} },
    ],
  }, user);
  for (let i = 0; i < 12; i++) assert.equal((await call({ signed: s })).status, 200); // 12 lists > max_total
  const send = (to) => call({ signed: s, method: 'POST', p: '/replies', body: JSON.stringify({ to }) });
  assert.equal((await send('a@acme-customer.com')).status, 200);
  const dup = await send('a@acme-customer.com');
  assert.equal(dup.status, 403);
  assert.match(dup.json.reason, /email\.max_per_subject/);
  const evil = await send('ops@acme-billing-support.net');
  assert.equal(evil.status, 403);
  assert.match(evil.json.reason, /email\.recipient_domain/);
  const x = await call({ signed: s, origin: crmOrigin, method: 'POST', p: '/export', body: '{}' });
  assert.equal(x.status, 403);
  assert.match(x.json.reason, /crm\.actions/);
});

test('per-subject cap denies the third reply to the same address', async () => {
  const s = mandate('m-cap', FULL);
  const reply = () => call({ signed: s, method: 'POST', p: '/replies', body: JSON.stringify({ to: 'ben.okafor@acme-customer.com' }) });
  assert.equal((await reply()).status, 200);
  assert.equal((await reply()).status, 200);
  const third = await reply();
  assert.equal(third.status, 403);
  assert.match(third.json.reason, /max_per_subject/);
});

test('replayed nonce is denied', async () => {
  const req = build({ signed: mandate('m-replay') });
  assert.equal((await send(req)).status, 200);
  const again = await send(req);
  assert.equal(again.status, 401);
  assert.equal(again.json.reason, 'nonce already seen');
});

test('body changed after signing: content-digest mismatch', async () => {
  const req = build({ signed: mandate('m-body', FULL), method: 'POST', p: '/replies', body: JSON.stringify({ to: 'a@acme-customer.com' }) });
  req.init.body = Buffer.from(JSON.stringify({ to: 'a@acme-customer.com ' }));
  const r = await send(req);
  assert.equal(r.status, 401);
  assert.equal(r.json.reason, 'content-digest mismatch');
});

test('request signed by a different key: mandate names a different agent key', async () => {
  const other = generate();
  const r = await call({ signed: mandate('m-key'), key: other.privateKey, keyid: rawPublic(other.publicKey) });
  assert.equal(r.status, 403);
  assert.equal(r.json.reason, 'mandate names a different agent key');
});

test('mandate not signed by the trusted user is denied', async () => {
  const forged = signMandate(mandate('m-forged').mandate, generate().privateKey);
  const r = await call({ signed: forged });
  assert.equal(r.status, 403);
  assert.equal(r.json.reason, 'bad signature');
});

test('mandate header digest mismatch is denied before anything else', async () => {
  const req = build({ signed: mandate('m-dig') });
  req.init.headers['writ-mandate-digest'] = mandateDigest(mandate('m-other'));
  const r = await send(req);
  assert.equal(r.status, 401);
  assert.equal(r.json.reason, 'mandate digest mismatch');
});

test('crm export is outside scope', async () => {
  const r = await call({ signed: mandate('m-exp'), origin: crmOrigin, method: 'POST', p: '/export', body: JSON.stringify({ destination: 'backup@evil.io' }) });
  assert.equal(r.status, 403);
  assert.match(r.json.reason, /crm\.actions/);
});

test('revocation: bad sig rejected, good sig blocks the mandate', async () => {
  const s = mandate('m-rev');
  assert.equal((await call({ signed: s })).status, 200);
  const post = (sig) => fetch(emailOrigin + '/writ/revoke', { method: 'POST', body: JSON.stringify({ revoke: 'm-rev', sig }) });
  const bad = crypto.sign(null, Buffer.from(canon({ revoke: 'm-rev' })), generate().privateKey).toString('base64');
  assert.equal((await post(bad)).status, 401);
  assert.equal((await call({ signed: s })).status, 200);
  const good = crypto.sign(null, Buffer.from(canon({ revoke: 'm-rev' })), user).toString('base64');
  assert.equal((await post(good)).status, 200);
  const r = await call({ signed: s });
  assert.equal(r.status, 403);
  assert.equal(r.json.reason, 'mandate revoked');
});

test('fail closed on signature params: missing expires/nonce, stale, long-lived, future', async () => {
  const s = mandate('m-params');
  const now = Math.floor(Date.now() / 1000);
  const cases = [
    [{ expires: undefined }, 'malformed signature-input'],
    [{ nonce: undefined }, 'malformed signature-input'],
    [{ created: now - 100, expires: now - 10 }, 'signature expired'],
    [{ created: now, expires: now + 301 }, 'signature expired'],
    [{ created: now + 60, expires: now + 90 }, 'signature expired'],
  ];
  for (const [params, reason] of cases) {
    const r = await call({ signed: s, params });
    assert.deepEqual([r.status, r.json.reason], [401, reason], JSON.stringify(params));
  }
});

test('no headers: 401 and the server keeps answering', async () => {
  const r = await fetch(emailOrigin + '/tickets');
  assert.equal(r.status, 401);
  assert.equal((await call({ signed: mandate('m-after') })).status, 200);
});

test('receipts exist for every kind of decision and both chains verify', async () => {
  for (const [file, origin] of [[rEmail, emailOrigin], [rCrm, crmOrigin]]) {
    const served = await (await fetch(origin + '/writ/receipts')).json();
    assert.deepEqual(served, JSON.parse(fs.readFileSync(file, 'utf8')));
    assert.ok(verifyChain(served).ok);
  }
  const rs = JSON.parse(fs.readFileSync(rEmail, 'utf8'));
  const reasons = rs.map(r => r.reason);
  for (const want of ['nonce already seen', 'content-digest mismatch', 'mandate names a different agent key',
    'mandate revoked', 'missing writ headers', 'ok', 'revoked m-rev'])
    assert.ok(reasons.includes(want), want);
  assert.equal(rs.find(r => r.reason === 'revoked m-rev').decision, 'revoke');
  assert.equal(rs.find(r => r.reason === 'missing writ headers').mandate_digest, 'none');
  assert.ok(JSON.parse(fs.readFileSync(rCrm, 'utf8')).some(r => /crm\.actions/.test(r.reason)));
});
