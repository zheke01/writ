import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { createEmailServer } from '../services/email.js';
import { signMandate } from '../src/mandate.js';
import { signedFetch, signHeaders } from '../src/client.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'writ-client-'));
const keysPath = path.join(dir, 'keys.json');
let keys, email, origin, ctx;

before(async () => {
  assert.equal(spawnSync(process.execPath, ['scripts/keys.js', keysPath]).status, 0);
  keys = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  email = createEmailServer({ port: 0, keysPath, receiptsPath: path.join(dir, 'r.json'), fixturesDir: path.resolve(import.meta.dirname, '../fixtures') });
  await once(email, 'listening');
  origin = `http://localhost:${email.address().port}`;
  const signedMandate = signMandate({
    id: 'm-c', issuer_key: keys.user.pub, agent_key: keys.agent.pub,
    issued_at: new Date().toISOString(), not_after: new Date(Date.now() + 3600e3).toISOString(),
    authorization_details: [{ type: 'email', actions: ['list', 'send'], locations: [origin], constraints: {} }],
  }, crypto.createPrivateKey(keys.user.priv));
  ctx = { signedMandate, agentPrivateKey: crypto.createPrivateKey(keys.agent.priv), agentKeyRaw: keys.agent.pub };
});
after(() => { email.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('signedFetch: GET /tickets allowed, POST with body allowed', async () => {
  const t = await signedFetch(`${origin}/tickets`, { method: 'GET' }, ctx);
  assert.equal(t.status, 200, JSON.stringify(t.json));
  const r = await signedFetch(`${origin}/replies`, { method: 'POST', body: { to: 'a@b.com', ticket_id: 1, body: 'hi' } }, ctx);
  assert.equal(r.status, 200, JSON.stringify(r.json));
});

test('signHeaders: the same headers replayed are denied as nonce reuse', async () => {
  const url = `${origin}/tickets`, headers = signHeaders(url, { method: 'GET' }, ctx);
  assert.equal((await fetch(url, { headers })).status, 200);
  const again = await fetch(url, { headers });
  assert.equal(again.status, 401);
  assert.match((await again.json()).reason, /nonce already seen/);
});

test('signedFetch: connection error -> status 0, no throw', async () => {
  const r = await signedFetch('http://localhost:1/tickets', { method: 'GET' }, ctx);
  assert.equal(r.status, 0);
  assert.equal(r.json.decision, 'error');
  assert.equal(typeof r.json.reason, 'string');
});
