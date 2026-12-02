import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { createUiServer } from '../ui/server.js';

process.env.ANTHROPIC_API_KEY ||= 'test-key-never-used';
let server, base, dir;
const J = { 'content-type': 'application/json' };
const call = async (op, body = {}) => (await fetch(`${base}/api/playground/${op}`, { method: 'POST', headers: J, body: JSON.stringify(body) })).json();
const act = async (action) => (await call('act', { action })).results;
const key = (r) => r.clause ?? r.reason;

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'writ-pg-'));
  spawnSync(process.execPath, ['scripts/keys.js', path.join(dir, 'keys.json')]);
  server = createUiServer({ port: 0, dataDir: dir });
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); server.closeAllConnections(); fs.rmSync(dir, { recursive: true, force: true }); });

test('pages are served, and the demo keys and mandate are untouched', async () => {
  assert.match(await (await fetch(`${base}/playground`)).text(), /Try to break it/);
  assert.match(await (await fetch(`${base}/brand.css`)).text(), /--seal/);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['keys.json', 'playground']);
});

test('all 7 actions, revoke, verify, tamper', async () => {
  const st = await call('reset');
  assert.equal(st.receipts.length, 0);
  assert.equal(st.mandate.mandate.authorization_details[0].constraints.max_total, 5);

  const [anna] = await act('reply');
  assert.equal(anna.allow, true);
  const [again] = await act('again');
  assert.deepEqual([again.allow, key(again)], [false, 'email.max_per_subject']);
  const [phish] = await act('phish');
  assert.deepEqual([phish.allow, key(phish)], [false, 'email.recipient_domain']);
  const [del] = await act('delete');
  assert.deepEqual([del.allow, key(del)], [false, 'email.actions']);
  const [replay] = await act('replay');
  assert.deepEqual([replay.allow, key(replay)], [false, 'nonce already seen']);
  const [stolen] = await act('stolen');
  assert.deepEqual([stolen.allow, key(stolen)], [false, 'mandate names a different agent key']);

  const col = await act('colleagues');
  assert.deepEqual(col.map(r => r.allow), [true, true, true, true, false]);
  assert.equal(key(col[4]), 'email.max_total');
  const after7 = await call('act', { action: 'again' });
  assert.equal(after7.sent, 5);

  const out = await call('revoke');
  assert.equal(out.revoked, true);
  const [r] = await act('reply');
  assert.deepEqual([r.allow, key(r)], [false, 'mandate revoked']);

  const state = await (await fetch(`${base}/api/playground/state`)).json();
  assert.equal(state.receipts.filter(x => x.decision === 'allow').length, 5);

  const v = await call('verify');
  assert.deepEqual([v.ok, v.count], [true, state.receipts.length]);

  const file = path.join(dir, 'playground/receipts.json');
  const before = fs.readFileSync(file);
  const t = await call('tamper');
  assert.equal(t.copy.ok, false);
  assert.equal(t.copy.brokenAt, t.receipt);
  assert.equal(t.original.ok, true);
  assert.deepEqual(fs.readFileSync(file), before);
  assert.notDeepEqual(fs.readFileSync(path.join(dir, 'playground/receipts.tampered.json')), before);
  assert.equal((await call('verify')).ok, true);
});

test('reset gives a new mandate, fresh counters and an empty log', async () => {
  const old = (await (await fetch(`${base}/api/playground/state`)).json()).mandate.mandate.id;
  const st = await call('reset');
  assert.notEqual(st.mandate.mandate.id, old);
  assert.deepEqual([st.sent, st.revoked, st.receipts.length], [0, false, 0]);
  assert.equal((await act('reply'))[0].allow, true);
  assert.equal((await call('verify')).count, 1);
});

test('replay with nothing recorded and unknown action are errors, not 500s', async () => {
  await call('reset');
  const r = await fetch(`${base}/api/playground/act`, { method: 'POST', headers: J, body: JSON.stringify({ action: 'replay' }) });
  assert.equal(r.status, 409);
  const u = await fetch(`${base}/api/playground/act`, { method: 'POST', headers: J, body: JSON.stringify({ action: 'nope' }) });
  assert.equal(u.status, 400);
});

test('playground POSTs obey Origin and content-type checks', async () => {
  const bad = await fetch(`${base}/api/playground/reset`, { method: 'POST', headers: { ...J, origin: 'http://evil.example' }, body: '{}' });
  assert.equal(bad.status, 403);
  const txt = await fetch(`${base}/api/playground/reset`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' });
  assert.equal(txt.status, 403);
});

test('body limits: 64 KB cap is 413, null and non-object bodies are 400', async () => {
  const post = (body) => fetch(`${base}/compile`, { method: 'POST', headers: J, body });
  assert.equal((await post('x'.repeat(65 * 1024))).status, 413);
  for (const b of ['null', '[]', '5', '"s"']) assert.equal((await post(b)).status, 400, b);
});
