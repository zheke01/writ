import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { createPublicPlayground } from '../ui/public-playground.js';

const ORIGIN = 'https://writ-xi.vercel.app';
const J = { 'content-type': 'application/json' };
let server, base;
const post = (op, body = {}, headers = {}) => fetch(`${base}/api/playground/${op}`, { method: 'POST', headers: { ...J, ...headers }, body: JSON.stringify(body) });
const state = async (sid) => (await fetch(`${base}/api/playground/state`, { headers: sid ? { 'x-writ-session': sid } : {} })).json();

before(async () => {
  server = createPublicPlayground({ port: 0, rateLimit: 1000 });
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); server.closeAllConnections(); });

test('sessions are isolated', async () => {
  const a = await state(), b = await state();
  assert.notEqual(a.session, b.session);
  assert.match(a.session, /^[0-9a-f]{32}$/);
  const r = await post('act', { action: 'reply' }, { 'x-writ-session': a.session });
  assert.equal(r.headers.get('x-writ-session'), a.session);
  assert.equal((await r.json()).receipts.length, 1);
  assert.equal((await state(a.session)).receipts.length, 1);
  assert.equal((await state(b.session)).receipts.length, 0);
});

test('invalid or unknown session id creates a new session', async () => {
  for (const bad of ['../../etc', 'abc', '0'.repeat(32)]) {
    const s = await state(bad);
    assert.notEqual(s.session, bad);
    assert.match(s.session, /^[0-9a-f]{32}$/);
  }
});

test('CORS preflight from the allowed origin', async () => {
  const r = await fetch(`${base}/api/playground/act`, { method: 'OPTIONS', headers: { origin: ORIGIN, 'access-control-request-method': 'POST' } });
  assert.equal(r.status, 204);
  assert.equal(r.headers.get('access-control-allow-origin'), ORIGIN);
  assert.equal(r.headers.get('access-control-allow-headers'), 'content-type, x-writ-session');
  assert.equal(r.headers.get('access-control-expose-headers'), 'x-writ-session');
  assert.equal(r.headers.get('access-control-allow-methods'), 'GET, POST, OPTIONS');
  const other = await fetch(`${base}/api/playground/act`, { method: 'OPTIONS', headers: { origin: 'https://evil.example' } });
  assert.equal(other.headers.get('access-control-allow-origin'), null);
});

test('disallowed Origin POST is 403; allowed origin and no origin work', async () => {
  assert.equal((await post('reset', {}, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await post('reset', {}, { origin: ORIGIN })).status, 200);
  assert.equal((await post('reset')).status, 200);
});

test('same-origin POST is allowed; a foreign or malformed Origin is 403', async () => {
  const host = `127.0.0.1:${server.address().port}`;
  const rawReset = (origin) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: server.address().port, path: '/api/playground/reset', method: 'POST',
      headers: { ...J, host, origin, 'content-length': 2 } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', reject); req.end('{}');
  });
  assert.equal(await rawReset(`http://${host}`), 200);
  assert.equal(await rawReset('http://evil.example'), 403);
  assert.equal(await rawReset('not a url'), 403);
});

test('main UI routes do not exist; non-JSON and oversize bodies are refused', async () => {
  for (const p of ['/compile', '/run', '/sign', '/revoke', '/events']) {
    assert.equal((await fetch(base + p, { method: 'POST', headers: J, body: '{}' })).status, 404, p);
  }
  assert.equal((await fetch(`${base}/compile`)).status, 404);
  assert.equal((await fetch(`${base}/api/playground/reset`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' })).status, 415);
  assert.equal((await post('act', { action: 'reply', pad: 'x'.repeat(9000) })).status, 413);
  assert.match(await (await fetch(`${base}/playground`)).text(), /Try to break it/);
  assert.match(await (await fetch(`${base}/brand.css`)).text(), /--seal/);
});

test('receipt log is capped until reset', async () => {
  const { session } = await state();
  const h = { 'x-writ-session': session };
  let last;
  for (let i = 0; i < 45; i++) { last = await post('act', { action: 'colleagues' }, h); if (last.status !== 200) break; }
  assert.equal(last.status, 409);
  assert.equal((await post('reset', {}, h)).status, 200);
  assert.equal((await post('act', { action: 'reply' }, h)).status, 200);
});

test('per-IP rate limit returns 429 and is keyed on cf-connecting-ip', async () => {
  const small = createPublicPlayground({ port: 0, rateLimit: 5 });
  await once(small, 'listening');
  const url = `http://127.0.0.1:${small.address().port}/api/playground/state`;
  try {
    const h = { 'cf-connecting-ip': '203.0.113.9' };
    let last;
    for (let i = 0; i < 6; i++) last = await fetch(url, { headers: h });
    assert.equal(last.status, 429);
    assert.equal((await fetch(url, { headers: { 'cf-connecting-ip': '203.0.113.10' } })).status, 200);
  } finally { small.close(); small.closeAllConnections(); }
});
