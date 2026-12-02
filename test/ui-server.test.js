import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { createUiServer } from '../ui/server.js';

process.env.ANTHROPIC_API_KEY ||= 'test-key-never-used'; // /compile is never called in these tests
let server, base, port, dir, keys;
const JSON_H = { 'content-type': 'application/json' };
const grant = [{ type: 'email', actions: ['list'], locations: ['http://localhost:4001'], constraints: {} }];
const draft = (extra = {}) => JSON.stringify({
  intent: 'list tickets',
  mandate: { authorization_details: grant, not_after: new Date(Date.now() + 3600e3).toISOString(), ...extra },
});
const post = (p, body, headers = JSON_H) => fetch(base + p, { method: 'POST', headers, body });

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'writ-ui-'));
  spawnSync(process.execPath, ['scripts/keys.js', path.join(dir, 'keys.json')]);
  keys = JSON.parse(fs.readFileSync(path.join(dir, 'keys.json'), 'utf8'));
  server = createUiServer({ port: 0, dataDir: dir });
  await once(server, 'listening');
  port = server.address().port;
  base = `http://127.0.0.1:${port}`;
});
after(() => { server.close(); server.closeAllConnections(); fs.rmSync(dir, { recursive: true, force: true }); });

test('POST /sign from a foreign Origin is 403', async () => {
  const r = await post('/sign', draft(), { ...JSON_H, origin: 'http://evil.example' });
  assert.equal(r.status, 403);
  assert.ok((await r.json()).error);
});

test('POST /sign as text/plain is 403', async () => {
  const r = await post('/sign', draft(), { 'content-type': 'text/plain' });
  assert.equal(r.status, 403);
});

test('a foreign Host is 403 on GET and POST', async () => {
  // fetch forbids overriding Host, so use a raw http request
  const http = await import('node:http');
  const status = (method) => new Promise((res, rej) => {
    const q = http.request({ port, method, path: '/mandate', headers: { host: 'evil.example:4000', ...JSON_H } }, (r) => { r.resume(); res(r.statusCode); });
    q.on('error', rej).end(method === 'POST' ? '{}' : undefined);
  });
  assert.equal(await status('GET'), 403);
  assert.equal(await status('POST'), 403);
});

test('same-origin Origin is accepted', async () => {
  const r = await post('/sign', draft(), { ...JSON_H, origin: `http://localhost:${port}` });
  assert.equal(r.status, 200);
});

test('POST /sign ignores client id, keys and issued_at: server sets them', async () => {
  const r = await post('/sign', JSON.stringify({
    intent: 'list tickets',
    mandate: { id: 5, issuer_key: 'x', agent_key: 'y', issued_at: '2099-01-01T00:00:00.000Z',
      authorization_details: grant, not_after: new Date(Date.now() + 3600e3).toISOString() },
  }));
  assert.equal(r.status, 200);
  const { mandate } = (await r.json()).signed;
  assert.match(mandate.id, /^m-\d+$/);
  assert.equal(mandate.issuer_key, keys.user.pub);
  assert.equal(mandate.agent_key, keys.agent.pub);
  assert.ok(Date.parse(mandate.issued_at) < Date.now() + 1000);
});

test('POST /sign clamps a far-future not_after to 24h', async () => {
  const r = await post('/sign', draft({ not_after: '2099-01-01T00:00:00.000Z' }));
  assert.equal(r.status, 200);
  const { mandate } = (await r.json()).signed;
  assert.ok(Date.parse(mandate.not_after) <= Date.now() + 24 * 3600e3 + 1000);
});

test('GET // does not crash the server', async () => {
  const http = await import('node:http');
  const status = await new Promise((res, rej) => {
    http.request({ port, path: '//', headers: { host: `localhost:${port}` } }, (r) => { r.resume(); res(r.statusCode); }).on('error', rej).end();
  });
  assert.ok(status >= 400 && status < 500);
  assert.equal((await fetch(base + '/mandate')).status, 200);
});
