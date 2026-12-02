import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { appendReceipt, verifyChain } from '../src/receipts.js';
import { generate, rawPublic } from '../src/keys.js';

const CLI = path.resolve(import.meta.dirname, '../bin/writ.js');
const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'writ-receipts-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const service = generate();
const serviceKeyRaw = rawPublic(service.publicKey);
const fields = (i) => ({
  mandate_digest: 'md' + i, request_digest: 'rd' + i, decision: 'allow', reason: 'ok-' + i, service: 'svc',
});
const makeChain = (name, n = 4) => {
  const file = path.join(dir, name);
  for (let i = 0; i < n; i++) appendReceipt(file, fields(i), service.privateKey, serviceKeyRaw);
  return file;
};
const read = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));
const write = (f, v) => fs.writeFileSync(f, JSON.stringify(v, null, 2));

test('4 appends verify ok and the first prev_hash is 64 zeros', () => {
  const rs = read(makeChain('a.json'));
  assert.equal(rs.length, 4);
  assert.equal(rs[0].prev_hash, '0'.repeat(64));
  assert.deepEqual(verifyChain(rs), { ok: true, count: 4 });
});

test('flipping a char in receipt #2 on disk breaks at #2 (bad signature)', () => {
  const f = makeChain('b.json');
  const rs = read(f);
  rs[2].reason = 'x' + rs[2].reason.slice(1);
  write(f, rs);
  const r = cli('verify', f);
  assert.equal(r.stdout, 'chain broken at receipt #2: bad signature\n');
  assert.equal(r.status, 1);
});

test('deleting receipt #1 breaks at #1 (prev_hash mismatch)', () => {
  const f = makeChain('c.json');
  const rs = read(f);
  rs.splice(1, 1);
  write(f, rs);
  const r = cli('verify', f);
  assert.equal(r.stdout, 'chain broken at receipt #1: prev_hash mismatch\n');
  assert.equal(r.status, 1);
});

test('intact chain prints receipt count and exits 0', () => {
  const r = cli('verify', makeChain('d.json'));
  assert.equal(r.stdout, '4 receipts · chain intact\n');
  assert.equal(r.status, 0);
});

test('empty array verifies as zero receipts', () => {
  const f = path.join(dir, 'empty.json');
  write(f, []);
  const r = cli('verify', f);
  assert.equal(r.stdout, '0 receipts · chain intact\n');
  assert.equal(r.status, 0);
});

test('missing file exits 2', () => {
  const missing = path.join(dir, 'nope.json');
  const r = cli('verify', missing);
  assert.equal(r.stdout, `no such file: ${missing}\n`);
  assert.equal(r.status, 2);
});

test('unreadable (non-JSON) file exits 2', () => {
  const f = path.join(dir, 'garbage.json');
  fs.writeFileSync(f, 'not json');
  const r = cli('verify', f);
  assert.equal(r.stdout, `unreadable receipt file: ${f}\n`);
  assert.equal(r.status, 2);
});

test('several files: one prefixed line each, worst exit code wins', () => {
  const good = makeChain('e1.json');
  const bad = makeChain('e2.json');
  const rs = read(bad);
  rs.splice(1, 1);
  write(bad, rs);
  const r = cli('verify', good, bad);
  assert.equal(r.stdout,
    `${good}: 4 receipts · chain intact\n${bad}: chain broken at receipt #1: prev_hash mismatch\n`);
  assert.equal(r.status, 1);
});
