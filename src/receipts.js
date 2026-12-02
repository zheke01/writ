// Hash-chained, Ed25519-signed decision receipts stored as a JSON array.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { canon } from './canon.js';
import { publicFromRaw } from './keys.js';

const ZERO_HASH = '0'.repeat(64);
const hashOf = (receipt) => crypto.createHash('sha256').update(canon(receipt)).digest('hex');

export function appendReceipt(path, fields, servicePrivateKey, serviceKeyRaw) {
  const receipts = fs.existsSync(path) ? JSON.parse(fs.readFileSync(path, 'utf8')) : [];
  const prev = receipts[receipts.length - 1];
  const body = {
    ...fields,
    prev_hash: prev ? hashOf(prev) : ZERO_HASH,
    ts: new Date().toISOString(),
    service_key: serviceKeyRaw,
  };
  const receipt = { ...body, sig: crypto.sign(null, Buffer.from(canon(body)), servicePrivateKey).toString('base64') };
  receipts.push(receipt);
  // Write to a temp file and rename so a crash never leaves a half-written chain.
  const tmp = `${path}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(receipts, null, 2));
  fs.renameSync(tmp, path);
  return receipt;
}

function sigValid(receipt) {
  try {
    const { sig, ...body } = receipt;
    return crypto.verify(null, Buffer.from(canon(body)), publicFromRaw(receipt.service_key), Buffer.from(sig, 'base64'));
  } catch {
    return false;
  }
}

export function verifyChain(receipts) {
  const count = receipts.length;
  for (let i = 0; i < count; i++) {
    if (!sigValid(receipts[i])) return { ok: false, count, brokenAt: i, reason: 'bad signature' };
    const expected = i === 0 ? ZERO_HASH : hashOf(receipts[i - 1]);
    if (receipts[i]?.prev_hash !== expected) return { ok: false, count, brokenAt: i, reason: 'prev_hash mismatch' };
  }
  return { ok: true, count };
}
