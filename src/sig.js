// RFC 9421 subset: fixed covered components, label "writ", Ed25519.
import crypto from 'node:crypto';

const COVERED = ['@method', '@target-uri', 'content-digest', 'writ-mandate-digest'];

export const contentDigest = (buf) =>
  `sha-256=:${crypto.createHash('sha256').update(buf).digest('base64')}:`;

export const paramsString = (names, { created, expires, nonce, keyid } = {}) =>
  `(${names.map(n => `"${n}"`).join(' ')})` +
  (created !== undefined ? `;created=${created}` : '') +
  (expires !== undefined ? `;expires=${expires}` : '') +
  (nonce !== undefined ? `;nonce="${nonce}"` : '') +
  (keyid !== undefined ? `;keyid="${keyid}"` : '');

export const signatureBase = (components, paramsStr) =>
  components.map(([n, v]) => `"${n}": ${v}\n`).join('') +
  `"@signature-params": ${paramsStr}`;

function componentValues({ method, url, headers }) {
  return COVERED.map(n => [n, n === '@method' ? method.toUpperCase()
    : n === '@target-uri' ? url : headers[n]]);
}

export function signRequest({ method, url, headers, privateKey, keyid, nonce, created, expires }) {
  const comps = componentValues({ method, url, headers });
  if (comps.some(([, v]) => v === undefined)) throw new Error('missing covered header');
  const params = paramsString(COVERED, { created, expires, nonce, keyid });
  const sig = crypto.sign(null, Buffer.from(signatureBase(comps, params)), privateKey);
  return { 'signature-input': `writ=${params}`, signature: `writ=:${sig.toString('base64')}:` };
}

const INPUT_RE = /^writ=\(((?:"[^"]*"(?: "[^"]*")*)?)\)((?:;[a-z]+=(?:\d+|"[^"]*"))*)$/;

export function verifyRequest({ method, url, headers, publicKey }) {
  const input = headers['signature-input'], sig = headers.signature;
  if (!input || !sig) return { ok: false, reason: 'missing signature headers' };
  const m = INPUT_RE.exec(input);
  const sm = /^writ=:([A-Za-z0-9+/]+={0,2}):$/.exec(sig);
  if (!m || !sm) return { ok: false, reason: 'malformed signature-input' };
  const names = m[1] ? m[1].split(' ').map(s => s.slice(1, -1)) : [];
  const params = {};
  for (const [, k, q, n] of m[2].matchAll(/;([a-z]+)=(?:"([^"]*)"|(\d+))/g)) params[k] = q ?? Number(n);
  if (names.join(' ') !== COVERED.join(' ')) return { ok: false, reason: 'covered components mismatch', params };
  const comps = componentValues({ method, url, headers });
  if (comps.some(([, v]) => v === undefined)) return { ok: false, reason: 'bad signature', params };
  // Rebuild with the signer's own params text so ordering/format can't drift.
  const base = signatureBase(comps, `(${m[1]})${m[2]}`);
  let ok = false;
  try { ok = crypto.verify(null, Buffer.from(base), publicKey, Buffer.from(sm[1], 'base64')); } catch {}
  return ok ? { ok: true, params } : { ok: false, reason: 'bad signature', params };
}
