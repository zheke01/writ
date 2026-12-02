// Signing client: every request carries the user-signed mandate and an agent-signed RFC 9421 signature.
import crypto from 'node:crypto';
import { canon } from './canon.js';
import { contentDigest, signRequest } from './sig.js';
import { mandateDigest } from './mandate.js';

export async function signedFetch(url, { method, body }, { signedMandate, agentPrivateKey, agentKeyRaw }) {
  const buf = Buffer.from(body === undefined ? '' : JSON.stringify(body));
  const headers = {
    'content-digest': contentDigest(buf),
    'writ-mandate': Buffer.from(canon(signedMandate)).toString('base64url'),
    'writ-mandate-digest': mandateDigest(signedMandate),
  };
  const now = Math.floor(Date.now() / 1000);
  const sig = signRequest({
    method, url, headers, privateKey: agentPrivateKey, keyid: agentKeyRaw,
    nonce: crypto.randomBytes(12).toString('base64url'), created: now, expires: now + 60,
  });
  if (body !== undefined) headers['content-type'] = 'application/json';
  try {
    const r = await fetch(url, { method, headers: { ...headers, ...sig }, body: body === undefined ? undefined : buf });
    const text = await r.text();
    let json; try { json = JSON.parse(text); } catch { json = { decision: 'error', reason: `non-JSON response: ${text.slice(0, 200)}` }; }
    return { status: r.status, json };
  } catch (e) {
    return { status: 0, json: { decision: 'error', reason: String(e.cause?.message ?? e.message) } };
  }
}
