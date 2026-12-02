// Verifier pipeline + shared HTTP shell for the services. Local, public-key-only; every decision is receipted.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { canon } from './canon.js';
import { publicFromRaw } from './keys.js';
import { contentDigest, verifyRequest } from './sig.js';
import { mandateDigest, verifyMandate } from './mandate.js';
import { evaluate } from './policy.js';
import { appendReceipt } from './receipts.js';

const HEADERS = ['writ-mandate', 'writ-mandate-digest', 'content-digest', 'signature', 'signature-input'];
const MAX_LIFETIME_S = 300, SKEW_S = 5;

export function createVerifier({ type, location, trustedUserRaw, servicePrivateKey, serviceKeyRaw, receiptsPath }) {
  // shortcut: nonces/revocations/counters are in memory, lost on restart; persist them before production.
  const nonces = new Set(), revoked = new Set(), counters = { total: {}, perSubject: {} };

  function check(req, bodyBuf, { action, recipient } = {}) {
    const url = location + req.url;
    let digest = 'none';
    const decide = (allow, status, reason) => {
      appendReceipt(receiptsPath, {
        mandate_digest: digest,
        request_digest: contentDigest(Buffer.from(canon({ method: req.method, url, body: contentDigest(bodyBuf) }))),
        decision: allow ? 'allow' : 'deny', reason: reason ?? 'ok', service: type,
      }, servicePrivateKey, serviceKeyRaw);
      return { allow, status, reason };
    };
    const deny = (status, reason) => decide(false, status, reason);
    const h = req.headers;

    if (HEADERS.some(n => typeof h[n] !== 'string')) return deny(401, 'missing writ headers');
    let signed;
    try { signed = JSON.parse(Buffer.from(h['writ-mandate'], 'base64url').toString('utf8')); } catch {}
    if (signed === null || typeof signed !== 'object') return deny(401, 'malformed writ-mandate');
    digest = mandateDigest(signed);
    if (digest !== h['writ-mandate-digest']) return deny(401, 'mandate digest mismatch');

    // Reject repeated params and take the one keyid, so the key we verify with is the key we later compare.
    const input = h['signature-input'];
    const names = [...input.matchAll(/;([a-z]+)=/g)].map(m => m[1]);
    const keyids = [...input.matchAll(/;keyid="([^"]*)"/g)];
    if (new Set(names).size !== names.length || keyids.length !== 1) return deny(401, 'malformed signature-input');
    let publicKey;
    try { publicKey = publicFromRaw(keyids[0][1]); } catch { return deny(401, 'unknown keyid'); }
    const v = verifyRequest({ method: req.method, url, headers: h, publicKey });
    if (!v.ok) return deny(401, v.reason);

    if (v.params.keyid !== signed.mandate?.agent_key) return deny(403, 'mandate names a different agent key');
    const m = verifyMandate(signed, trustedUserRaw);
    if (!m.ok) return deny(403, m.reason);
    const mandate = signed.mandate;
    if (revoked.has(mandate.id)) return deny(403, 'mandate revoked');

    // verifyRequest accepts absent expires/nonce, so require them here (fail closed).
    const { created, expires, nonce } = v.params, now = Date.now() / 1000;
    if (!Number.isInteger(created) || !Number.isInteger(expires) || typeof nonce !== 'string' || !nonce)
      return deny(401, 'malformed signature-input');
    if (created > now + SKEW_S || !(now < expires) || expires - created > MAX_LIFETIME_S)
      return deny(401, 'signature expired');
    const nonceKey = `${v.params.keyid}:${nonce}`;
    if (nonces.has(nonceKey)) return deny(401, 'nonce already seen');
    nonces.add(nonceKey);
    if (h['content-digest'] !== contentDigest(bodyBuf)) return deny(401, 'content-digest mismatch');

    const r = evaluate(mandate, { location, type, action, recipient }, counters, new Date());
    if (!r.allow) return deny(403, r.reason);
    if (action === 'send') { // only sends are metered (see policy.js)
      const totalKey = `${mandate.id}:${type}`;
      const k = `${totalKey}:${recipient?.toLowerCase()}`;
      counters.total[totalKey] = (counters.total[totalKey] ?? 0) + 1;
      counters.perSubject[k] = (counters.perSubject[k] ?? 0) + 1;
    }
    return decide(true, 200, null);
  }

  function revoke({ revoke: id, sig } = {}) {
    let good = false;
    try {
      good = typeof id === 'string' && crypto.verify(null, Buffer.from(canon({ revoke: id })),
        publicFromRaw(trustedUserRaw), Buffer.from(sig, 'base64'));
    } catch {}
    if (!good) return { ok: false, reason: 'bad signature' };
    revoked.add(id);
    appendReceipt(receiptsPath, {
      mandate_digest: 'none', request_digest: contentDigest(Buffer.from(canon({ revoke: id }))),
      decision: 'revoke', reason: `revoked ${id}`, service: type,
    }, servicePrivateKey, serviceKeyRaw);
    return { ok: true, reason: null };
  }

  return { check, revoke };
}

// Shared shell. route(method, url, bodyBuf) -> {action, recipient?, respond()} | null (404) | {status} (400).
export function serve({ type, port, keysPath, receiptsPath, route }) {
  // shortcut: demo keys share one file; production gives each service its own key file.
  const all = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  const trustedUserRaw = all.user.pub, own = { priv: all[type].priv, pub: all[type].pub };
  fs.mkdirSync(path.dirname(receiptsPath), { recursive: true });
  let verifier;
  const send = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('error', () => res.destroy());
    req.on('end', () => {
      try {
        const body = Buffer.concat(chunks);
        // Location is this service's own origin, never taken from the request.
        verifier ??= createVerifier({
          type, location: `http://localhost:${server.address().port}`, trustedUserRaw,
          servicePrivateKey: crypto.createPrivateKey(own.priv), serviceKeyRaw: own.pub, receiptsPath,
        });
        const { pathname } = new URL(req.url, 'http://x');
        if (req.method === 'GET' && pathname === '/writ/receipts')
          return send(res, 200, fs.existsSync(receiptsPath) ? JSON.parse(fs.readFileSync(receiptsPath, 'utf8')) : []);
        if (req.method === 'POST' && pathname === '/writ/revoke') {
          let r = { ok: false, reason: 'bad body' };
          try { r = verifier.revoke(JSON.parse(body.toString('utf8'))); } catch {}
          return send(res, r.ok ? 200 : 401, r.ok ? { revoked: true } : { error: r.reason });
        }
        const r = route(req.method, req.url, body);
        if (!r) return send(res, 404, { error: 'not found' });
        if (r.status) return send(res, r.status, { error: r.error });
        const d = verifier.check(req, body, r);
        if (!d.allow) return send(res, d.status, { decision: 'deny', reason: d.reason });
        const out = r.respond();
        send(res, out.status ?? 200, out.body);
      } catch (e) {
        send(res, 500, { error: 'internal error' });
      }
    });
  });
  return server.listen(port);
}
