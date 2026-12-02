import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canon } from '../src/canon.js';
import { contentDigest, signatureBase, paramsString, signRequest, verifyRequest } from '../src/sig.js';
import { generate, rawPublic, publicFromRaw } from '../src/keys.js';

test('rfc9421 B.2.6 vector', () => {
  const key = crypto.createPrivateKey({
    key: Buffer.from('MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF', 'base64'),
    format: 'der', type: 'pkcs8',
  });
  const comps = [
    ['date', 'Tue, 20 Apr 2021 02:07:55 GMT'], ['@method', 'POST'], ['@path', '/foo'],
    ['@authority', 'example.com'], ['content-type', 'application/json'], ['content-length', '18'],
  ];
  const params = paramsString(comps.map(c => c[0]), { created: 1618884473, keyid: 'test-key-ed25519' });
  const base = signatureBase(comps, params);
  assert.equal(base, [
    '"date": Tue, 20 Apr 2021 02:07:55 GMT', '"@method": POST', '"@path": /foo',
    '"@authority": example.com', '"content-type": application/json', '"content-length": 18',
    '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
  ].join('\n'));
  assert.equal(crypto.sign(null, Buffer.from(base), key).toString('base64'),
    'wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==');
});

test('canon sorts keys recursively', () => {
  assert.equal(canon({ b: 1, a: { d: 1, c: 2 } }), '{"a":{"c":2,"d":1},"b":1}');
  assert.equal(canon({ x: [{ b: 1, a: 2 }, 'q'] }), '{"x":[{"a":2,"b":1},"q"]}');
});

function signed(body = Buffer.from('{"a":1}')) {
  const { privateKey, publicKey } = generate();
  const url = 'http://localhost:3000/v1/charge?x=1';
  const headers = { 'content-digest': contentDigest(body), 'writ-mandate-digest': 'sha-256=:abc:' };
  const now = Math.floor(Date.now() / 1000);
  Object.assign(headers, signRequest({
    method: 'POST', url, headers, privateKey, keyid: 'k1', nonce: 'n1', created: now, expires: now + 60,
  }));
  return { privateKey, publicKey, url, headers, body };
}

test('sign/verify round trip', () => {
  const { publicKey, url, headers } = signed();
  const r = verifyRequest({ method: 'POST', url, headers, publicKey });
  assert.equal(r.ok, true);
  assert.equal(r.params.keyid, 'k1');
  assert.equal(r.params.nonce, 'n1');
  assert.match(headers['signature-input'], /^writ=\("@method" "@target-uri" "content-digest" "writ-mandate-digest"\);created=\d+;expires=\d+;nonce="n1";keyid="k1"$/);
  assert.match(headers.signature, /^writ=:[A-Za-z0-9+/=]+:$/);
});

test('tampered method/url/mandate digest fail verification', () => {
  const { publicKey, url, headers } = signed();
  assert.equal(verifyRequest({ method: 'GET', url, headers, publicKey }).reason, 'bad signature');
  assert.equal(verifyRequest({ method: 'POST', url: url + '&y=2', headers, publicKey }).reason, 'bad signature');
  assert.equal(verifyRequest({ method: 'POST', url, headers: { ...headers, 'writ-mandate-digest': 'sha-256=:zzz:' }, publicKey }).reason, 'bad signature');
  assert.equal(verifyRequest({ method: 'POST', url, headers, publicKey: generate().publicKey }).reason, 'bad signature');
});

test('body change breaks content-digest', () => {
  const A = Buffer.from('{"a":1}'), B = Buffer.from('{"a":2}');
  const { publicKey, url, headers } = signed(A);
  assert.notEqual(contentDigest(A), contentDigest(B));
  assert.equal(verifyRequest({ method: 'POST', url, headers, publicKey }).ok, true);
  assert.notEqual(headers['content-digest'], contentDigest(B));
});

test('missing headers -> missing signature headers', () => {
  const { publicKey, url } = signed();
  const r = verifyRequest({ method: 'POST', url, headers: {}, publicKey });
  assert.deepEqual([r.ok, r.reason], [false, 'missing signature headers']);
});

test('garbage signature-input -> malformed signature-input', () => {
  const { publicKey, url, headers } = signed();
  for (const bad of ['garbage', 'writ=(', 'other=("@method");created=1', 'writ=("@method");created=x']) {
    const r = verifyRequest({ method: 'POST', url, headers: { ...headers, 'signature-input': bad }, publicKey });
    assert.deepEqual([r.ok, r.reason], [false, 'malformed signature-input'], bad);
  }
});

test('different covered components -> covered components mismatch', () => {
  const { publicKey, url, headers } = signed();
  const r = verifyRequest({ method: 'POST', url, publicKey,
    headers: { ...headers, 'signature-input': 'writ=("@method" "content-digest");created=1' } });
  assert.deepEqual([r.ok, r.reason], [false, 'covered components mismatch']);
});

test('keys: raw public roundtrip', () => {
  const { privateKey, publicKey } = generate();
  const raw = rawPublic(publicKey);
  assert.match(raw, /^[A-Za-z0-9_-]{43}$/);
  const pub2 = publicFromRaw(raw);
  const sig = crypto.sign(null, Buffer.from('x'), privateKey);
  assert.equal(crypto.verify(null, Buffer.from('x'), pub2, sig), true);
});
