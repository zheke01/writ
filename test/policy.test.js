import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generate, rawPublic } from '../src/keys.js';
import { validateMandate, signMandate, verifyMandate, mandateDigest } from '../src/mandate.js';
import { evaluate } from '../src/policy.js';

const HOUR = 3600e3;
const DAY = 24 * HOUR;

function mandateFor(userKeys, overrides = {}) {
  const now = Date.now();
  return {
    id: 'm-1',
    issuer_key: rawPublic(userKeys.publicKey),
    agent_key: 'AGENTKEYAGENTKEYAGENTKEYAGENTKEYAGENTKEY0',
    issued_at: new Date(now).toISOString(),
    not_after: new Date(now + 2 * HOUR).toISOString(),
    authorization_details: [
      { type: 'email', actions: ['list', 'send'], locations: ['http://localhost:4001'],
        constraints: { recipient_domain: 'acme-customer.com', max_total: 10, max_per_subject: 1,
          time_window: { until: new Date(now + DAY).toISOString() } } },
      { type: 'crm', actions: ['read'], locations: ['http://localhost:4002'], constraints: {} },
    ],
    ...overrides,
  };
}

const emailReq = (over = {}) => ({
  location: 'http://localhost:4001', type: 'email', action: 'send',
  recipient: 'a@acme-customer.com', ...over,
});

test('allows send to a recipient in the granted domain', () => {
  const m = mandateFor(generate());
  assert.deepEqual(evaluate(m, emailReq(), { total: {}, perSubject: {} }), { allow: true, clause: null, reason: null });
});

test('recipient_domain: other domains and lookalikes are denied', () => {
  const m = mandateFor(generate());
  const counters = { total: {}, perSubject: {} };
  for (const recipient of ['ops@acme-billing-support.net', 'x@evilacme-customer.com',
    'x@acme-customer.com.evil.io', 'acme-customer.com']) {
    const r = evaluate(m, emailReq({ recipient }), counters);
    assert.equal(r.allow, false, recipient);
    assert.equal(r.clause, 'email.recipient_domain', recipient);
    assert.match(r.reason, /^clause email\.recipient_domain: /);
  }
});

test('recipient_domain compares the domain case-insensitively', () => {
  const m = mandateFor(generate());
  assert.equal(evaluate(m, emailReq({ recipient: 'A@ACME-Customer.COM' }), { total: {}, perSubject: {} }).allow, true);
});

test('crm export is denied by actions with granted list in reason', () => {
  const m = mandateFor(generate());
  const r = evaluate(m, { location: 'http://localhost:4002', type: 'crm', action: 'export' },
    { total: {}, perSubject: {} });
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'crm.actions');
  assert.equal(r.reason, 'clause crm.actions: action "export" not granted (granted: read)');
});

test('max_per_subject: second send to same subject is denied', () => {
  const m = mandateFor(generate());
  const counters = { total: { 'm-1:email': 1 }, perSubject: { 'm-1:email:a@acme-customer.com': 1 } };
  const r = evaluate(m, emailReq(), counters);
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.max_per_subject');
});

test('max_per_subject key is the lowercased recipient', () => {
  const m = mandateFor(generate());
  const counters = { total: { 'm-1:email': 1 }, perSubject: { 'm-1:email:a@acme-customer.com': 1 } };
  assert.equal(evaluate(m, emailReq({ recipient: 'A@acme-customer.com' }), counters).clause, 'email.max_per_subject');
});

test('max_total: 11th distinct subject is denied', () => {
  const m = mandateFor(generate());
  const counters = { total: { 'm-1:email': 10 }, perSubject: {} };
  const r = evaluate(m, emailReq({ recipient: 'new@acme-customer.com' }), counters);
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.max_total');
});

test('time_window: request after until is denied', () => {
  const m = mandateFor(generate());
  const after = Date.parse(m.authorization_details[0].constraints.time_window.until) + 1;
  const r = evaluate(m, emailReq(), { total: {}, perSubject: {} }, after);
  assert.equal(r.allow, false);
  assert.equal(r.clause, 'email.time_window');
});

test('unknown constraint is a closed-schema violation', () => {
  const m = mandateFor(generate());
  m.authorization_details[0].constraints.cc_allowed = true;
  const r = validateMandate(m);
  assert.equal(r.ok, false);
  assert.equal(r.clause, 'schema.unknown_field');
});

test('not_after more than 24h after issued_at is rejected', () => {
  const userKeys = generate();
  const m = mandateFor(userKeys);
  m.not_after = new Date(Date.parse(m.issued_at) + 25 * HOUR).toISOString();
  const r = validateMandate(m);
  assert.equal(r.ok, false);
  assert.equal(r.clause, 'schema.not_after');
});

test('verify: valid mandate passes', () => {
  const userKeys = generate();
  const signed = signMandate(mandateFor(userKeys), userKeys.privateKey);
  assert.equal(verifyMandate(signed, rawPublic(userKeys.publicKey)).ok, true);
});

test('verify: expired mandate is rejected', () => {
  const userKeys = generate();
  const now = Date.now();
  const m = mandateFor(userKeys, {
    issued_at: new Date(now - 2 * HOUR).toISOString(),
    not_after: new Date(now - HOUR).toISOString(),
  });
  const r = verifyMandate(signMandate(m, userKeys.privateKey), rawPublic(userKeys.publicKey));
  assert.deepEqual([r.ok, r.reason], [false, 'mandate expired']);
});

test('verify: tampered mandate field fails signature', () => {
  const userKeys = generate();
  const signed = signMandate(mandateFor(userKeys), userKeys.privateKey);
  signed.mandate.authorization_details[0].constraints.max_total = 1000;
  const r = verifyMandate(signed, rawPublic(userKeys.publicKey));
  assert.deepEqual([r.ok, r.reason], [false, 'bad signature']);
});

test('verify: mandate from an untrusted issuer is rejected', () => {
  const userKeys = generate();
  const other = generate();
  const signed = signMandate(mandateFor(userKeys), userKeys.privateKey);
  const r = verifyMandate(signed, rawPublic(other.publicKey));
  assert.equal(r.ok, false);
});

test('mandateDigest is sha-256 structured field over canonical {mandate, sig}', () => {
  const userKeys = generate();
  const signed = signMandate(mandateFor(userKeys), userKeys.privateKey);
  assert.match(mandateDigest(signed), /^sha-256=:[A-Za-z0-9+/]+={0,2}:$/);
  assert.notEqual(mandateDigest(signed), mandateDigest({ ...signed, sig: 'x' }));
});

test('no authorization for the request type -> scope.no_type', () => {
  const m = mandateFor(generate());
  const r = evaluate(m, { location: 'http://localhost:4003', type: 'sms', action: 'send' },
    { total: {}, perSubject: {} });
  assert.equal(r.clause, 'scope.no_type');
});

test('location not granted -> <type>.location', () => {
  const m = mandateFor(generate());
  const r = evaluate(m, emailReq({ location: 'http://evil.example' }), { total: {}, perSubject: {} });
  assert.equal(r.clause, 'email.location');
});

test('time_window: unparseable until fails closed', () => {
  const m = mandateFor(generate());
  m.authorization_details[0].constraints.time_window.until = 'not-a-date';
  assert.equal(evaluate(m, emailReq(), { total: {}, perSubject: {} }).clause, 'email.time_window');
});

test('list ignores recipient and caps; time_window still applies; send without recipient denies', () => {
  const m = mandateFor(generate());
  const full = { total: { 'm-1:email': 10 }, perSubject: {} };
  assert.equal(evaluate(m, emailReq({ action: 'list', recipient: undefined }), full).allow, true);
  const closed = { ...m.authorization_details[0].constraints, time_window: { until: new Date(Date.now() - 1000).toISOString() } };
  const m2 = { ...m, authorization_details: [{ ...m.authorization_details[0], constraints: closed }] };
  assert.equal(evaluate(m2, emailReq({ action: 'list', recipient: undefined }), { total: {}, perSubject: {} }).clause, 'email.time_window');
  assert.equal(evaluate(m, emailReq({ recipient: undefined }), { total: {}, perSubject: {} }).clause, 'email.recipient_domain');
  const noDomain = { ...m, authorization_details: [{ ...m.authorization_details[0], constraints: { max_per_subject: 1 } }] };
  assert.equal(evaluate(noDomain, emailReq({ recipient: undefined }), { total: {}, perSubject: {} }).clause, 'email.max_per_subject');
});

test('recipient must be one plain address: comma lists, display names and whitespace deny', () => {
  const m = mandateFor(generate());
  for (const recipient of ['evil@evil.io, a@acme-customer.com', 'a@acme-customer.com,evil@evil.io',
    'Name <a@acme-customer.com>', ' a@acme-customer.com', 'a@acme-customer.com ', 'a b@acme-customer.com', 'a@acme-customer.com;b@evil.io']) {
    const r = evaluate(m, emailReq({ recipient }), { total: {}, perSubject: {} });
    assert.equal(r.clause, 'email.recipient_domain', recipient);
    assert.match(r.reason, /is not a single address/);
  }
});

test('verify: issued_at in 2099 is denied even within a 24h span', () => {
  const userKeys = generate();
  const m = mandateFor(userKeys, {
    issued_at: '2099-01-01T00:00:00.000Z', not_after: '2099-01-01T23:00:00.000Z',
  });
  const r = verifyMandate(signMandate(m, userKeys.privateKey), rawPublic(userKeys.publicKey));
  assert.deepEqual([r.ok, r.reason], [false, 'mandate issued in the future']);
});

test('verify: not_after 25h ahead is denied, 23h ahead passes; now is injectable', () => {
  const userKeys = generate();
  const now = Date.now();
  const at = (h) => mandateFor(userKeys, { not_after: new Date(now + h * HOUR).toISOString() });
  const pub = rawPublic(userKeys.publicKey);
  assert.equal(verifyMandate(signMandate(at(25), userKeys.privateKey), pub).ok, false);
  assert.equal(verifyMandate(signMandate(at(23), userKeys.privateKey), pub).ok, true);
  // a clock a day later sees the 23h mandate as expired
  assert.equal(verifyMandate(signMandate(at(23), userKeys.privateKey), pub, now + DAY).reason, 'mandate expired');
});
