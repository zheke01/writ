import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseDraft, buildMandate } from '../ui/server.js';
import { validateMandate } from '../src/mandate.js';

const KEYS = { user: { pub: 'USERKEY' }, agent: { pub: 'AGENTKEY' } };
const NOW = Date.parse('2026-12-02T09:00:00Z');
const grant = (constraints = {}) => [{
  type: 'email', actions: ['list', 'send'], locations: ['http://localhost:4001'], constraints,
}];

test('fenced draft parses and builds a mandate that validates', () => {
  const draft = { authorization_details: grant({ recipient_domain: 'acme-customer.com', max_total: 10,
    max_per_subject: 1, time_window: { until: '2026-12-02T18:00:00Z' } }),
    not_after: '2026-12-02T18:00:00Z', explanation: ['max 10 replies -> max_total: 10'] };
  const parsed = parseDraft('```json\n' + JSON.stringify(draft) + '\n```');
  assert.deepEqual(validateMandate(buildMandate(parsed, KEYS, NOW)), { ok: true });
});

test('unknown constraint fails validation with schema.unknown_field', () => {
  const draft = parseDraft(JSON.stringify({ authorization_details: grant({ max_total: 3, bogus: 1 }),
    not_after: '2026-12-02T18:00:00Z' }));
  const v = validateMandate(buildMandate(draft, KEYS, NOW));
  assert.equal(v.ok, false);
  assert.equal(v.clause, 'schema.unknown_field');
});

test('non-JSON reply throws a clear error', () => {
  assert.throws(() => parseDraft('Sorry, I cannot help with that.'), /did not return JSON/);
});

test('not_after is capped at 24h from issue; server owns id and keys', () => {
  const m = buildMandate({ authorization_details: grant(), not_after: '2027-06-01T00:00:00Z',
    id: 'model-chosen', issuer_key: 'EVIL' }, KEYS, NOW);
  assert.equal(m.not_after, new Date(NOW + 24 * 3600e3).toISOString());
  assert.equal(m.id, `m-${NOW}`);
  assert.equal(m.issuer_key, 'USERKEY');
  assert.deepEqual(validateMandate(m), { ok: true });
});
