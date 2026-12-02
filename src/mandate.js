// Mandate: a user-signed, closed-schema grant of agent authority. Signed over canon(mandate).
import crypto from 'node:crypto';
import { canon } from './canon.js';
import { publicFromRaw } from './keys.js';
import { contentDigest } from './sig.js';

const TOP = ['id', 'issuer_key', 'agent_key', 'issued_at', 'not_after', 'authorization_details'];
const DETAIL = ['type', 'actions', 'locations', 'constraints'];
const CONSTRAINT = ['recipient_domain', 'max_total', 'max_per_subject', 'time_window'];
const CONSTRAINT_TYPES = { recipient_domain: 'string', max_total: 'number', max_per_subject: 'number' };
const DAY_MS = 24 * 3600e3;
const SKEW_MS = 60e3;

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const strArr = (v) => Array.isArray(v) && v.every(x => typeof x === 'string');
const fail = (clause, reason) => ({ ok: false, clause, reason: `clause ${clause}: ${reason}` });

function closed(obj, allowed, where) {
  const extra = Object.keys(obj).find(k => !allowed.includes(k));
  return extra === undefined ? null : fail('schema.unknown_field', `unknown field "${extra}" in ${where}`);
}

export function validateMandate(m) {
  if (!isObj(m)) return fail('schema.type', 'mandate must be an object');
  const top = closed(m, TOP, 'mandate');
  if (top) return top;
  // NaN (unparseable dates) fails this comparison too.
  if (!(Date.parse(m.not_after) - Date.parse(m.issued_at) <= DAY_MS))
    return fail('schema.not_after', 'not_after must be within 24h of issued_at');
  if (!Array.isArray(m.authorization_details)) return fail('schema.type', 'authorization_details must be an array');
  for (const [i, d] of m.authorization_details.entries()) {
    const where = `authorization_details[${i}]`;
    if (!isObj(d)) return fail('schema.type', `${where} must be an object`);
    const extra = closed(d, DETAIL, where);
    if (extra) return extra;
    if (typeof d.type !== 'string' || !strArr(d.actions) || !strArr(d.locations) || !isObj(d.constraints))
      return fail('schema.type', `${where} has a field of the wrong type`);
    const c = d.constraints;
    const cExtra = closed(c, CONSTRAINT, `${where}.constraints`);
    if (cExtra) return cExtra;
    for (const [k, t] of Object.entries(CONSTRAINT_TYPES))
      if (c[k] !== undefined && typeof c[k] !== t) return fail('schema.type', `${where}.constraints.${k} must be a ${t}`);
    if (c.time_window !== undefined) {
      const tw = c.time_window;
      if (!isObj(tw)) return fail('schema.type', `${where}.constraints.time_window must be an object`);
      const twExtra = closed(tw, ['until'], `${where}.constraints.time_window`);
      if (twExtra) return twExtra;
      if (typeof tw.until !== 'string' || Number.isNaN(Date.parse(tw.until)))
        return fail('schema.type', `${where}.constraints.time_window.until must be a date`);
    }
  }
  return { ok: true };
}

export const signMandate = (mandate, userPrivateKey) =>
  ({ mandate, sig: crypto.sign(null, Buffer.from(canon(mandate)), userPrivateKey).toString('base64') });

export function verifyMandate({ mandate, sig }, trustedUserRaw, now = Date.now()) {
  if (!isObj(mandate) || mandate.issuer_key !== trustedUserRaw) return { ok: false, reason: 'untrusted issuer' };
  let good = false;
  try {
    good = crypto.verify(null, Buffer.from(canon(mandate)), publicFromRaw(trustedUserRaw), Buffer.from(sig, 'base64'));
  } catch {}
  if (!good) return { ok: false, reason: 'bad signature' };
  const v = validateMandate(mandate);
  if (!v.ok) return { ok: false, reason: v.reason };
  if (!(Date.parse(mandate.issued_at) <= now + SKEW_MS)) return { ok: false, reason: 'mandate issued in the future' };
  if (!(Date.parse(mandate.not_after) <= now + DAY_MS + SKEW_MS)) return { ok: false, reason: 'mandate not_after too far in future' };
  if (!(now < Date.parse(mandate.not_after))) return { ok: false, reason: 'mandate expired' };
  return { ok: true, reason: null };
}

export const mandateDigest = (signed) => contentDigest(Buffer.from(canon(signed)));
