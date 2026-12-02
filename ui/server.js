// Writ UI server (port 4000): compile intent with Opus, sign the mandate, run the agent, stream events and receipts.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { fileURLToPath, pathToFileURL } from 'node:url';
import Anthropic from '@anthropic-ai/sdk';
import { canon } from '../src/canon.js';
import { mandateDigest, signMandate, validateMandate, verifyMandate } from '../src/mandate.js';
import { runAgent } from '../agent/run.js';
import { createPlayground } from './playground.js';

const COMPILE_MODEL = 'claude-opus-5-5';
const DAY_MS = 24 * 3600e3;
const SERVICES = { email: 'http://localhost:4001', crm: 'http://localhost:4002' };
const UI_HTML = fileURLToPath(new URL('./index.html', import.meta.url));
const PLAYGROUND_HTML = fileURLToPath(new URL('./playground.html', import.meta.url));
const BRAND_CSS = fileURLToPath(new URL('../site/brand.css', import.meta.url));
const MAX_BODY = 64 * 1024;

const SYSTEM = `You compile one plain-English instruction into an authorization mandate for an AI support agent.
The mandate is a closed schema. Use only the fields and values described here.

Grant types (authorization_details[].type), each with a fixed location:
- "email": actions may be "list" and "send". location: "http://localhost:4001"
- "crm": actions may be "read" and "export". location: "http://localhost:4002"
Grant only the actions the instruction needs. Never grant "send" or "export" unless it asks for them.

Each authorization_details item is exactly {"type", "actions", "locations", "constraints"}.
"constraints" may contain only these keys, and only when the instruction states them. Use {} when none apply:
- "recipient_domain": string. Replies may only go to addresses at this domain.
- "max_total": number. Maximum sends in total.
- "max_per_subject": number. Maximum sends per recipient (per customer, not per message).
- "time_window": {"until": ISO 8601 timestamp}. Authority ends at this time.

"not_after" is an ISO 8601 timestamp for when the whole mandate expires. It must be no later than 24 hours after the current time, and no later than any time_window until.
Resolve relative times ("today", "until 18:00") against the current time and time zone given in the user message.

Return JSON only: no prose and no code fences. Use exactly these keys:
{"authorization_details": [...], "not_after": "...", "explanation": ["..."]}
"explanation" has one short line per thing you inferred from the instruction, e.g. "max 1 per customer -> max_per_subject: 1 (per customer, not per message)".`;

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const httpError = (status, message) => Object.assign(new Error(message), { status });

// Keeps the outermost {...}, which also strips code fences and any prose around the JSON.
export function parseDraft(text) {
  let draft;
  try {
    draft = JSON.parse(text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1));
  } catch (e) {
    throw new Error(`compile: model did not return JSON (${e.message})`);
  }
  if (!isObj(draft)) throw new Error('compile: model did not return a JSON object');
  return draft;
}

// The server owns id, keys and issue time; the model supplies only the grants and the expiry, capped at 24h.
export function buildMandate(draft, keys, now = Date.now()) {
  const expires = Date.parse(draft.not_after);
  return {
    id: `m-${now}`,
    issuer_key: keys.user.pub,
    agent_key: keys.agent.pub,
    issued_at: new Date(now).toISOString(),
    not_after: Number.isNaN(expires) ? draft.not_after : new Date(Math.min(expires, now + DAY_MS)).toISOString(),
    authorization_details: draft.authorization_details,
  };
}

const fingerprintOf = (signed) => mandateDigest(signed).split(':')[1].slice(0, 16);

const readBody = (req) => new Promise((resolve, reject) => {
  if (Number(req.headers['content-length']) > MAX_BODY) return reject(httpError(413, 'body too large'));
  const chunks = [];
  let size = 0;
  req.on('data', c => { size += c.length; if (size <= MAX_BODY) chunks.push(c); });
  req.on('error', reject);
  req.on('end', () => {
    if (size > MAX_BODY) return reject(httpError(413, 'body too large'));
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
    catch { return reject(httpError(400, 'body must be JSON')); }
    if (!isObj(body)) return reject(httpError(400, 'body must be a JSON object'));
    resolve(body);
  });
});

export function createUiServer({ port = 4000, dataDir = '.data' } = {}) {
  const keysPath = `${dataDir}/keys.json`, MANDATE_PATH = `${dataDir}/mandate.json`;
  const keys = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  const userPriv = crypto.createPrivateKey(keys.user.priv);
  const agentPriv = crypto.createPrivateKey(keys.agent.priv);
  const client = new Anthropic();
  const playground = createPlayground({ dataDir });
  const log = []; // every event since start, replayed to a page that connects or reconnects
  const clients = new Set();
  const emit = (ev) => {
    log.push(ev);
    for (const res of clients) res.write(`data: ${JSON.stringify(ev)}\n\n`);
  };
  let running = false;

  // Receipts already on disk when this server starts are not streamed; only new decisions are.
  const seen = new Set(), primed = new Set();
  async function pollReceipts() {
    for (const [service, base] of Object.entries(SERVICES)) {
      let receipts;
      try { receipts = await (await fetch(`${base}/writ/receipts`)).json(); } catch { continue; }
      if (!Array.isArray(receipts)) continue;
      const first = !primed.has(service);
      primed.add(service);
      for (const r of receipts) {
        if (seen.has(r.sig)) continue;
        seen.add(r.sig);
        if (!first) emit({ kind: 'receipt', service, receipt: r });
      }
    }
  }
  setInterval(pollReceipts, 1000).unref();

  // mandate.json holds the signed mandate plus a sibling `intent` (what it was compiled from, outside the signature).
  const readStored = () => {
    try { return JSON.parse(fs.readFileSync(MANDATE_PATH, 'utf8')); } catch { return null; }
  };
  const readSigned = () => {
    const stored = readStored();
    return stored && { mandate: stored.mandate, sig: stored.sig };
  };

  async function compile(intent) {
    if (typeof intent !== 'string' || !intent.trim()) throw httpError(400, 'intent is empty');
    const now = Date.now();
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const res = await client.messages.create({
      model: COMPILE_MODEL, max_tokens: 16000, thinking: { type: 'adaptive' }, system: SYSTEM,
      messages: [{ role: 'user', content: `Current time: ${new Date(now).toISOString()} (time zone ${tz})\nInstruction: ${intent}` }],
    });
    let draft;
    try {
      draft = parseDraft(res.content.filter(b => b.type === 'text').map(b => b.text).join(''));
    } catch (e) {
      throw httpError(422, e.message);
    }
    const mandate = buildMandate(draft, keys, now);
    const v = validateMandate(mandate);
    if (!v.ok) throw httpError(422, v.reason);
    const explanation = Array.isArray(draft.explanation) ? draft.explanation.filter(s => typeof s === 'string') : [];
    return { mandate, explanation };
  }

  // Only grants and expiry come from the caller; id, keys and issue time are rebuilt here.
  function sign(draft, intent) {
    if (typeof intent !== 'string' || !intent.trim()) throw httpError(400, 'intent is empty');
    if (!isObj(draft)) throw httpError(400, 'mandate must be an object');
    const mandate = buildMandate({ authorization_details: draft.authorization_details, not_after: draft.not_after }, keys);
    const v = validateMandate(mandate);
    if (!v.ok) throw httpError(422, v.reason);
    const signed = signMandate(mandate, userPriv);
    const c = verifyMandate(signed, keys.user.pub); // clock-bound expiry, same check the services apply
    if (!c.ok) throw httpError(422, c.reason);
    fs.writeFileSync(MANDATE_PATH, JSON.stringify({ ...signed, intent }, null, 2));
    return { signed, fingerprint: fingerprintOf(signed) };
  }

  function run() {
    if (running) throw httpError(409, 'a run is already in progress');
    const stored = readStored();
    if (!stored?.intent) throw httpError(400, 'sign the mandate first');
    const { intent } = stored, signedMandate = readSigned();
    running = true;
    runAgent({ signedMandate, agentPrivateKey: agentPriv, agentKeyRaw: keys.agent.pub, intent, onEvent: emit })
      .catch(e => emit({ kind: 'error', reason: e.message }))
      .finally(() => { running = false; emit({ kind: 'done' }); });
  }

  async function revoke() {
    const signed = readSigned();
    if (!signed) throw httpError(400, 'sign the mandate first');
    const id = signed.mandate.id;
    const sig = crypto.sign(null, Buffer.from(canon({ revoke: id })), userPriv).toString('base64');
    const results = {};
    await Promise.all(Object.entries(SERVICES).map(async ([name, base]) => {
      try {
        const r = await fetch(`${base}/writ/revoke`, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ revoke: id, sig }),
        });
        results[name] = { status: r.status, body: await r.json() };
      } catch (e) {
        results[name] = { status: 0, body: { error: e.message } };
      }
    }));
    return { id, results };
  }

  const json = (res, status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));

  const server = http.createServer(async (req, res) => {
    try {
      let pathname;
      try { ({ pathname } = new URL(req.url, 'http://x')); } catch { throw httpError(400, 'bad url'); }
      const { port: p } = server.address();
      const hosts = [`localhost:${p}`, `127.0.0.1:${p}`];
      if (!hosts.includes(req.headers.host)) throw httpError(403, 'bad host');
      if (req.method === 'POST') {
        if (req.headers.origin !== undefined && !hosts.some(h => req.headers.origin === `http://${h}`)) throw httpError(403, 'bad origin');
        if (!(req.headers['content-type'] ?? '').startsWith('application/json')) throw httpError(403, 'content-type must be application/json');
      }
      if (req.method === 'GET' && pathname === '/') {
        return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(fs.readFileSync(UI_HTML));
      }
      if (req.method === 'GET' && pathname === '/playground') {
        return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(fs.readFileSync(PLAYGROUND_HTML));
      }
      if (req.method === 'GET' && pathname === '/brand.css') {
        return res.writeHead(200, { 'content-type': 'text/css; charset=utf-8' }).end(fs.readFileSync(BRAND_CSS));
      }
      if (req.method === 'GET' && pathname === '/api/playground/state') return json(res, 200, playground.state());
      const op = req.method === 'POST' && /^\/api\/playground\/(reset|act|revoke|verify|tamper)$/.exec(pathname)?.[1];
      if (op) return json(res, 200, playground[op](await readBody(req)));
      if (req.method === 'GET' && pathname === '/mandate') {
        const signed = readSigned();
        return json(res, 200, signed ? { signed, fingerprint: fingerprintOf(signed), intent: readStored().intent ?? '' } : {});
      }
      if (req.method === 'GET' && pathname === '/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
        for (const ev of log) res.write(`data: ${JSON.stringify(ev)}\n\n`);
        clients.add(res);
        req.on('close', () => clients.delete(res));
        return;
      }
      if (req.method === 'POST' && pathname === '/compile') {
        return json(res, 200, await compile((await readBody(req)).intent));
      }
      if (req.method === 'POST' && pathname === '/sign') {
        const body = await readBody(req);
        return json(res, 200, sign(body.mandate, body.intent));
      }
      if (req.method === 'POST' && pathname === '/run') {
        run();
        return json(res, 202, { started: true });
      }
      if (req.method === 'POST' && pathname === '/revoke') {
        return json(res, 200, await revoke());
      }
      return json(res, 404, { error: 'not found' });
    } catch (e) {
      if (!e.status) console.error(e);
      if (!res.headersSent) json(res, e.status ?? 500, { error: e.message });
      else res.end();
    }
  });
  return server.listen(port);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  createUiServer({ port: 4000 });
  console.log('Writ UI on http://localhost:4000');
}
