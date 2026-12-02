// PUBLIC PLAYGROUND: a demo sandbox, not the Writ UI. Each visitor gets an in-memory verifier with ephemeral keys
// (see ui/playground.js) in its own temp dir. It holds no secrets, reads no keys or mandates from disk, and makes no model calls.
// It deliberately does not import ui/server.js, so /compile, /run, /sign, /revoke and /events do not exist here.
// CSRF is not a concern: a sandbox holds no privileged state, so a forged cross-site request can only poke a throwaway demo.
// The Origin check on POST exists to stop other sites from burning a visitor's rate limit, not to protect anything.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPlayground } from './playground.js';

const file = (rel) => fileURLToPath(new URL(rel, import.meta.url));
const PAGES = { '/playground': [file('./playground.html'), 'text/html'], '/brand.css': [file('../site/brand.css'), 'text/css'] };
const SID = /^[0-9a-f]{32}$/;
const OPS = /^\/api\/playground\/(state|reset|act|revoke|verify|tamper)$/;
const MAX_BODY = 8 * 1024, MAX_RECEIPTS = 200, COLLEAGUES = 5; // the biggest single action adds 5 receipts
const list = (v) => (v ?? '').split(',').map(x => x.trim()).filter(Boolean);
const httpError = (status, message) => Object.assign(new Error(message), { status });
// The page served at <host>/playground calls <host>/api itself, so its Origin is the server's own host. A malformed Origin is not same-origin.
const sameHost = (origin, host) => { try { return new URL(origin).host === host; } catch { return false; } };

export function createPublicPlayground({
  port = 8787, allowedOrigins = ['https://writ-xi.vercel.app'], publicHosts = [],
  maxSessions = 200, idleMs = 30 * 60e3, rateLimit = 60, root = path.join(os.tmpdir(), 'writ-public'),
} = {}) {
  const sessions = new Map(); // sid -> { pg, dir, last }; Map order is LRU order (touch = delete + set)
  const hits = new Map(); // ip -> { start, n } fixed one-minute window

  const drop = (sid) => { fs.rmSync(path.join(root, sid), { recursive: true, force: true }); sessions.delete(sid); };
  const sweep = () => { for (const [sid, v] of sessions) if (Date.now() - v.last > idleMs) drop(sid); };

  function session(header) {
    sweep();
    let sid = header;
    if (!SID.test(sid ?? '') || !sessions.has(sid)) {
      sid = crypto.randomBytes(16).toString('hex');
      while (sessions.size >= maxSessions) drop(sessions.keys().next().value);
      sessions.set(sid, { pg: createPlayground({ dataDir: path.join(root, sid) }) });
    }
    const v = sessions.get(sid);
    v.last = Date.now();
    sessions.delete(sid); sessions.set(sid, v);
    return { sid, pg: v.pg };
  }

  function limited(ip) {
    const now = Date.now();
    for (const [k, v] of hits) if (now - v.start >= 60e3) hits.delete(k);
    const h = hits.get(ip) ?? (hits.set(ip, { start: now, n: 0 }), hits.get(ip));
    return ++h.n > rateLimit;
  }

  const readBody = (req) => new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) reject(httpError(413, 'body too large')); // keep draining (not destroy) so the 413 reaches the client
      else chunks.push(c);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        const b = text ? JSON.parse(text) : {};
        if (b === null || typeof b !== 'object' || Array.isArray(b)) throw 0;
        resolve(b);
      } catch { reject(httpError(400, 'body must be a JSON object')); }
    });
    req.on('error', reject);
  });

  const server = http.createServer(async (req, res) => {
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, { 'content-type': type });
      res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    };
    try {
      const { pathname } = new URL(req.url, 'http://x');
      const origin = req.headers.origin;
      // shortcut: x-forwarded-for / cf-connecting-ip are client-controlled unless a trusted proxy (tunnel) sets them; fine for a demo.
      const ip = req.headers['cf-connecting-ip'] ?? req.headers['x-forwarded-for']?.split(',')[0].trim() ?? req.socket.remoteAddress;
      res.setHeader('vary', 'Origin');
      if (origin !== undefined && allowedOrigins.includes(origin)) {
        res.setHeader('access-control-allow-origin', origin);
        res.setHeader('access-control-allow-headers', 'content-type, x-writ-session');
        res.setHeader('access-control-expose-headers', 'x-writ-session');
        res.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS');
      }
      if (publicHosts.length && !publicHosts.includes(req.headers.host)) throw httpError(403, 'bad host');
      if (req.method === 'OPTIONS') return void res.writeHead(204).end();
      if (limited(ip)) throw httpError(429, 'rate limit: 60 requests per minute');
      if (req.method === 'POST' && origin !== undefined && !allowedOrigins.includes(origin) && !sameHost(origin, req.headers.host)) throw httpError(403, 'bad origin');

      if (req.method === 'GET' && PAGES[pathname]) {
        const [f, type] = PAGES[pathname];
        return send(200, fs.readFileSync(f), `${type}; charset=utf-8`);
      }
      const op = OPS.exec(pathname)?.[1];
      if (!op) throw httpError(404, 'not found');
      if (req.method !== (op === 'state' ? 'GET' : 'POST')) throw httpError(405, 'method not allowed');
      let body = {};
      if (req.method === 'POST') {
        if (!(req.headers['content-type'] ?? '').startsWith('application/json')) throw httpError(415, 'content-type must be application/json');
        body = await readBody(req);
      }
      const { sid, pg } = session(req.headers['x-writ-session']);
      if (op === 'act' && pg.state().receipts.length > MAX_RECEIPTS - COLLEAGUES) throw httpError(409, 'receipt log is full: reset the sandbox');
      res.setHeader('x-writ-session', sid);
      return send(200, { ...pg[op](body), session: sid });
    } catch (e) {
      if (!e.status) console.error(e);
      if (!res.headersSent) send(e.status ?? 500, { error: e.status ? e.message : 'internal error' });
    }
  });

  server.on('close', () => { for (const sid of [...sessions.keys()]) drop(sid); clearInterval(timer); });
  const timer = setInterval(sweep, 60e3).unref();
  server.listen(port, '0.0.0.0');
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createPublicPlayground({
    port: Number(process.env.PORT ?? 8787),
    allowedOrigins: process.env.ALLOWED_ORIGINS ? list(process.env.ALLOWED_ORIGINS) : undefined,
    publicHosts: list(process.env.PUBLIC_HOSTS),
  });
  server.on('listening', () => console.log(`Writ public playground on 0.0.0.0:${server.address().port}`));
}
