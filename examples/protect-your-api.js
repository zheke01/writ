// A notes API that serves only requests a user-signed mandate allows. Run: node examples/protect-your-api.js
import fs from 'node:fs';
import http from 'node:http';
import { createVerifier, generate, rawPublic } from '../index.js';

const PORT = 4100, ORIGIN = `http://localhost:${PORT}`;
const { user } = JSON.parse(fs.readFileSync('.data/keys.json', 'utf8'));
const svc = generate(); // shortcut: fresh service key per run, a real API loads its own key from disk
const verifier = createVerifier({
  type: 'notes', location: ORIGIN, trustedUserRaw: user.pub,
  servicePrivateKey: svc.privateKey, serviceKeyRaw: rawPublic(svc.publicKey),
  receiptsPath: '.data/receipts-notes.json',
});
const notes = [];
const send = (res, status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));

http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const action = req.method === 'GET' ? 'read' : 'write';
    const d = verifier.check(req, body, { action });
    if (!d.allow) return send(res, d.status, { error: d.reason });
    if (action === 'write') {
      try { notes.push(JSON.parse(body)); } catch { return send(res, 400, { error: 'body must be JSON' }); }
    }
    send(res, 200, notes);
  });
}).listen(PORT, () => console.log(`notes API on ${ORIGIN}`));
