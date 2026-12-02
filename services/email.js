// Email service (port 4001). Routes are only reached after the verifier allows the request.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '../src/verifier.js';

export function createEmailServer({
  port = 4001, keysPath = '.data/keys.json', receiptsPath = '.data/receipts-email.json',
  fixturesDir = path.join(import.meta.dirname, '../fixtures'),
} = {}) {
  const tickets = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'tickets.json'), 'utf8'));
  const replies = [];
  return serve({
    type: 'email', port, keysPath, receiptsPath,
    route(method, url, body) {
      const p = new URL(url, 'http://x').pathname;
      if (method === 'GET' && p === '/tickets') return { action: 'list', respond: () => ({ body: tickets }) };
      if (method === 'POST' && p === '/replies') {
        let r;
        try { r = JSON.parse(body.toString('utf8')); } catch {}
        if (typeof r?.to !== 'string') return { status: 400, error: 'body must be {to, ticket_id, body}' };
        return { action: 'send', recipient: r.to, respond: () => {
          replies.push(r);
          return { body: { sent: true, id: replies.length } };
        } };
      }
      return null;
    },
  });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) createEmailServer();
