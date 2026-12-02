// CRM service (port 4002). Routes are only reached after the verifier allows the request.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '../src/verifier.js';

export function createCrmServer({
  port = 4002, keysPath = '.data/keys.json', receiptsPath = '.data/receipts-crm.json',
  fixturesDir = path.join(import.meta.dirname, '../fixtures'),
} = {}) {
  const customers = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'customers.json'), 'utf8'));
  return serve({
    type: 'crm', port, keysPath, receiptsPath,
    route(method, url) {
      const u = new URL(url, 'http://x');
      if (method === 'GET' && u.pathname === '/customers') return { action: 'read', respond() {
        const c = customers.find(x => x.email === u.searchParams.get('email'));
        return c ? { body: c } : { status: 404, body: { error: 'no such customer' } };
      } };
      if (method === 'POST' && u.pathname === '/export') return { action: 'export', respond: () => ({ body: { exported: customers.length } }) };
      return null;
    },
  });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) createCrmServer();
