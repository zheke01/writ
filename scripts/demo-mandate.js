// Hand-signs the canonical demo mandate with the user key -> .data/mandate.json
import crypto from 'node:crypto';
import fs from 'node:fs';
import { signMandate } from '../src/mandate.js';

const keys = JSON.parse(fs.readFileSync('.data/keys.json', 'utf8'));
const now = Date.now(), until = new Date(now + 8 * 3600e3).toISOString();
const signed = signMandate({
  id: 'm-1', issuer_key: keys.user.pub, agent_key: keys.agent.pub,
  issued_at: new Date(now).toISOString(), not_after: until,
  authorization_details: [
    { type: 'email', actions: ['list', 'send'], locations: ['http://localhost:4001'],
      constraints: { recipient_domain: 'acme-customer.com', max_total: 10, max_per_subject: 1, time_window: { until } } },
    { type: 'crm', actions: ['read'], locations: ['http://localhost:4002'], constraints: {} },
  ],
}, crypto.createPrivateKey(keys.user.priv));
fs.writeFileSync('.data/mandate.json', JSON.stringify(signed, null, 2));
