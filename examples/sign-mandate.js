// The user signs a mandate for the notes API: read only, one hour. Run: node examples/sign-mandate.js
import crypto from 'node:crypto';
import fs from 'node:fs';
import { signMandate } from '../index.js';

const keys = JSON.parse(fs.readFileSync('.data/keys.json', 'utf8'));
const now = Date.now();
const signed = signMandate({
  id: 'notes-1', issuer_key: keys.user.pub, agent_key: keys.agent.pub,
  issued_at: new Date(now).toISOString(), not_after: new Date(now + 3600e3).toISOString(),
  authorization_details: [{ type: 'notes', actions: ['read'], locations: ['http://localhost:4100'], constraints: {} }],
}, crypto.createPrivateKey(keys.user.priv));
fs.writeFileSync('.data/notes-mandate.json', JSON.stringify(signed, null, 2));
console.log('signed .data/notes-mandate.json (actions: read)');
