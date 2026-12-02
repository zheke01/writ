// The agent side: every request carries the user-signed mandate and an agent-signed request signature.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { signedFetch } from '../index.js';

const API = 'http://localhost:4100';
const keys = JSON.parse(fs.readFileSync('.data/keys.json', 'utf8'));
const creds = {
  signedMandate: JSON.parse(fs.readFileSync('.data/notes-mandate.json', 'utf8')),
  agentPrivateKey: crypto.createPrivateKey(keys.agent.priv),
  agentKeyRaw: keys.agent.pub,
};

const read = await signedFetch(`${API}/notes`, { method: 'GET' }, creds);
console.log('GET  /notes ->', read.status, JSON.stringify(read.json));
const write = await signedFetch(`${API}/notes`, { method: 'POST', body: { text: 'hello from the agent' } }, creds);
console.log('POST /notes ->', write.status, JSON.stringify(write.json));
