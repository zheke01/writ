// Writes fresh Ed25519 keys for user, agent and both services: node scripts/keys.js [path]
import fs from 'node:fs';
import path from 'node:path';
import { generate, rawPublic } from '../src/keys.js';

const out = process.argv[2] ?? '.data/keys.json';
const keys = Object.fromEntries(['user', 'agent', 'email', 'crm'].map(n => {
  const k = generate();
  return [n, { priv: k.privateKey.export({ format: 'pem', type: 'pkcs8' }), pub: rawPublic(k.publicKey) }];
}));
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(keys, null, 2));
