#!/usr/bin/env node
// Offline verifier: writ verify <file> [more files]. Exit 0 intact, 1 broken, 2 unreadable/missing.
import fs from 'node:fs';
import { verifyChain } from '../src/receipts.js';

const [cmd, ...files] = process.argv.slice(2);
if (cmd !== 'verify' || files.length === 0) {
  console.error('usage: writ verify <file> [more files]');
  process.exit(2);
}

let worst = 0;
for (const file of files) {
  let line;
  let code;
  if (!fs.existsSync(file)) {
    line = `no such file: ${file}`;
    code = 2;
  } else {
    let receipts;
    try { receipts = JSON.parse(fs.readFileSync(file, 'utf8')); } catch {}
    if (!Array.isArray(receipts)) {
      line = `unreadable receipt file: ${file}`;
      code = 2;
    } else {
      const r = verifyChain(receipts);
      code = r.ok ? 0 : 1;
      line = r.ok
        ? `${r.count} receipts · chain intact`
        : `chain broken at receipt #${r.brokenAt}: ${r.reason}`;
      if (files.length > 1) line = `${file}: ${line}`;
    }
  }
  console.log(line);
  worst = Math.max(worst, code);
}
process.exit(worst);
