// Runs both services and the UI together; Ctrl+C (SIGINT) stops all three.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));

if (!fs.existsSync(`${cwd}.data/keys.json`)) {
  spawnSync(process.execPath, ['scripts/keys.js'], { cwd, stdio: 'inherit' });
}

const children = ['services/email.js', 'services/crm.js', 'ui/server.js']
  .map((file) => spawn(process.execPath, [file], { cwd, stdio: 'inherit' }));

// A child that exits takes the others down, so a half-running demo never looks healthy.
const stopAll = () => { for (const c of children) if (c.exitCode === null) c.kill('SIGINT'); };
for (const c of children) c.on('exit', (code) => { stopAll(); process.exitCode = code ?? 0; });
process.on('SIGINT', () => { stopAll(); process.exit(0); });
