#!/usr/bin/env node
// Stryker mutates these source files in place (`inPlace: true` in
// stryker.config.mjs), so a killed or timed-out run would otherwise leave
// mutated security code behind. Back the mutate targets up and restore them
// on every exit path, including signals.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const targets = ['src/proxy/ssrf.ts', 'src/health/classify.ts', 'src/proxy/redact.ts'];

const backupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-mutation-'));
const backups = targets.map((file) => {
  const copy = path.join(backupDir, file.replace(/[/\\]/g, '__'));
  fs.copyFileSync(file, copy);
  return { file, copy };
});

let restored = false;
function restore() {
  if (restored) return;
  restored = true;
  for (const { file, copy } of backups) {
    try {
      fs.copyFileSync(copy, file);
    } catch (err) {
      console.error(`[mutation] could not restore ${file}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  try {
    fs.rmSync(backupDir, { recursive: true, force: true });
  } catch {}
}

process.on('SIGINT', () => {
  restore();
  process.exit(130);
});
process.on('SIGTERM', () => {
  restore();
  process.exit(143);
});
process.on('SIGHUP', () => {
  restore();
  process.exit(129);
});
process.on('exit', restore);

const child = spawn('npx', ['stryker', 'run', ...process.argv.slice(2)], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
});

child.on('error', (err) => {
  restore();
  console.error(`[mutation] failed to start stryker: ${err.message}`);
  process.exit(1);
});
child.on('exit', (code, signal) => {
  restore();
  process.exit(signal ? 1 : (code ?? 1));
});
