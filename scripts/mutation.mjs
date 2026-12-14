#!/usr/bin/env node
// Stryker mutates these source files in place (`inPlace: true` in
// stryker.config.mjs), so a killed or timed-out run would otherwise leave
// mutated security code behind. Back the mutate targets up and restore them
// on every exit path, including signals. Keep this list in sync with
// `mutate` in stryker.config.mjs (a test asserts they match).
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
  if (restored) return true;
  restored = true;
  let ok = true;
  for (const { file, copy } of backups) {
    try {
      fs.copyFileSync(copy, file);
    } catch (err) {
      ok = false;
      console.error(`[mutation] could not restore ${file}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  try {
    fs.rmSync(backupDir, { recursive: true, force: true });
  } catch {}
  return ok;
}

const child = spawn('npx', ['stryker', 'run', ...process.argv.slice(2)], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
});

// On a signal, forward it to Stryker and wait for it to actually exit before
// restoring: restoring and exiting immediately would leave an orphaned child
// still mutating the tree after the restore. A second signal (or a child
// that ignores the first) escalates to SIGKILL.
/** @type {Record<string, number>} */
const SIGNAL_NUMBERS = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15 };
let pendingExitCode = 0;
for (const signal of Object.keys(SIGNAL_NUMBERS)) {
  process.on(signal, () => {
    if (pendingExitCode) {
      child.kill('SIGKILL');
      return;
    }
    pendingExitCode = 128 + (SIGNAL_NUMBERS[signal] ?? 0);
    child.kill(/** @type {NodeJS.Signals} */ (signal));
    setTimeout(() => child.kill('SIGKILL'), 10_000).unref();
  });
}

process.on('exit', restore);

child.on('error', (err) => {
  restore();
  console.error(`[mutation] failed to start stryker: ${err.message}`);
  process.exit(1);
});
child.on('exit', (code, signal) => {
  const ok = restore();
  if (pendingExitCode) process.exit(pendingExitCode);
  if (!ok) process.exit(1);
  process.exit(signal ? 1 : (code ?? 1));
});
