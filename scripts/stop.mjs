#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const dataDir = process.env.WINNOW_DATA_DIR || process.env.DATA_DIR || process.cwd();
const pidPath = path.resolve(dataDir, '.winnow.pid');

if (!fs.existsSync(pidPath)) {
  console.error(`No PID file found at ${pidPath}. Is winnow running?`);
  process.exit(1);
}

const pid = Number(fs.readFileSync(pidPath, 'utf8').trim());
// pid <= 0 is never a winnow process: kill(0) signals our process group and
// kill(-1) broadcasts to every process we may signal. A stale/reused pid
// must also not receive SIGTERM/SIGKILL, so verify identity where /proc
// is available.
if (!Number.isSafeInteger(pid) || pid <= 0 || pid === process.pid) {
  console.error(`Invalid PID in ${pidPath}`);
  process.exit(1);
}
try {
  const argv = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean);
  // Match an entrypoint basename, not a substring of any argument: a checkout
  // path or log file containing "winnow" must not authorize signalling an
  // unrelated process. `tsx watch src/index.ts` covers `npm run dev`.
  const entrypoints = new Set(['winnow', 'index.js', 'index.ts']);
  if (!argv.some((arg) => entrypoints.has(path.basename(arg)))) {
    console.error(`PID ${pid} does not look like winnow; refusing to signal it. Remove ${pidPath} if it is stale.`);
    process.exit(1);
  }
} catch (err) {
  if (err instanceof Error && 'code' in err && err.code === 'ENOENT' && fs.existsSync('/proc')) {
    console.log('Process already exited.');
    fs.unlinkSync(pidPath);
    process.exit(0);
  }
  // No /proc (non-Linux): fall through to signal-based checks.
}

console.log(`Stopping winnow (PID ${pid})...`);

try {
  process.kill(pid, 'SIGTERM');
} catch (err) {
  if (err instanceof Error && 'code' in err && err.code === 'ESRCH') {
    console.log('Process already exited.');
    fs.unlinkSync(pidPath);
    process.exit(0);
  }
  throw err;
}

// Poll for process exit
const start = Date.now();
const TIMEOUT = 12_000;
while (Date.now() - start < TIMEOUT) {
  await new Promise((r) => setTimeout(r, 500));
  try {
    process.kill(pid, 0);
  } catch {
    // Process is gone
    console.log('Process stopped gracefully.');
    try {
      fs.unlinkSync(pidPath);
    } catch {}
    process.exit(0);
  }
}

// Force kill
console.log('Force killing...');
try {
  process.kill(pid, 'SIGKILL');
  console.log('Process killed.');
  try {
    fs.unlinkSync(pidPath);
  } catch {}
  process.exit(0);
} catch {
  console.error('Could not kill process.');
  process.exit(1);
}
