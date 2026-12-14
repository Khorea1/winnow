import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

const stopScript = path.resolve(import.meta.dirname, '../../scripts/stop.mjs');

function runStop(pidContents: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-stop-test-'));
  try {
    fs.writeFileSync(path.join(dir, '.winnow.pid'), pidContents);
    return spawnSync(process.execPath, [stopScript], {
      env: { ...process.env, WINNOW_DATA_DIR: dir },
      encoding: 'utf8',
      timeout: 10_000,
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('scripts/stop.mjs pidfile safety', () => {
  it('refuses pid -1 and 0 instead of broadcasting signals', () => {
    for (const contents of ['-1\n', '0\n', 'not-a-pid\n']) {
      const result = runStop(contents);
      assert.equal(result.status, 1, contents);
      assert.match(result.stderr, /Invalid PID/);
    }
  });

  it('refuses a process whose arguments merely mention winnow or index.js', { skip: !fs.existsSync('/proc') }, async () => {
    // A checkout/log path containing "winnow" (or an index.js argument to an
    // unrelated program) must not authorize signalling: identity is the
    // entrypoint basename, not a substring of any argument.
    const sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)', '/tmp/winnow-checkout/evil.js'], {
      stdio: 'ignore',
    });
    try {
      assert.ok(sleeper.pid);
      const result = runStop(`${sleeper.pid}\n`);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /does not look like winnow/);
      assert.equal(sleeper.exitCode, null, 'sleeper must not have been signalled');
    } finally {
      sleeper.kill('SIGKILL');
    }
  });

  it('refuses to signal a live process that is not winnow', { skip: !fs.existsSync('/proc') }, async () => {
    const sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
    try {
      assert.ok(sleeper.pid);
      const result = runStop(`${sleeper.pid}\n`);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /does not look like winnow/);
      assert.equal(sleeper.exitCode, null, 'sleeper must not have been signalled');
    } finally {
      sleeper.kill('SIGKILL');
    }
  });
});
