import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function runServer(env: NodeJS.ProcessEnv): Promise<{ code: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-bind-guard-'));
    // Isolate from the caller's environment: an inherited
    // WINNOW_ALLOW_OPEN_PROXY (or config/token overrides) must not change
    // what this test exercises.
    const baseEnv = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !key.startsWith('WINNOW_') && !['DASHBOARD_TOKEN', 'API_TOKEN', 'DATA_DIR', 'PORT'].includes(key)),
    );
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/index.ts'], {
      cwd: repoRoot,
      env: { ...baseEnv, WINNOW_DATA_DIR: dataDir, WINNOW_PORT: String(20000 + (process.pid % 20000)), ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', (chunk) => (output += chunk));
    child.stderr.on('data', (chunk) => (output += chunk));
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`server did not exit; output: ${output}`));
    }, 15000);
    child.on('error', (error) => {
      clearTimeout(timer);
      fs.rmSync(dataDir, { recursive: true, force: true });
      reject(error);
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      fs.rmSync(dataDir, { recursive: true, force: true });
      resolve({ code, output });
    });
  });
}

describe('bind guard (process level)', () => {
  it('refuses to start on a non-loopback host without WINNOW_ALLOW_OPEN_PROXY', { timeout: 20000 }, async () => {
    const { code, output } = await runServer({ WINNOW_HOST: '0.0.0.0' });
    assert.notEqual(code, 0);
    assert.match(output, /WINNOW_ALLOW_OPEN_PROXY/);
    assert.doesNotMatch(output, /server started/);
  });

  it('a dashboard token does not substitute for the open-proxy opt-in', { timeout: 20000 }, async () => {
    const { code, output } = await runServer({ WINNOW_HOST: '0.0.0.0', WINNOW_TOKEN: 'test-token' });
    assert.notEqual(code, 0);
    assert.match(output, /WINNOW_ALLOW_OPEN_PROXY/);
  });
});
