import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

const mutationScript = path.resolve(import.meta.dirname, '../../scripts/mutation.mjs');
const TARGETS = ['src/proxy/ssrf.ts', 'src/health/classify.ts', 'src/proxy/redact.ts'];

// The wrapper snapshots the mutate targets relative to the cwd, so run it in
// a temp tree with dummy targets and a fake `npx` first on PATH: the real
// sources are never touched by these tests.
function fixture(fakeNpx: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-mutation-test-'));
  for (const target of TARGETS) {
    fs.mkdirSync(path.join(dir, path.dirname(target)), { recursive: true });
    fs.writeFileSync(path.join(dir, target), `original ${target}\n`);
  }
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'npx'), fakeNpx, { mode: 0o755 });
  return {
    dir,
    env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ''}` },
    read: (target: string) => fs.readFileSync(path.join(dir, target), 'utf8'),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

async function waitFor(predicate: () => boolean, what: string) {
  const deadline = Date.now() + 10_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

describe('scripts/mutation.mjs restore wrapper', () => {
  it('keeps its target list in sync with stryker.config.mjs', () => {
    const configText = fs.readFileSync(path.resolve(import.meta.dirname, '../../stryker.config.mjs'), 'utf8');
    const mutateLine = configText.match(/mutate:\s*\[([^\]]*)\]/)?.[1] ?? '';
    const configured = [...mutateLine.matchAll(/'([^']+)'/g)].map((m) => m[1] as string);
    const script = fs.readFileSync(mutationScript, 'utf8');
    assert.deepEqual([...configured].sort(), [...TARGETS].sort());
    for (const target of configured) assert.ok(script.includes(`'${target}'`), target);
  });

  it('restores mutated targets and propagates the child exit code', { skip: process.platform === 'win32' }, async () => {
    const fx = fixture('#!/bin/sh\nprintf MUTATED > src/proxy/ssrf.ts\nexit 7\n');
    try {
      const child = spawn(process.execPath, [mutationScript], { cwd: fx.dir, env: fx.env, stdio: 'ignore' });
      const code = await new Promise<number | null>((resolve) => child.on('exit', resolve));
      assert.equal(code, 7);
      assert.equal(fx.read('src/proxy/ssrf.ts'), 'original src/proxy/ssrf.ts\n');
    } finally {
      fx.cleanup();
    }
  });

  it('forwards SIGTERM to the child and restores only after it exits', { skip: process.platform === 'win32' }, async () => {
    // Fake Stryker mutates a target, then keeps running until signalled. If
    // the wrapper restored and exited on SIGTERM without waiting, the child
    // would be orphaned and could re-mutate the tree after the restore.
    const fx = fixture(
      ['#!/bin/sh', 'printf MUTATED > src/proxy/ssrf.ts', "trap 'printf termed > child-termed; exit 0' TERM", 'while true; do sleep 1; done', ''].join('\n'),
    );
    try {
      const child = spawn(process.execPath, [mutationScript], { cwd: fx.dir, env: fx.env, stdio: 'ignore' });
      const exited = new Promise<number | null>((resolve) => child.on('exit', resolve));
      await waitFor(() => fx.read('src/proxy/ssrf.ts') === 'MUTATED', 'fake stryker to mutate');
      child.kill('SIGTERM');
      assert.equal(await exited, 143);
      assert.equal(fs.readFileSync(path.join(fx.dir, 'child-termed'), 'utf8'), 'termed');
      assert.equal(fx.read('src/proxy/ssrf.ts'), 'original src/proxy/ssrf.ts\n');
    } finally {
      fx.cleanup();
    }
  });
});
