import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

// package.json allowScripts approves install scripts by exact
// name@version. A dependency bump that moves the lockfile without
// updating the approval silently un-approves the script (lefthook
// 2.3.2 -> 2.3.3 in the 2026-12-22 dev bump did exactly that), so
// every approval must name the version the lockfile actually installs.
// Completeness is deliberately not asserted: an unapproved install
// script (e.g. fsevents) stays blocked until approved on purpose.
describe('allowScripts approvals', () => {
  it('match the versions installed by package-lock.json', () => {
    const root = path.resolve(import.meta.dirname, '../..');
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      allowScripts?: Record<string, boolean>;
    };
    const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8')) as {
      packages: Record<string, { version?: string }>;
    };
    const approvals = Object.entries(pkg.allowScripts ?? {}).filter(([, approved]) => approved);
    assert.ok(approvals.length > 0, 'allowScripts must not be empty');
    for (const [spec] of approvals) {
      const at = spec.lastIndexOf('@');
      const name = spec.slice(0, at);
      const version = spec.slice(at + 1);
      const installed = lock.packages[`node_modules/${name}`]?.version;
      assert.equal(installed, version, `allowScripts approves ${spec} but package-lock.json installs ${name}@${installed ?? 'absent'}`);
    }
  });
});
