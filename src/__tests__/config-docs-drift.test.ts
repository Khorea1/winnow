import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULTS } from '../config/index.js';

// Drift guard: the README configuration tables, config.example.json and
// the environment overrides must cover exactly what the code accepts.
// A new config key or env var that is not documented fails here instead
// of silently drifting (sessionAffinityMs/preConnectJitterMs/
// maxConnections and the PORT/PROXY_FILE aliases were missing).
const root = path.resolve(import.meta.dirname, '../..');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');

describe('config documentation drift', () => {
  it('documents every config key in the README', () => {
    for (const key of Object.keys(DEFAULTS)) {
      assert.ok(readme.includes(`\`${key}\``), `README does not document config key ${key}`);
    }
  });

  it('config.example.json mirrors the built-in defaults', () => {
    const example = JSON.parse(fs.readFileSync(path.join(root, 'config.example.json'), 'utf8'));
    assert.deepEqual(example, { ...DEFAULTS });
  });

  it('documents every environment override read by config/startup', () => {
    const sources = ['src/config/index.ts', 'src/index.ts'].map((file) => fs.readFileSync(path.join(root, file), 'utf8')).join('\n');
    const names = new Set([...sources.matchAll(/(?:process\.env|env)\.([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]));
    assert.ok(names.size > 0);
    for (const name of names) {
      assert.ok(readme.includes(name!), `README does not document env var ${name}`);
    }
  });
});
