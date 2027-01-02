import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULTS } from '../config/index.js';

// Drift guard: the README and config.example.json must cover the config keys
// and environment variables used throughout src, excluding tests.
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

  it('documents every environment variable used in src outside tests', () => {
    const readSources = (dir: string): string[] =>
      fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const file = path.join(dir, entry.name);
        if (entry.isDirectory()) return entry.name === '__tests__' ? [] : readSources(file);
        return entry.isFile() && entry.name.endsWith('.ts') ? [fs.readFileSync(file, 'utf8')] : [];
      });
    const sources = readSources(path.join(root, 'src')).join('\n');
    const names = new Set([...sources.matchAll(/(?:process\.env|env)\.([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]));
    // NODE_ENV is a standard Node runtime variable, not Winnow configuration.
    const runtimeVariables: Record<string, true> = { NODE_ENV: true };
    assert.ok(names.size > 0);
    for (const name of names) {
      if (Object.hasOwn(runtimeVariables, name!)) continue;
      assert.ok(readme.includes(name!), `README does not document env var ${name}`);
    }
  });
});
