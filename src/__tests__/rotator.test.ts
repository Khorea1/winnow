import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import Database from 'better-sqlite3';
import { DEFAULTS } from '../config/index.js';
import { blankEntry, HealthStore } from '../health/index.js';
import type { ParsedProxy } from '../proxy/dial.js';
import { canonicalTargetKey, pickMany, trackedTargetKey } from '../proxy/rotator.js';

describe('pickMany', () => {
  const proxies: ParsedProxy[] = Array.from({ length: 6 }, (_, i) => {
    const raw = `http://proxy${i}:8080`;
    return { raw, url: new URL(raw), proto: 'http' };
  });

  function withHealth(run: (health: HealthStore) => void) {
    const db = new Database(':memory:');
    db.exec(
      `CREATE TABLE proxy_health (proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*', errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0, frozen_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (proxy, target))`,
    );
    db.exec(
      `CREATE TABLE validation_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started INTEGER NOT NULL, finished INTEGER, total INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, exit_code INTEGER)`,
    );
    const health = new HealthStore(db, { pruneAfterMs: 60000, fatalBanMs: 300000 });
    try {
      for (const [i, proxy] of proxies.entries()) health.set(proxy.raw, { ...blankEntry(), latency: 100 + i * 100 });
      run(health);
    } finally {
      health.stop();
      db.close();
    }
  }

  const names = (selected: ParsedProxy[]) => selected.map((p) => p.raw).sort();
  const expected = (...indices: number[]) => names(indices.map((i) => proxies[i]!));

  it('explores one outside the top when epsilon fires', () =>
    withHealth((health) => {
      const values = [0.9, 0.9, 0.9, 0.9, 0.9, 0, 0.9, 0.9, 0.9];
      const selected = pickMany(proxies, health, 3, undefined, 3, { random: () => values.shift() ?? 0.9 });
      assert.deepEqual(names(selected), expected(0, 1, 5));
    }));

  it('keeps the top when epsilon does not fire', () =>
    withHealth((health) => {
      assert.deepEqual(names(pickMany(proxies, health, 3, undefined, 3, { random: () => 0.9 })), expected(0, 1, 2));
    }));

  it('reserves two distinct exploration slots outside the top two', () =>
    withHealth((health) => {
      const selected = pickMany(proxies, health, 4, undefined, 3, { exploreSlots: 2, random: () => 0.9 });
      assert.deepEqual(names(selected), expected(0, 1, 2, 5));
      assert.equal(new Set(selected).size, 4);
    }));

  it('never explores with one slot', () =>
    withHealth((health) => {
      assert.deepEqual(names(pickMany(proxies, health, 1, undefined, 3, { epsilon: 1, exploreSlots: 2, random: () => 0 })), expected(0));
    }));

  it('returns all alive proxies when they fit', () =>
    withHealth((health) => {
      assert.deepEqual(names(pickMany(proxies, health, 6, undefined, 3, { epsilon: 1, random: () => 0 })), expected(0, 1, 2, 3, 4, 5));
    }));

  it('can explore an expired freeze but excludes a still frozen proxy', () =>
    withHealth((health) => {
      health.set(proxies[4]!.raw, { ...blankEntry(), fatalErrors: 10, frozenUntil: Date.now() - 1000 });
      health.set(proxies[5]!.raw, { ...blankEntry(), fatalErrors: 10, frozenUntil: Date.now() + 60000 });
      const selected = pickMany(proxies, health, 2, undefined, 3, { exploreSlots: 1, random: () => 0.9 });
      assert.deepEqual(names(selected), expected(0, 4));
    }));

  it('randomizes which equal-scoring proxies enter the top slice', () =>
    withHealth((health) => {
      for (const proxy of proxies) health.set(proxy.raw, { ...blankEntry(), successes: 200, latency: 100 });
      const first = pickMany(proxies, health, 2, undefined, 3, { epsilon: 0, random: () => 0.99 });
      const second = pickMany(proxies, health, 2, undefined, 3, { epsilon: 0, random: () => 0 });
      assert.deepEqual(names(first), expected(0, 1));
      assert.deepEqual(names(second), expected(1, 2));
    }));
});

describe('canonicalTargetKey', () => {
  it('lowercases hostnames and strips a trailing dot', () => {
    assert.equal(canonicalTargetKey('Example.COM', 443), 'example.com:443');
    assert.equal(canonicalTargetKey('example.com.', 80), 'example.com:80');
  });

  it('canonicalizes IPv6 literals from CONNECT (bare) and URL (bracketed) to the same key', () => {
    assert.equal(canonicalTargetKey('2606:4700:4700::1111', 443), '[2606:4700:4700::1111]:443');
    assert.equal(canonicalTargetKey('[2606:4700:4700::1111]', 443), '[2606:4700:4700::1111]:443');
    assert.equal(canonicalTargetKey('[2606:4700:4700::1111]', 443), canonicalTargetKey('2606:4700:4700::1111', 443));
  });

  it('keeps IPv4 literals unchanged', () => {
    assert.equal(canonicalTargetKey('198.51.100.42', 8080), '198.51.100.42:8080');
  });
});

describe('trackedTargetKey', () => {
  const config = { ...DEFAULTS, targets: ['example.com:443', '[2606:4700:4700::1111]:443'] };

  it('returns the canonical key for tracked targets regardless of request casing/brackets', () => {
    assert.equal(trackedTargetKey(config, 'EXAMPLE.com', 443), 'example.com:443');
    assert.equal(trackedTargetKey(config, '2606:4700:4700::1111', 443), '[2606:4700:4700::1111]:443');
    assert.equal(trackedTargetKey(config, '[2606:4700:4700::1111]', 443), '[2606:4700:4700::1111]:443');
  });

  it('returns undefined for untracked targets so only the aggregate is recorded', () => {
    assert.equal(trackedTargetKey(config, 'other.example.com', 443), undefined);
    assert.equal(trackedTargetKey(config, 'example.com', 8443), undefined);
  });
});
