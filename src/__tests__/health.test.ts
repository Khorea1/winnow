import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import Database from 'better-sqlite3';
import { EventLog } from '../events.js';
import type { HealthEntry } from '../health/index.js';
import { applyFailure, applySuccess, blankEntry, classifyError, ensureStarEntry, HealthStore, transientBanMs } from '../health/index.js';

function entry(e: Partial<HealthEntry> = {}): HealthEntry {
  return { ...blankEntry(), latency: 200, ...e };
}

const CONFIG = { maxFatalErrors: 3, fatalBanMs: 300000, banBaseMs: 30000, banMultiplier: 2, banMaxMs: 180000 };

describe('blankEntry', () => {
  it('returns entry with default values', () => {
    const b = blankEntry();
    assert.equal(b.errors, 0);
    assert.equal(b.successes, 0);
    assert.equal(b.latency, 9999);
    assert.equal(b.bannedUntil, 0);
    assert.equal(b.lastOk, 0);
    assert.equal(b.fatalErrors, 0);
    assert.equal(b.frozenUntil, 0);
  });
});

describe('applySuccess', () => {
  it('updates latency EMA on first success', () => {
    const h = blankEntry();
    applySuccess(h, 500, 1000);
    assert.equal(h.latency, 500);
    assert.equal(h.lastOk, 1000);
  });

  it('smooths latency with EMA 0.7/0.3', () => {
    const h = entry({ latency: 200 });
    applySuccess(h, 400, 2000);
    assert.equal(h.latency, 260); // 200 * 0.7 + 400 * 0.3 = 260
  });

  it('decrements errors on success (min 0)', () => {
    const h = entry({ errors: 3 });
    applySuccess(h, 100, 3000);
    assert.equal(h.errors, 2);
  });

  it('does not decrement errors below 0', () => {
    const h = entry({ errors: 0 });
    applySuccess(h, 100, 3000);
    assert.equal(h.errors, 0);
  });

  it('increments successes', () => {
    const h = entry({ successes: 5 });
    applySuccess(h, 100, 3000);
    assert.equal(h.successes, 6);
  });

  it('clears bannedUntil', () => {
    const h = entry({ bannedUntil: 999999 });
    applySuccess(h, 100, 4000);
    assert.equal(h.bannedUntil, 0);
  });

  it('does not clear frozenUntil', () => {
    const h = entry({ frozenUntil: 999999 });
    applySuccess(h, 100, 4000);
    assert.equal(h.frozenUntil, 999999);
  });

  it('decays fatalErrors on success', () => {
    const h = entry({ fatalErrors: 2 });
    applySuccess(h, 100, 4000);
    assert.equal(h.fatalErrors, 1);
  });
});

describe('applyFailure', () => {
  it('classifies ECONNREFUSED as fatal', () => {
    const h = entry();
    applyFailure(h, { code: 'ECONNREFUSED' }, CONFIG, 1000);
    assert.equal(h.fatalErrors, 1);
    assert.equal(h.bannedUntil, 1000 + CONFIG.fatalBanMs);
  });

  it('freezes after maxFatalErrors', () => {
    const h = entry({ fatalErrors: 2 });
    applyFailure(h, { code: 'ECONNREFUSED' }, CONFIG, 1000);
    assert.equal(h.fatalErrors, 3);
    assert.equal(h.frozenUntil, 1000 + CONFIG.fatalBanMs * 3);
  });

  it('classifies ETIMEDOUT as transient', () => {
    const h = entry();
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    assert.equal(h.errors, 1);
    assert.equal(h.fatalErrors, 0);
  });

  it('applies exponential transient ban', () => {
    const h = entry({ errors: 2 });
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    // errors=3, ban = min(30000 * 2^2, 180000) = min(120000, 180000) = 120000
    assert.equal(h.errors, 3);
    assert.equal(h.bannedUntil, 1000 + 120000);
  });

  it('caps transient ban at banMaxMs', () => {
    const h = entry({ errors: 10 });
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    assert.equal(h.bannedUntil, 1000 + CONFIG.banMaxMs);
  });

  it('increments errors for transient', () => {
    const h = entry({ errors: 0 });
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    assert.equal(h.errors, 1);
  });

  it('does not increment successes on failure', () => {
    const h = entry({ successes: 5 });
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    assert.equal(h.successes, 5);
  });
});

describe('classifyError', () => {
  it('null -> transient', () => {
    assert.equal(classifyError(null), 'transient');
  });

  it('ECONNREFUSED -> fatal', () => {
    assert.equal(classifyError({ code: 'ECONNREFUSED' }), 'fatal');
  });

  it('ENOTFOUND -> fatal', () => {
    assert.equal(classifyError({ code: 'ENOTFOUND' }), 'fatal');
  });

  it('ERR_TLS_CERT_ALTNAME_INVALID -> fatal', () => {
    assert.equal(classifyError({ code: 'ERR_TLS_CERT_ALTNAME_INVALID' }), 'fatal');
  });

  it('EADDRNOTAVAIL -> fatal', () => {
    assert.equal(classifyError({ code: 'EADDRNOTAVAIL' }), 'fatal');
  });

  it('ENETUNREACH -> fatal', () => {
    assert.equal(classifyError({ code: 'ENETUNREACH' }), 'fatal');
  });

  it('EHOSTUNREACH -> fatal', () => {
    assert.equal(classifyError({ code: 'EHOSTUNREACH' }), 'fatal');
  });

  it('CERT_HAS_EXPIRED -> fatal', () => {
    assert.equal(classifyError({ code: 'CERT_HAS_EXPIRED' }), 'fatal');
  });

  it('CERT_NOT_YET_VALID -> fatal', () => {
    assert.equal(classifyError({ code: 'CERT_NOT_YET_VALID' }), 'fatal');
  });

  it('DEPTH_ZERO_SELF_SIGNED_CERT -> fatal', () => {
    assert.equal(classifyError({ code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }), 'fatal');
  });

  it('UNABLE_TO_VERIFY_LEAF_SIGNATURE -> fatal', () => {
    assert.equal(classifyError({ code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }), 'fatal');
  });

  it('UNABLE_TO_GET_ISSUER_CERT_LOCALLY -> fatal', () => {
    assert.equal(classifyError({ code: 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY' }), 'fatal');
  });

  it('ERR_SSL_DECRYPTION_FAILED -> fatal', () => {
    assert.equal(classifyError({ code: 'ERR_SSL_DECRYPTION_FAILED' }), 'fatal');
  });

  it('ERR_TLS_HANDSHAKE_TIMEOUT -> fatal', () => {
    assert.equal(classifyError({ code: 'ERR_TLS_HANDSHAKE_TIMEOUT' }), 'fatal');
  });

  it('ERR_TLS_INVALID_PROTOCOL_METHOD -> fatal', () => {
    assert.equal(classifyError({ code: 'ERR_TLS_INVALID_PROTOCOL_METHOD' }), 'fatal');
  });

  it('EPROTO -> fatal', () => {
    assert.equal(classifyError({ code: 'EPROTO' }), 'fatal');
  });

  it('ECONNRESET -> transient (not in FATAL_ERR_CODES)', () => {
    assert.equal(classifyError({ code: 'ECONNRESET' }), 'transient');
  });

  it('SOCKS general failure (reply 0x01) -> fatal', () => {
    assert.equal(classifyError({ socksReply: 0x01 }), 'fatal');
  });

  it('SOCKS connection not allowed (reply 0x02) -> fatal', () => {
    assert.equal(classifyError({ socksReply: 0x02 }), 'fatal');
  });

  it('SOCKS host unreachable (reply 0x04) -> transient (target-side, not proxy)', () => {
    assert.equal(classifyError({ socksReply: 0x04 }), 'transient');
  });

  it('SOCKS reply 0x06 (TTL expired) -> transient', () => {
    assert.equal(classifyError({ socksReply: 0x06 }), 'transient');
  });
  it('SOCKS reply 0x03 (network unreachable) -> transient (target-side)', () => {
    const err = { socksReply: 0x03 };
    assert.equal(classifyError(err), 'transient');
  });

  it('SOCKS reply 0x05 (connection refused) -> transient (origin refused, proxy fine)', () => {
    const err = { socksReply: 0x05 };
    assert.equal(classifyError(err), 'transient');
  });

  it('SOCKS reply 0x07 (command not supported) -> fatal', () => {
    const err = { socksReply: 0x07 };
    assert.equal(classifyError(err), 'fatal');
  });

  it('SOCKS reply 0x08 (address type not supported) -> fatal', () => {
    const err = { socksReply: 0x08 };
    assert.equal(classifyError(err), 'fatal');
  });

  it('timeout message -> transient', () => {
    assert.equal(classifyError({ message: 'timeout' }), 'transient');
  });

  it('upstream 502 -> transient', () => {
    assert.equal(classifyError({ message: 'upstream 502' }), 'transient');
  });

  it('socket hang up -> transient', () => {
    assert.equal(classifyError({ message: 'socket hang up' }), 'transient');
  });

  it('ETIMEDOUT -> transient', () => {
    assert.equal(classifyError({ code: 'ETIMEDOUT' }), 'transient');
  });

  it('TLS-related message -> fatal', () => {
    assert.equal(classifyError({ message: 'TLS handshake failed' }), 'fatal');
  });

  it('certificate error message -> fatal', () => {
    assert.equal(classifyError({ message: 'self-signed certificate' }), 'fatal');
  });

  it('SOCKS protocol error -> fatal', () => {
    assert.equal(classifyError({ message: 'SOCKS protocol error' }), 'fatal');
  });
});

describe('transientBanMs', () => {
  it('first error returns banBaseMs', () => {
    assert.equal(transientBanMs(1, 30000, 2, 180000), 30000);
  });

  it('second error doubles', () => {
    assert.equal(transientBanMs(2, 30000, 2, 180000), 60000);
  });

  it('third error quadruples', () => {
    assert.equal(transientBanMs(3, 30000, 2, 180000), 120000);
  });

  it('caps at banMaxMs', () => {
    assert.equal(transientBanMs(10, 30000, 2, 180000), 180000);
  });

  it('uses custom base and multiplier', () => {
    assert.equal(transientBanMs(2, 10000, 3, 999999), 30000);
  });

  it('rounds fractional config durations instead of banning for banMaxMs', () => {
    assert.equal(transientBanMs(1, 30000.5, 2, 180000), 30001);
    assert.equal(transientBanMs(2, 10000.25, 1.5, 180000), 15000);
  });

  it('clamps exponent at 6 and respects banMaxMs', () => {
    // errors=7, exponent = min(6,6) = 6 -> raw = 30000 * 2^6 = 1920000, capped 999999
    assert.equal(transientBanMs(7, 30000, 2, 999999), 999999);
  });
});
describe('ensureStarEntry', () => {
  it('creates a * entry when one does not exist', () => {
    const db = new Database(':memory:');
    db.exec(
      `CREATE TABLE IF NOT EXISTS proxy_health (proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*', errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0, frozen_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (proxy, target))`,
    );
    db.exec(
      `CREATE TABLE IF NOT EXISTS validation_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started INTEGER NOT NULL, finished INTEGER, total INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, exit_code INTEGER)`,
    );
    const health = new HealthStore(db, { pruneAfterMs: 0, fatalBanMs: 300000 });
    const entry = ensureStarEntry(health, 'http://test:8080');
    assert.ok(entry);
    assert.equal(entry.latency, 9999);
    health.stop();
  });
});

function memHealth() {
  const db = new Database(':memory:');
  db.exec(
    `CREATE TABLE IF NOT EXISTS proxy_health (proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*', errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0, frozen_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (proxy, target))`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS validation_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started INTEGER NOT NULL, finished INTEGER, total INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, exit_code INTEGER)`,
  );
  return { db, health: new HealthStore(db, { pruneAfterMs: 60000, fatalBanMs: 300000 }) };
}

describe('applyFailure ban interaction', () => {
  it('transient failure does not truncate a longer fatal ban', () => {
    const h = entry();
    applyFailure(h, { code: 'ECONNREFUSED' }, CONFIG, 1000);
    assert.equal(h.bannedUntil, 1000 + CONFIG.fatalBanMs); // 301000
    applyFailure(h, { code: 'ETIMEDOUT' }, CONFIG, 2000);
    // transient ban would be 2000 + 30000 = 32000 — must keep the fatal ban
    assert.equal(h.bannedUntil, 1000 + CONFIG.fatalBanMs);
  });
});

describe('HealthStore boot prune', () => {
  it('does not re-ban an already-expired freeze', () => {
    const { db, health } = memHealth();
    const past = Date.now() - 60000;
    db.prepare(`INSERT INTO proxy_health (proxy, target, fatal_errors, frozen_until) VALUES (?, '*', 3, ?)`).run('http://old:8080', past);
    health.stop();
    const health2 = new HealthStore(db, { pruneAfterMs: 60000, fatalBanMs: 300000 });
    const e = health2.get('http://old:8080');
    assert.ok(e);
    assert.equal(e.frozenUntil, past); // untouched
    assert.equal(e.bannedUntil, 0); // no fresh ban imposed
    health2.stop();
  });

  it('demotes a live freeze to a finite ban', () => {
    const { db, health } = memHealth();
    const future = Date.now() + 60000;
    db.prepare(`INSERT INTO proxy_health (proxy, target, fatal_errors, frozen_until) VALUES (?, '*', 3, ?)`).run('http://frozen:8080', future);
    health.stop();
    const health2 = new HealthStore(db, { pruneAfterMs: 60000, fatalBanMs: 300000 });
    const e = health2.get('http://frozen:8080');
    assert.ok(e);
    assert.equal(e.frozenUntil, 0);
    assert.ok(e.bannedUntil > Date.now());
    health2.stop();
  });
});

describe('recordFailure preclassification', () => {
  it('honors an explicit transient class even when the message matches the fatal regex', () => {
    const { health } = memHealth();
    // Health-check TLS failure in non-strict mode: message contains "TLS",
    // which classifyError would call fatal, freezing the proxy for a
    // target certificate problem the operator explicitly relaxed.
    health.recordFailure('http://p:8080', 'example.com:443', new Error('TLS unauthorized: self-signed certificate'), CONFIG, 1000, { errorClass: 'transient' });
    const e = health.getTarget('http://p:8080', 'example.com:443')!;
    assert.equal(e.fatalErrors, 0);
    assert.equal(e.errors, 1);
    assert.equal(e.frozenUntil, 0);
    health.stop();
  });
});

describe('per-target isolation', () => {
  it('isolates bans and freeze events from the aggregate and other targets', () => {
    const db = new Database(':memory:');
    db.exec(
      `CREATE TABLE proxy_health (proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*', errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0, frozen_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (proxy, target))`,
    );
    const events = new EventLog();
    const health = new HealthStore(db, { pruneAfterMs: 60000, fatalBanMs: 300000 }, events);
    const proxy = 'http://p:8080';
    const now = Date.now();
    try {
      health.recordSuccess(proxy, 'other:443', 100, now);
      for (let i = 0; i < 4; i++) health.recordFailure(proxy, 'bad:443', { code: 'ECONNREFUSED' }, CONFIG, now + i);
      assert.equal(health.isAlive(proxy, 'bad:443', 3), false);
      assert.equal(health.isAlive(proxy, 'other:443', 3), true);
      assert.equal(health.isAlive(proxy, undefined, 3), true);
      assert.deepEqual(health.get(proxy), blankEntry());
      assert.deepEqual(
        events.all.map((event) => [event.type, event.target]),
        [
          ['ban', 'bad:443'],
          ['freeze', 'bad:443'],
          ['freeze_extended', 'bad:443'],
        ],
      );
      assert.match(events.all[0]?.detail ?? '', /fatalErrors=1/);
      assert.match(events.all[1]?.detail ?? '', /fatalErrors=3/);
    } finally {
      health.stop();
      db.close();
    }
  });

  it('keeps an aggregate ban after a target success and selects the clean target', () => {
    const { db, health } = memHealth();
    const proxy = 'http://p:8080';
    try {
      health.recordFailure(proxy, undefined, { code: 'ETIMEDOUT' }, CONFIG);
      const before = { ...health.get(proxy)! };
      health.recordSuccess(proxy, 'good:443', 100);
      assert.deepEqual(health.get(proxy), before);
      assert.equal(health.isAlive(proxy, 'good:443', 3), true);
      assert.equal(health.isAlive(proxy, undefined, 3), false);
      assert.equal(health.isAlive(proxy, '*', 3), false);
      assert.equal(health.isAlive(proxy, 'unknown:443', 3), false);
    } finally {
      health.stop();
      db.close();
    }
  });

  it('records undefined and star failures only in the aggregate', () => {
    const { db, health } = memHealth();
    const proxy = 'http://p:8080';
    try {
      health.recordSuccess(proxy, 'good:443', 100);
      const before = { ...health.getTarget(proxy, 'good:443')! };
      health.recordFailure(proxy, undefined, { code: 'ETIMEDOUT' }, CONFIG);
      health.recordFailure(proxy, '*', { code: 'ETIMEDOUT' }, CONFIG);
      assert.equal(health.get(proxy)?.errors, 2);
      assert.equal(health.isAlive(proxy, undefined, 3), false);
      assert.deepEqual(health.getTarget(proxy, 'good:443'), before);
      assert.equal(health.getTarget(proxy, 'other:443'), undefined);
      assert.equal(health.isAlive('http://missing:8080', undefined, 3), false);
      health.recordFailure(proxy, '', { code: 'ETIMEDOUT' }, CONFIG);
      assert.equal(health.get(proxy)?.errors, 3);
      assert.equal(health.getTarget(proxy, ''), undefined);
    } finally {
      health.stop();
      db.close();
    }
  });

  it('treats maxErrors as the first dead value', () => {
    const { db, health } = memHealth();
    try {
      health.set('http://alive:8080', entry({ errors: 2 }));
      health.set('http://dead:8080', entry({ errors: 3 }));
      assert.equal(health.isAlive('http://alive:8080', undefined, 3), true);
      assert.equal(health.isAlive('http://dead:8080', undefined, 3), false);
    } finally {
      health.stop();
      db.close();
    }
  });
});

describe('HealthStore delete tombstones', () => {
  it('recordFailure after delete() does not resurrect the entry', () => {
    const { health } = memHealth();
    health.recordFailure('http://gone:8080', undefined, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    assert.ok(health.has('http://gone:8080'));
    health.delete('http://gone:8080');
    assert.ok(!health.has('http://gone:8080'));
    // stale in-flight failure arriving after delete must be dropped
    health.recordFailure('http://gone:8080', undefined, { code: 'ETIMEDOUT' }, CONFIG, 2000);
    assert.ok(!health.has('http://gone:8080'));
    assert.equal(health.get('http://gone:8080'), undefined);
    health.stop();
  });

  it('recordSuccess after delete() does not resurrect the entry', () => {
    const { health } = memHealth();
    health.recordSuccess('http://gone:8080', undefined, 100, 1000);
    health.delete('http://gone:8080');
    health.recordSuccess('http://gone:8080', undefined, 100, 2000);
    assert.ok(!health.has('http://gone:8080'));
    health.stop();
  });

  it('explicit set() after delete() re-admits the proxy', () => {
    const { health } = memHealth();
    health.recordFailure('http://back:8080', undefined, { code: 'ETIMEDOUT' }, CONFIG, 1000);
    health.delete('http://back:8080');
    health.set('http://back:8080', blankEntry());
    health.recordSuccess('http://back:8080', undefined, 100, 2000);
    assert.ok(health.has('http://back:8080'));
    health.stop();
  });
});

describe('health:update', () => {
  it('emits a redacted identifier while retaining the credentialed persistence key', async () => {
    const db = new Database(':memory:');
    db.exec(
      `CREATE TABLE proxy_health (proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*', errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0, frozen_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (proxy, target))`,
    );
    db.exec(
      'CREATE TABLE validation_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started INTEGER NOT NULL, finished INTEGER, total INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, exit_code INTEGER)',
    );
    const health = new HealthStore(db, { pruneAfterMs: 0, fatalBanMs: 300000 });
    try {
      const raw = 'http://alice:secret@proxy.example:3128';
      const updates: { proxy: string; target: string }[] = [];
      health.on('health:update', (update) => updates.push(update));
      health.recordSuccess(raw, 'example.com:443', 100);
      await new Promise<void>((resolve) => process.nextTick(resolve));
      assert.equal(health.get(raw)?.successes, 0);
      assert.equal(health.getTarget(raw, 'example.com:443')?.successes, 1);
      assert.ok(updates.length > 0);
      assert.ok(updates.every((update) => update.proxy === 'proxy.example:3128'));
      assert.ok(updates.some((update) => update.target === 'example.com:443'));
    } finally {
      health.stop();
      db.close();
    }
  });
});

describe('classifyError — remaining branches', () => {
  it('EHOSTDOWN and ENETDOWN are fatal', () => {
    assert.equal(classifyError({ code: 'EHOSTDOWN' }), 'fatal');
    assert.equal(classifyError({ code: 'ENETDOWN' }), 'fatal');
  });

  it('SSL and protocol-error messages are fatal; unrelated messages are not', () => {
    assert.equal(classifyError({ message: 'SSL routines failure' }), 'fatal');
    assert.equal(classifyError({ message: 'protocol error from upstream' }), 'fatal');
    assert.equal(classifyError({ message: 'connection reset by peer' }), 'transient');
  });

  it('non-object and empty errors are transient', () => {
    assert.equal(classifyError(null), 'transient');
    assert.equal(classifyError(undefined), 'transient');
    assert.equal(classifyError('boom'), 'transient');
    assert.equal(classifyError({}), 'transient');
    assert.equal(classifyError({ code: undefined, message: undefined }), 'transient');
  });

  it('a non-numeric socksReply does not short-circuit message classification', () => {
    assert.equal(classifyError({ socksReply: '5', message: 'TLS handshake failed' }), 'fatal');
    assert.equal(classifyError({ socksReply: '5', message: 'timed out' }), 'transient');
  });
});

describe('applyFailure/applySuccess — caps and clamps', () => {
  it('fatalErrors does not grow past maxFatalErrors', () => {
    const h = entry({ fatalErrors: 3 });
    applyFailure(h, { code: 'ECONNREFUSED' }, CONFIG, 1000);
    assert.equal(h.fatalErrors, 3);
    assert.ok(h.frozenUntil > 1000);
  });

  it('negative latency sample keeps the previous latency', () => {
    const h = entry({ latency: 200 });
    applySuccess(h, -50, 1000);
    assert.equal(h.latency, 200);
  });

  it('zero latency sample is adopted through the EMA', () => {
    const h = entry({ latency: 200 });
    applySuccess(h, 0, 1000);
    assert.equal(h.latency, 140);
  });

  it('transientBanMs caps on non-finite multiplier growth', () => {
    assert.equal(transientBanMs(7, 30000, Number.POSITIVE_INFINITY, 180000), 180000);
  });
});
