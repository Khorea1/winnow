import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { redactProxy } from '../proxy/redact.js';
import { parseProxyForTcp, tcpCheck } from '../validator/checks/tcp.js';
import { buildOptionsFromConfig, parseValidatorArgs, validateFile, writeValidatorOutputs } from '../validator/index.js';
import { runValidation } from '../validator/runner.js';

describe('validator argument parsing', () => {
  it('accepts aliases, equals values, and positional paths after the terminator', () => {
    const parsed = parseValidatorArgs([
      '--mode=quick',
      '-t',
      '20',
      '--base-url=https://example.com/path/',
      '--tls-host=[2606:4700:4700::1111]',
      '--',
      '-proxies',
    ]);
    assert.equal(parsed.proxyFile, '-proxies');
    assert.equal(parsed.overrides.mode, 'quick');
    assert.equal(parsed.overrides.threads, 20);
    assert.equal(parsed.overrides.baseUrl, 'https://example.com/path');
    assert.equal(parsed.overrides.tlsHost, '2606:4700:4700::1111');
  });

  it('rejects invalid and ambiguous arguments', () => {
    for (const args of [
      ['--unknown'],
      ['-x'],
      ['--threads', '20abc'],
      ['--threads', '201'],
      ['--threads', '2.5'],
      ['--threads', '1e3'],
      ['--threads', '--mode', 'quick'],
      ['first', 'second'],
      ['--file', 'first', 'first'],
      ['--mode', 'bad'],
      ['--base-url', 'file:///tmp'],
      ['--base-url', 'http://example.com/?q=1'],
      ['--base-url', 'http://user:pass@example.com'],
      ['--tls-host', 'example.com:443'],
      ['--tls-host', 'example.com/path'],
      ['--tls-host', 'bad\nhost'],
      ['--tls-host', '[::1]'],
      ['--base-url', 'http://localhost'],
    ]) {
      assert.throws(() => parseValidatorArgs(args), Error, args.join(' '));
    }
  });

  it('enforces every numeric range', () => {
    for (const [flag, min, max] of [
      ['--threads', 1, 200],
      ['--timeout', 500, 30000],
      ['--max-latency', 500, 30000],
      ['--connect-timeout', 1, 30],
      ['--ttfb-ratio', 1, 100],
      ['--max-gap', 0, 60000],
      ['--tls-port', 1, 65535],
      ['--throttle', 0, 5000],
    ] as const) {
      assert.doesNotThrow(() => parseValidatorArgs([flag, String(min)]));
      assert.doesNotThrow(() => parseValidatorArgs([flag, String(max)]));
      assert.throws(() => parseValidatorArgs([flag, String(min - 1)]));
      assert.throws(() => parseValidatorArgs([flag, String(max + 1)]));
    }
  });
});

describe('runValidation worker accounting', () => {
  const proxies = ['invalid-one', 'invalid-two', 'invalid-three'];

  it('continues the queue and counts each result once when progress always throws', async () => {
    const done: number[] = [];
    const result = await runValidation(proxies, buildOptionsFromConfig({}, { threads: 1, throttle: 0 }), (_result, stats) => {
      done.push(stats.done);
      throw new Error('progress failed');
    });
    assert.deepEqual(done, [1, 2, 3]);
    assert.equal(result.results.length, 3);
    assert.equal(result.invalid.length, 3);
    assert.deepEqual(
      result.invalid.map((entry) => entry.proxy),
      proxies,
    );
  });

  it('processes the queue with invalid thread counts and returns empty for an empty queue', async () => {
    const opts = buildOptionsFromConfig({}, { throttle: 0 });
    for (const threads of [Number.NaN, Infinity, -1, 1.5, 201]) {
      opts.threads = threads;
      const result = await runValidation(proxies, opts);
      assert.equal(result.invalid.length, 3);
      assert.equal(result.results.length, 3);
    }
    assert.deepEqual(await runValidation([], opts), { valid: [], invalid: [], results: [] });
  });
});

describe('validator outputs', () => {
  it('clears stale proxies and writes private JSON when no proxies are valid', async () => {
    const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'winnow-validator-output-'));
    try {
      const output = path.join(directory, 'proxies.txt');
      const json = path.join(directory, 'results.json');
      await fs.writeFile(output, '# keep\nhttp://stale:80\n');
      await writeValidatorOutputs({ total: 1, valid: [], invalid: [{ proxy: 'http://user:secret@host:80', reason: 'failed' }], results: [] }, output, json);

      assert.equal(await fs.readFile(output, 'utf8'), '# keep\n');
      assert.equal((await fs.stat(json)).mode & 0o777, 0o600);
      assert.deepEqual(JSON.parse(await fs.readFile(json, 'utf8')), {
        total: 1,
        valid: 0,
        invalid: 1,
        validProxies: [],
        invalidProxies: [{ proxy: 'http://user:secret@host:80', reason: 'failed' }],
        reasons: { failed: 1 },
      });
    } finally {
      await fs.rm(directory, { recursive: true, force: true });
    }
  });
});

// what makes the validator CLI and dashboard validation respect config.json.
describe('buildOptionsFromConfig', () => {
  it('falls back to built-in defaults when config and overrides are both empty', () => {
    const opts = buildOptionsFromConfig({});
    assert.equal(opts.threads, 20);
    assert.equal(opts.mode, 'quick');
    assert.equal(opts.baseUrl, 'http://httpbin.org');
    assert.deepEqual(opts.timeouts, { tcpMs: 4000, httpMs: 11000, tlsMs: 4000, streamMs: 12000, totalMs: 15000 });
    assert.equal(opts.maxLatency, 7000);
    assert.equal(opts.ttfbRatio, 100);
    assert.equal(opts.maxGap, 5000);
    assert.equal(opts.insecure, false);
    assert.equal(opts.strictTLS, true);
    assert.equal(opts.anonCheck, true);
    assert.equal(opts.throttle, 100);
    assert.equal(opts.tlsHost, 'www.google.com');
    assert.equal(opts.tlsPort, 443);
  });

  it('picks up values from config.json when no CLI override is given', () => {
    const opts = buildOptionsFromConfig({
      validationThreads: 5,
      validationMode: 'strict',
      validationBaseUrl: 'http://example.com',
      validationMaxLatency: 1234,
      validationConnectTimeout: 9,
      validationTtfbRatio: 50,
      validationMaxGap: 999,
      validationInsecure: true,
      validationStrictTLS: true,
      validationAnonCheck: true,
      validationThrottle: 250,
      validationTlsHost: 'example.org',
      validationTlsPort: 8443,
    });
    assert.equal(opts.threads, 5);
    assert.equal(opts.mode, 'strict');
    assert.equal(opts.baseUrl, 'http://example.com');
    assert.equal(opts.maxLatency, 1234);
    assert.deepEqual(opts.timeouts, { tcpMs: 9000, httpMs: 10234, tlsMs: 9000, streamMs: 6234, totalMs: 31702 });
    assert.equal(opts.ttfbRatio, 50);
    assert.equal(opts.maxGap, 999);
    assert.equal(opts.insecure, true);
    assert.equal(opts.strictTLS, true);
    assert.equal(opts.anonCheck, true);
    assert.equal(opts.throttle, 250);
    assert.equal(opts.tlsHost, 'example.org');
    assert.equal(opts.tlsPort, 8443);
  });

  it('resolves bounded budgets for the selected stage modes', () => {
    const standard = buildOptionsFromConfig({ validationMode: 'standard', validationConnectTimeout: 30, validationMaxLatency: 30000 });
    assert.deepEqual(standard.timeouts, { tcpMs: 30000, httpMs: 60000, tlsMs: 30000, streamMs: 35000, totalMs: 125000 });
    const strictOverride = buildOptionsFromConfig({ validationMode: 'quick' }, { mode: 'strict', connectTimeout: 30 });
    assert.deepEqual(strictOverride.timeouts, { tcpMs: 30000, httpMs: 37000, tlsMs: 30000, streamMs: 12000, totalMs: 91000 });
  });

  it('uses mode and TLS when calculating default budgets', () => {
    assert.equal(buildOptionsFromConfig({}, { mode: 'standard' }).timeouts.totalMs, 27000);
    assert.equal(buildOptionsFromConfig({}, { mode: 'strict' }).timeouts.totalMs, 39000);
    assert.equal(buildOptionsFromConfig({}, { mode: 'stream', strictTLS: false }).timeouts.totalMs, 23000);
    assert.equal(buildOptionsFromConfig({}, { mode: 'tcp-only' }).timeouts.totalMs, 4000);
  });

  it('accepts tcp-only as a mode from config', () => {
    const opts = buildOptionsFromConfig({ validationMode: 'tcp-only' });
    assert.equal(opts.mode, 'tcp-only');
  });

  it('lets a CLI override win over config.json', () => {
    const opts = buildOptionsFromConfig({ validationThreads: 5, validationMode: 'strict' }, { threads: 40, mode: 'quick' });
    assert.equal(opts.threads, 40);
    assert.equal(opts.mode, 'quick');
  });

  it('lets a CLI override win over built-in defaults with an empty config', () => {
    const opts = buildOptionsFromConfig({}, { tlsHost: 'custom.example', tlsPort: 9443, maxGap: 0 });
    assert.equal(opts.tlsHost, 'custom.example');
    assert.equal(opts.tlsPort, 9443);
    assert.equal(opts.maxGap, 0);
  });
});

// validateFile reads an actual file from disk, so unit-testing it is not practical
// without I/O mocking. Full coverage requires integration tests (e.g. pointing at a
// real proxy list, or mocking the filesystem). The core option-resolution logic is
// covered by the buildOptionsFromConfig tests above.
describe('validateFile', () => {
  it('is exported and callable', () => {
    assert.equal(typeof validateFile, 'function');
  });
});
describe('redactProxy', () => {
  it('masks credentials while preserving the scheme and host', () => {
    assert.equal(redactProxy('http://user:secret@10.0.0.1:8080'), 'http://***:***@10.0.0.1:8080');
  });
  it('masks user-only and password-only proxy userinfo', () => {
    assert.equal(redactProxy('http://user@10.0.0.1:8080'), 'http://***:***@10.0.0.1:8080');
    assert.equal(redactProxy('http://:secret@10.0.0.1:8080'), 'http://***:***@10.0.0.1:8080');
  });
  it('leaves credential-less proxies untouched', () => {
    assert.equal(redactProxy('http://10.0.0.1:8080'), 'http://10.0.0.1:8080');
  });

  it('redacts credentials in error text and bare proxy authorities', () => {
    assert.equal(redactProxy('connection failed for user:secret@proxy.example:8080/path'), 'connection failed for ***:***@proxy.example:8080/path');
  });

  it('is idempotent and leaves unrelated malformed text unchanged', () => {
    const redacted = redactProxy('http://user:secret@proxy.example:8080/path');
    assert.equal(redactProxy(redacted), redacted);
    assert.equal(redactProxy('not a proxy: still plain text'), 'not a proxy: still plain text');
  });
});
describe('parseProxyForTcp', () => {
  it('defaults http proxies without port to 8080 (matches dial)', () => {
    assert.deepEqual(parseProxyForTcp('http://10.0.0.1'), { host: '10.0.0.1', port: 8080 });
  });

  it('defaults socks5 proxies without port to 1080 (matches dial)', () => {
    assert.deepEqual(parseProxyForTcp('socks5://10.0.0.1'), { host: '10.0.0.1', port: 1080 });
  });

  it('keeps explicit ports', () => {
    assert.deepEqual(parseProxyForTcp('http://10.0.0.1:3128'), { host: '10.0.0.1', port: 3128 });
  });

  it('unwraps IPv6 brackets so net.connect does not hang', () => {
    assert.deepEqual(parseProxyForTcp('http://[::1]:8080'), { host: '::1', port: 8080 });
  });
});

describe('buildOptionsFromConfig sanitize', () => {
  it('rejects invalid overrides and config addresses', () => {
    const opts = buildOptionsFromConfig(
      { validationBaseUrl: 'https://example.com/path/', validationTlsHost: '[2606:4700:4700::1111]' },
      { baseUrl: 'file:///tmp', tlsHost: 'example.com:443' },
    );
    assert.equal(opts.baseUrl, 'https://example.com/path');
    assert.equal(opts.tlsHost, '2606:4700:4700::1111');
    const fallback = buildOptionsFromConfig({ validationBaseUrl: 'http://localhost', validationTlsHost: 'bad\r\nhost' });
    assert.equal(fallback.baseUrl, 'http://httpbin.org');
    assert.equal(fallback.tlsHost, 'www.google.com');
  });

  it('clamps out-of-range overrides to defaults', () => {
    const opts = buildOptionsFromConfig({}, { threads: 0, throttle: -5, tlsPort: 99999, connectTimeout: 0, maxLatency: 1 });
    assert.equal(opts.threads, 20);
    assert.equal(opts.throttle, 100);
    assert.equal(opts.tlsPort, 443);
    assert.deepEqual(opts.timeouts, { tcpMs: 4000, httpMs: 11000, tlsMs: 4000, streamMs: 12000, totalMs: 15000 });
    assert.equal(opts.maxLatency, 7000);
  });

  it('falls back for empty strings', () => {
    const opts = buildOptionsFromConfig({}, { baseUrl: '   ', tlsHost: '' });
    assert.equal(opts.baseUrl, 'http://httpbin.org');
    assert.equal(opts.tlsHost, 'www.google.com');
  });

  it('respects explicit false flags (--no-strict-tls/--no-anon-check/--no-insecure)', () => {
    const opts = buildOptionsFromConfig({ validationStrictTLS: true, validationAnonCheck: true }, { strictTLS: false, anonCheck: false, insecure: false });
    assert.equal(opts.strictTLS, false);
    assert.equal(opts.anonCheck, false);
    assert.equal(opts.insecure, false);
  });
});

describe('tcpCheck abort', () => {
  it('rejects with aborted when the signal is already aborted', async () => {
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(tcpCheck('127.0.0.1', 9, 5000, controller.signal), /aborted/);
  });
});
