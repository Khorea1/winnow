import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it, mock } from 'node:test';
import { assertBindAllowed, DEFAULTS, isLoopbackHost, loadConfig, type RotatorConfig, resolveBindHost, updateConfig } from '../config/index.js';

describe('bind host', () => {
  it('defaults to loopback and accepts trimmed overrides', () => {
    assert.equal(resolveBindHost({}), '127.0.0.1');
    assert.equal(resolveBindHost({ WINNOW_HOST: '  ' }), '127.0.0.1');
    assert.equal(resolveBindHost({ WINNOW_HOST: ' 0.0.0.0 ' }), '0.0.0.0');
    assert.equal(resolveBindHost({ WINNOW_HOST: '::1' }), '::1');
    assert.equal(resolveBindHost({ WINNOW_HOST: '[::1]' }), '::1');
  });

  it('rejects unsafe host values', () => {
    for (const host of ['foo bar', 'foo/bar', 'user@host']) {
      assert.throws(() => resolveBindHost({ WINNOW_HOST: host }), /WINNOW_HOST/);
    }
  });

  it('fails closed on non-loopback bind without explicit open-proxy opt-in', () => {
    for (const host of ['127.0.0.1', '::1', 'localhost']) assert.doesNotThrow(() => assertBindAllowed(host, {}));
    for (const host of ['0.0.0.0', '::', '192.168.1.10', 'example.com']) {
      assert.throws(() => assertBindAllowed(host, {}), /WINNOW_ALLOW_OPEN_PROXY/, host);
      // A dashboard token never authenticates proxy traffic, so it is not an opt-in.
      assert.throws(() => assertBindAllowed(host, { WINNOW_TOKEN: 'secret' }), /WINNOW_ALLOW_OPEN_PROXY/, host);
      for (const value of ['1', 'TrUe', 'YES', ' yes ']) assert.doesNotThrow(() => assertBindAllowed(host, { WINNOW_ALLOW_OPEN_PROXY: value }));
      for (const value of ['0', 'false', 'on', '']) assert.throws(() => assertBindAllowed(host, { WINNOW_ALLOW_OPEN_PROXY: value }), /WINNOW_ALLOW_OPEN_PROXY/);
    }
  });

  it('recognizes loopback hosts', () => {
    for (const host of ['127.0.0.1', '127.255.255.255', '::1', '[::1]', 'LOCALHOST']) assert.equal(isLoopbackHost(host), true);
    for (const host of ['128.0.0.1', '0.0.0.0', 'example.com']) assert.equal(isLoopbackHost(host), false);
  });
});

describe('DEFAULTS', () => {
  it('has expected default port', () => {
    assert.equal(DEFAULTS.port, 8080);
  });

  it('has expected retries', () => {
    assert.equal(DEFAULTS.retries, 5);
  });

  it('has expected timeout', () => {
    assert.equal(DEFAULTS.timeout, 3500);
    assert.equal(DEFAULTS.maxConnections, 1000);
  });

  it('healthCheckInterval defaults to 15000', () => {
    assert.equal(DEFAULTS.healthCheckInterval, 15000);
  });

  it('healthCheckCount defaults to 10', () => {
    assert.equal(DEFAULTS.healthCheckCount, 10);
  });

  it('healthCheckParallel defaults to true', () => {
    assert.equal(DEFAULTS.healthCheckParallel, true);
  });
  it('defaults maxConnections to 1000', () => {
    assert.equal(DEFAULTS.maxConnections, 1000);
  });

  it('has expected ban defaults', () => {
    assert.equal(DEFAULTS.banBaseMs, 30000);
    assert.equal(DEFAULTS.banMaxMs, 180000);
    assert.equal(DEFAULTS.banMultiplier, 2);
    assert.equal(DEFAULTS.fatalBanMs, 300000);
    assert.equal(DEFAULTS.maxFatalErrors, 3);
  });

  it('has expected validation defaults', () => {
    assert.equal(DEFAULTS.validationMode, 'quick');
    assert.equal(DEFAULTS.validationThreads, 20);
    assert.equal(DEFAULTS.validationMaxLatency, 7000);
    assert.equal(DEFAULTS.validationConnectTimeout, 4);
    assert.equal(DEFAULTS.validationPrune, true);
  });

  it('DEFAULTS has all required fields', () => {
    const requiredFields = [
      'port',
      'proxyFile',
      'targets',
      'retries',
      'maxErrors',
      'timeout',
      'maxFatalErrors',
      'fatalBanMs',
      'banBaseMs',
      'banMultiplier',
      'banMaxMs',
      'pruneAfterMs',
      'upstreamIdleTimeout',
      'healthCheckInterval',
      'healthCheckCount',
      'healthCheckParallel',
      'sessionAffinityMs',
      'preConnectJitterMs',
      'maxConnections',
    ];
    for (const f of requiredFields) {
      assert.ok(f in DEFAULTS, `DEFAULTS missing ${f}`);
    }
  });
});

describe('loadConfig', () => {
  it('loads from a valid config file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;

    try {
      fs.writeFileSync(
        configPath,
        JSON.stringify({
          port: 9090,
          proxyFile: 'test.txt',
          targets: ['example.com:80'],
          retries: 3,
        }),
      );

      const cfg = loadConfig();
      assert.equal(cfg.port, 9090);
      // proxyFile is resolved to absolute path
      assert.ok(cfg.proxyFile.endsWith('/test.txt'), `expected /test.txt suffix, got ${cfg.proxyFile}`);
      assert.deepEqual(cfg.targets, ['example.com:80']);
      assert.equal(cfg.retries, 3);
      // Other values fall back to defaults
      assert.equal(cfg.timeout, DEFAULTS.timeout);
      assert.equal(cfg.banBaseMs, DEFAULTS.banBaseMs);
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('clamps out-of-range values', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;

    try {
      fs.writeFileSync(
        configPath,
        JSON.stringify({
          port: 99999,
          retries: -1,
          banBaseMs: -5000,
          banMaxMs: 999999999,
          validationMode: 'invalid-mode',
          maxConnections: 0,
        }),
      );

      const cfg = loadConfig();
      assert.equal(cfg.port, DEFAULTS.port); // clamped (99999 > 65535)
      assert.equal(cfg.retries, DEFAULTS.retries);
      assert.equal(cfg.banBaseMs, DEFAULTS.banBaseMs);
      assert.equal(cfg.banMaxMs, DEFAULTS.banMaxMs); // clamped by banBaseMs lower bound + default
      assert.equal(cfg.validationMode, DEFAULTS.validationMode); // invalid -> default
      assert.equal(cfg.maxConnections, DEFAULTS.maxConnections);
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  it('rejects validationBaseUrl pointing to blocked targets', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;
    try {
      fs.writeFileSync(configPath, JSON.stringify({ validationBaseUrl: 'http://localhost:8080' }));
      const cfg = loadConfig();
      assert.equal(cfg.validationBaseUrl, DEFAULTS.validationBaseUrl);
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('creates config file with defaults if missing', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;

    try {
      assert.equal(fs.existsSync(configPath), false);
      const cfg = loadConfig();
      assert.ok(fs.existsSync(path.dirname(configPath)));
      assert.ok(fs.existsSync(configPath));
      assert.equal(cfg.port, DEFAULTS.port);
      assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).proxyFile, 'proxies.txt');
      // proxyFile resolved to absolute path
      assert.ok(cfg.proxyFile.endsWith('/proxies.txt'), `expected /proxies.txt suffix, got ${cfg.proxyFile}`);
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  it('accepts tcp-only as a valid validation mode', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;

    try {
      fs.writeFileSync(configPath, JSON.stringify({ validationMode: 'tcp-only' }));
      const cfg = loadConfig();
      assert.equal(cfg.validationMode, 'tcp-only');
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('clamps healthCheckInterval out of range', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-test-'));
    const configPath = path.join(dir, 'config.json');
    const orig = process.env.WINNOW_CONFIG;
    process.env.WINNOW_CONFIG = configPath;

    try {
      fs.writeFileSync(
        configPath,
        JSON.stringify({
          healthCheckInterval: 0,
        }),
      );

      const cfg = loadConfig();
      assert.equal(cfg.healthCheckInterval, false);

      fs.writeFileSync(
        configPath,
        JSON.stringify({
          healthCheckInterval: false,
        }),
      );

      const cfg2 = loadConfig();
      assert.equal(cfg2.healthCheckInterval, false);
    } finally {
      if (orig) process.env.WINNOW_CONFIG = orig;
      else delete process.env.WINNOW_CONFIG;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('config sanitization regressions', () => {
  let dir: string;
  let saved: NodeJS.ProcessEnv;

  before(() => {
    saved = { ...process.env };
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-sanitize-'));
    process.env.WINNOW_CONFIG = path.join(dir, 'config.json');
    process.env.WINNOW_DATA_DIR = dir;
    delete process.env.PORT;
    delete process.env.WINNOW_PORT;
    delete process.env.PROXY_FILE;
    delete process.env.WINNOW_PROXY_FILE;
  });

  after(() => {
    process.env = saved;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('rejects invalid validator addresses and normalizes valid addresses', () => {
    for (const baseUrl of ['file:///tmp', 'http://example.com/?q=1', 'http://user:pass@example.com', 'http://localhost', 'http://example.com/#x']) {
      fs.writeFileSync(process.env.WINNOW_CONFIG!, JSON.stringify({ validationBaseUrl: baseUrl }));
      assert.equal(loadConfig().validationBaseUrl, DEFAULTS.validationBaseUrl, baseUrl);
    }
    for (const tlsHost of ['example.com:443', 'example.com\r\nx', '[::1]']) {
      fs.writeFileSync(process.env.WINNOW_CONFIG!, JSON.stringify({ validationTlsHost: tlsHost }));
      assert.equal(loadConfig().validationTlsHost, DEFAULTS.validationTlsHost, tlsHost);
    }
    fs.writeFileSync(
      process.env.WINNOW_CONFIG!,
      JSON.stringify({ validationBaseUrl: 'https://example.com/path///', validationTlsHost: '[2606:4700:4700::1111]' }),
    );
    const cfg = loadConfig();
    assert.equal(cfg.validationBaseUrl, 'https://example.com/path');
    assert.equal(cfg.validationTlsHost, '2606:4700:4700::1111');
  });

  it('strictly filters, deduplicates and limits targets without restoring defaults', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        targets: ['example.com:99999', 'example.com:443abc', '::1', 'localhost', 'Example.com', 'example.com.:443', '[2606:4700:4700::1111]:443'],
      }),
    );
    assert.deepEqual(loadConfig().targets, ['example.com:443', '[2606:4700:4700::1111]:443']);
    for (const targets of [[], ['localhost', '127.0.0.1', '[::1]']]) {
      fs.writeFileSync(configPath, JSON.stringify({ targets }));
      assert.deepEqual(loadConfig().targets, []);
    }
    fs.writeFileSync(configPath, JSON.stringify({ targets: Array.from({ length: 55 }, (_, i) => `host${i}.example`) }));
    assert.equal(loadConfig().targets.length, 50);
    fs.writeFileSync(configPath, JSON.stringify({ targets: null }));
    assert.deepEqual(loadConfig().targets, DEFAULTS.targets);
  });

  it('drops unknown keys from runtime and persisted config', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    fs.writeFileSync(configPath, JSON.stringify({ secret: 'private' }));
    assert.equal('secret' in loadConfig(), false);
    assert.equal('secret' in updateConfig({ retries: 2 }), false);
    assert.equal('secret' in JSON.parse(fs.readFileSync(configPath, 'utf8')), false);
  });

  it('keeps a configured port when environment overrides are invalid', () => {
    fs.writeFileSync(process.env.WINNOW_CONFIG!, JSON.stringify({ port: 9090 }));
    for (const value of ['8080.5', '80abc']) {
      process.env.PORT = value;
      process.env.WINNOW_PORT = value;
      assert.equal(loadConfig().port, 9090);
    }
    delete process.env.PORT;
    delete process.env.WINNOW_PORT;
  });

  it('persists internal proxy paths relatively and external paths absolutely', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    const internal = path.join(dir, 'lists', 'proxies.txt');
    fs.writeFileSync(configPath, JSON.stringify({ proxyFile: internal }));
    assert.equal(updateConfig({ retries: 2 }).proxyFile, internal);
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).proxyFile, path.join('lists', 'proxies.txt'));
    const external = path.join(path.dirname(dir), 'external-proxies.txt');
    fs.writeFileSync(configPath, JSON.stringify({ proxyFile: external }));
    assert.equal(updateConfig({ retries: 2 }).proxyFile, external);
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).proxyFile, external);
  });

  it('adjusts banMaxMs to banBaseMs when the maximum is smaller', () => {
    fs.writeFileSync(process.env.WINNOW_CONFIG!, JSON.stringify({ banBaseMs: 60000, banMaxMs: 30000 }));
    assert.equal(loadConfig().banMaxMs, 60000);
  });
});

describe('updateConfig', () => {
  let configDir: string;
  let origWinnowConfig: string | undefined;

  before(() => {
    origWinnowConfig = process.env.WINNOW_CONFIG;
    configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-config-test-'));
    process.env.WINNOW_CONFIG = path.join(configDir, 'config.json');
  });

  after(() => {
    if (origWinnowConfig) process.env.WINNOW_CONFIG = origWinnowConfig;
    else delete process.env.WINNOW_CONFIG;
    fs.rmSync(configDir, { recursive: true, force: true });
  });

  it('preserves invalid config bytes and signals an error', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    const bytes = Buffer.from('{"retries": 2,\n invalid \xff', 'latin1');
    fs.writeFileSync(configPath, bytes);
    assert.throws(() => updateConfig({ retries: 3 }));
    assert.deepEqual(fs.readFileSync(configPath), bytes);
    fs.writeFileSync(configPath, '[1,2]');
    assert.throws(() => updateConfig({ retries: 3 }), /not a JSON object/);
    assert.equal(fs.readFileSync(configPath, 'utf8'), '[1,2]');
    fs.unlinkSync(configPath);
  });

  it('signals rename failure and preserves the existing config', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    fs.writeFileSync(configPath, '{"retries":2}');
    const rename = mock.method(fs, 'renameSync', () => {
      throw Object.assign(new Error('write denied'), { code: 'EACCES' });
    });
    try {
      assert.throws(() => updateConfig({ retries: 3 }), /write denied/);
      assert.equal(fs.readFileSync(configPath, 'utf8'), '{"retries":2}');
      assert.deepEqual(fs.readdirSync(configDir), ['config.json']);
    } finally {
      rename.mock.restore();
      fs.unlinkSync(configPath);
    }
  });

  it('signals temporary file sync failures without changing the config', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    fs.writeFileSync(configPath, '{"retries":2}');
    const sync = mock.method(fs, 'fsyncSync', () => {
      throw Object.assign(new Error('sync failed'), { code: 'EIO' });
    });
    try {
      assert.throws(() => updateConfig({ retries: 3 }), /sync failed/);
      assert.equal(fs.readFileSync(configPath, 'utf8'), '{"retries":2}');
      assert.deepEqual(fs.readdirSync(configDir), ['config.json']);
    } finally {
      sync.mock.restore();
      fs.unlinkSync(configPath);
    }
  });

  it('tolerates unsupported directory sync but propagates actual sync errors', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    const originalSync = fs.fsyncSync;
    let directoryError = 'EINVAL';
    const sync = mock.method(fs, 'fsyncSync', (fd: number) => {
      if (fs.fstatSync(fd).isDirectory()) throw Object.assign(new Error('directory sync failed'), { code: directoryError });
      originalSync(fd);
    });
    try {
      assert.equal(updateConfig({ retries: 2 }).retries, 2);
      directoryError = 'EIO';
      assert.throws(() => updateConfig({ retries: 3 }), /directory sync failed/);
    } finally {
      sync.mock.restore();
      fs.unlinkSync(configPath);
    }
  });

  it('creates a private config and preserves its existing mode', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    updateConfig({ retries: 2 });
    assert.equal(fs.statSync(configPath).mode & 0o777, 0o600);
    fs.chmodSync(configPath, 0o640);
    updateConfig({ retries: 3 });
    assert.equal(fs.statSync(configPath).mode & 0o777, 0o640);
    fs.chmodSync(configPath, 0o600);
    updateConfig({ retries: 4 });
    assert.equal(fs.statSync(configPath).mode & 0o777, 0o600);
    fs.unlinkSync(configPath);
  });

  it('updates the target without replacing a config symlink', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    const target = path.join(configDir, 'target.json');
    fs.writeFileSync(target, '{"retries":2}', { mode: 0o600 });
    fs.symlinkSync('target.json', configPath);
    try {
      updateConfig({ retries: 3 });
      assert.equal(fs.lstatSync(configPath).isSymbolicLink(), true);
      assert.equal(JSON.parse(fs.readFileSync(target, 'utf8')).retries, 3);
      assert.equal(fs.statSync(target).mode & 0o777, 0o600);
    } finally {
      fs.unlinkSync(configPath);
      fs.unlinkSync(target);
    }
  });

  it('does not replace a dangling config symlink', () => {
    const configPath = process.env.WINNOW_CONFIG!;
    fs.symlinkSync('missing.json', configPath);
    try {
      assert.throws(() => updateConfig({ retries: 3 }));
      assert.equal(fs.lstatSync(configPath).isSymbolicLink(), true);
    } finally {
      fs.unlinkSync(configPath);
    }
  });

  it('updates allowed keys', () => {
    const result = updateConfig({
      retries: 10,
      validationMode: 'strict',
    });
    assert.equal(result.retries, 10);
    assert.equal(result.validationMode, 'strict');
  });

  it('updates targets (allowed key)', () => {
    const result = updateConfig({
      targets: ['example.com:80'],
    });
    assert.deepEqual(result.targets, ['example.com:80']);
  });

  it('ignores disallowed keys', () => {
    // Reset config file to clean state (previous tests may have modified it)
    fs.writeFileSync(process.env.WINNOW_CONFIG!, '{}', 'utf8');
    const result = updateConfig({
      nonexistent: '/evil/path',
    } as unknown as Partial<RotatorConfig>);
    assert.equal(result.retries, DEFAULTS.retries);
  });

  it('sanitizes updated values', () => {
    const result = updateConfig({
      retries: -5,
      banBaseMs: -1,
    });
    assert.equal(result.retries, DEFAULTS.retries);
    assert.equal(result.banBaseMs, DEFAULTS.banBaseMs);
  });
});

describe('updateConfig health check', () => {
  it('sanitizes maxConnections and permits hot reload updates', () => {
    const updated = updateConfig({ maxConnections: 42 }, DEFAULTS);
    assert.equal(updated.maxConnections, 42);
    const invalid = updateConfig({ maxConnections: -1 }, DEFAULTS);
    assert.equal(invalid.maxConnections, 1000);
  });
  let configDir: string;
  let origWinnowConfig: string | undefined;

  before(() => {
    origWinnowConfig = process.env.WINNOW_CONFIG;
    configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-config-test-'));
    process.env.WINNOW_CONFIG = path.join(configDir, 'config.json');
  });

  after(() => {
    if (origWinnowConfig) process.env.WINNOW_CONFIG = origWinnowConfig;
    else delete process.env.WINNOW_CONFIG;
    fs.rmSync(configDir, { recursive: true, force: true });
  });

  it('healthCheckInterval can be set to false via updateConfig', () => {
    const result = updateConfig({
      healthCheckInterval: false,
    });
    assert.equal(result.healthCheckInterval, false);
  });

  it('healthCheckCount and healthCheckParallel are sanitized in updateConfig', () => {
    const result = updateConfig({
      healthCheckCount: 999,
      healthCheckParallel: false,
    });
    assert.equal(result.healthCheckCount, DEFAULTS.healthCheckCount);
    assert.equal(result.healthCheckParallel, false);
  });

  it('tick picks up new healthCheckInterval after config change (simulates scheduleNextHealthCheck logic)', () => {
    // Start from DEFAULTS (avoids shared config file pollution from sibling tests)
    const configRef: { current: RotatorConfig } = { current: { ...DEFAULTS } };
    const originalInterval = configRef.current.healthCheckInterval;
    assert.equal(originalInterval, 15000);

    // Change the interval via updateConfig (as POST /api/config does)
    const updated = updateConfig({ healthCheckInterval: 30000 }, { ...configRef.current });
    Object.assign(configRef.current, updated);
    assert.equal(configRef.current.healthCheckInterval, 30000);

    // Simulate scheduleNextHealthCheck interval resolution
    const interval = configRef.current.healthCheckInterval as number | false;
    const ms = interval === false ? 5000 : typeof interval === 'number' && interval > 0 ? interval : 15000;
    assert.equal(ms, 30000);
  });

  it('tick uses correct polling ms when healthCheckInterval is false', () => {
    const configRef: { current: RotatorConfig } = { current: { ...DEFAULTS } };
    const updated = updateConfig({ healthCheckInterval: false }, { ...configRef.current });

    // Manually apply — updateConfig returns the sanitized result
    const interval: number | false = updated.healthCheckInterval;
    const ms = interval === false ? 5000 : typeof interval === 'number' && interval > 0 ? interval : 15000;
    assert.equal(ms, 5000);
  });

  it('string "false" does not flip boolean flags via truthiness', () => {
    const result = updateConfig(
      {
        validationInsecure: 'false',
        validationPrune: 'false',
        validationStrictTLS: 'false',
        validationAnonCheck: 'false',
        healthCheckParallel: 'false',
      } as never,
      { ...DEFAULTS },
    );
    assert.equal(result.validationInsecure, DEFAULTS.validationInsecure);
    assert.equal(result.validationPrune, DEFAULTS.validationPrune);
    assert.equal(result.validationStrictTLS, DEFAULTS.validationStrictTLS);
    assert.equal(result.validationAnonCheck, DEFAULTS.validationAnonCheck);
    assert.equal(result.healthCheckParallel, DEFAULTS.healthCheckParallel);
  });
});
