import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { createLogger } from '../logger.js';
import { isBlockedTarget } from '../proxy/ssrf.js';
import { canonicalTargetKey } from '../proxy/targetKey.js';

const logger = createLogger('config');
export function resolveBindHost(env: NodeJS.ProcessEnv = process.env): string {
  const raw = env.WINNOW_HOST?.trim() || '127.0.0.1';
  const host = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  if (/[\s/@\\?#]/.test(host)) throw new Error('Invalid WINNOW_HOST: expected a hostname or IP address');
  return host;
}

export function isLoopbackHost(host: string): boolean {
  const h = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return h.toLowerCase() === 'localhost' || h === '::1' || (net.isIPv4(h) && h.startsWith('127.'));
}

export function allowsOpenProxy(env: NodeJS.ProcessEnv = process.env): boolean {
  return /^(1|true|yes)$/i.test(env.WINNOW_ALLOW_OPEN_PROXY?.trim() ?? '');
}

/** Fail closed: a non-loopback bind exposes an unauthenticated proxy.
 * WINNOW_TOKEN protects the dashboard/API only, never proxy traffic, so it
 * does not substitute for the explicit open-proxy opt-in. */
export function assertBindAllowed(host: string, env: NodeJS.ProcessEnv = process.env): void {
  if (isLoopbackHost(host) || allowsOpenProxy(env)) return;
  throw new Error(
    `Refusing to bind non-loopback host ${host}: proxy traffic is not authenticated (WINNOW_TOKEN protects only the dashboard/API). ` +
      'Set WINNOW_ALLOW_OPEN_PROXY=1 to explicitly allow an open proxy on this interface, or bind a loopback host.',
  );
}

// Config resolution path: WINNOW_CONFIG env > --config cli flag (set in index.ts) > default.
// Default respects WINNOW_DATA_DIR / DATA_DIR / cwd.
export function resolveDataDir(): string {
  const envDir = process.env.WINNOW_DATA_DIR || process.env.DATA_DIR;
  if (envDir?.trim()) return path.resolve(envDir.trim());
  return process.cwd();
}

export function getConfigPath(): string {
  const override = process.env.WINNOW_CONFIG;
  if (override?.trim()) return path.resolve(override.trim());
  return path.join(resolveDataDir(), 'config.json');
}

export interface RotatorConfig {
  port: number;
  proxyFile: string;
  targets: string[];
  retries: number;
  maxErrors: number;
  timeout: number;
  validationThreads: number;
  validationMode: 'quick' | 'standard' | 'strict' | 'stream' | 'tcp-only';
  validationBaseUrl: string;
  validationMaxLatency: number;
  validationConnectTimeout: number;
  validationThrottle: number;
  validationTtfbRatio: number;
  validationAnonCheck: boolean;
  validationInsecure: boolean;
  validationStrictTLS: boolean;
  validationPrune: boolean;
  validationMaxGap: number;
  validationTlsHost: string;
  validationTlsPort: number;
  // Proxy Health Tiers — fatal vs transient failure classification
  maxFatalErrors: number;
  fatalBanMs: number;
  banBaseMs: number;
  banMultiplier: number;
  banMaxMs: number;
  pruneAfterMs: number;
  upstreamIdleTimeout: number;
  // Health check tuning
  healthCheckInterval: number | false; // ms between ticks; false disables periodic checks entirely
  healthCheckCount: number; // proxies to test per tick
  healthCheckParallel: boolean; // true = Promise.allSettled (burst), false = serial for-loop
  // Session affinity — stick to same proxy per target for N ms (0 = disabled)
  sessionAffinityMs: number;
  // Pre-connect jitter — random delay before upstream dial (0 = disabled)
  preConnectJitterMs: number;
  maxConnections: number;
}

const DEFAULTS: RotatorConfig = {
  port: 8080,
  proxyFile: 'proxies.txt',
  targets: ['httpbin.org:80', 'opencode.ai:443'],
  retries: 5,
  maxErrors: 3,
  timeout: 3500,
  validationThreads: 20,
  validationMode: 'quick',
  validationBaseUrl: 'http://httpbin.org',
  validationMaxLatency: 7000,
  validationConnectTimeout: 4,
  validationThrottle: 100,
  validationTtfbRatio: 100,
  validationAnonCheck: true,
  validationInsecure: false,
  validationStrictTLS: true,
  validationPrune: true,
  validationMaxGap: 5000,
  validationTlsHost: 'www.google.com',
  validationTlsPort: 443,
  // Proxy Health Tiers defaults
  maxFatalErrors: 3,
  fatalBanMs: 5 * 60 * 1000, // 5 min immediate ban after a fatal error
  banBaseMs: 30 * 1000, // 30s base ban for transient errors
  banMultiplier: 2,
  banMaxMs: 3 * 60 * 1000,
  pruneAfterMs: 24 * 60 * 60 * 1000,
  upstreamIdleTimeout: 0,
  healthCheckInterval: 15000,
  healthCheckCount: 10,
  healthCheckParallel: true,
  sessionAffinityMs: 300000, // 5 min — stick to same proxy per target
  preConnectJitterMs: 0, // disabled by default (opt-in, adds latency)
  maxConnections: 1000,
};
const API_ALLOWED_KEYS = new Set<keyof RotatorConfig>([
  // 'port',         // REMOVED — not hot-reloadable
  // 'proxyFile',    // REMOVED — not hot-reloadable
  'retries',
  'maxErrors',
  'timeout',
  'targets',
  'validationThreads',
  'validationMode',
  'validationBaseUrl',
  'validationMaxLatency',
  'validationConnectTimeout',
  'validationThrottle',
  'validationTtfbRatio',
  'validationAnonCheck',
  'validationInsecure',
  'validationStrictTLS',
  'validationPrune',
  'validationMaxGap',
  'validationTlsHost',
  'validationTlsPort',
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
]);
function clampInt(value: unknown, min: number, max: number, def: number): number {
  if (typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max) return value;
  return def;
}
// Accepts non-integer numeric values (e.g., fractional timeouts).
function clampNum(value: unknown, min: number, max: number, def: number): number {
  return typeof value === 'number' && value >= min && value <= max ? value : def;
}
function ensureString(value: unknown, def: string, validate?: (s: string) => boolean): string {
  if (typeof value !== 'string' || !value.trim()) return def;
  const s = value.trim();
  return validate && !validate(s) ? def : s;
}
const HOSTNAME = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$/;

export function sanitizeValidationTlsHost(value: unknown): string | null {
  if (typeof value !== 'string' || [...value].some((ch) => ch <= ' ' || ch.charCodeAt(0) === 127 || ch === '%')) return null;
  const bracketed = value.startsWith('[') && value.endsWith(']');
  const host = bracketed ? value.slice(1, -1) : value;
  const ip = net.isIP(host);
  if ((bracketed && ip !== 6) || (!ip && (!HOSTNAME.test(host) || /^[\d.]+$/.test(host)))) return null;
  if (isBlockedTarget(host) || isBlockedTarget(host.replace(/\.$/, ''))) return null;
  return host;
}

export function sanitizeValidationBaseUrl(value: unknown): string | null {
  if (typeof value !== 'string' || [...value].some((ch) => ch <= ' ' || ch.charCodeAt(0) === 127 || ch === '?' || ch === '#') || !/^https?:\/\//i.test(value))
    return null;
  try {
    const url = new URL(value);
    if (url.username || url.password || /^https?:\/\/[^/]*@/i.test(value) || !sanitizeValidationTlsHost(url.hostname)) return null;
    return value.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

function sanitizeTarget(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const match = /^(\[[^\]]+\]|[^:[\]]+)(?::(\d+))?$/.exec(value);
  if (!match) return null;
  const rawHost = match[1];
  if (!rawHost) return null;
  const host = sanitizeValidationTlsHost(rawHost);
  if (!host || (rawHost.startsWith('[') && !net.isIPv6(host))) return null;
  const port = match[2] === undefined ? 443 : Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return canonicalTargetKey(host, port);
}

function persistedConfig(config: RotatorConfig): RotatorConfig {
  const relative = path.relative(resolveDataDir(), config.proxyFile);
  const proxyFile = relative && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative) ? relative : config.proxyFile;
  return { ...config, proxyFile };
}

const VALID_MODES = new Set(['quick', 'standard', 'strict', 'stream', 'tcp-only']);
function ensureBool(value: unknown, def: boolean): boolean {
  // Only a real boolean counts: "false" (string) from JSON/API must not
  // enable insecure mode or keep destructive pruning on via truthiness.
  return typeof value === 'boolean' ? value : def;
}
function ensureMode(value: unknown, def: 'quick' | 'standard' | 'strict' | 'stream' | 'tcp-only'): 'quick' | 'standard' | 'strict' | 'stream' | 'tcp-only' {
  if (typeof value !== 'string') return def;
  return VALID_MODES.has(value) ? (value as 'quick' | 'standard' | 'strict' | 'stream' | 'tcp-only') : def;
}

function sanitize(cfg: Record<string, unknown>): RotatorConfig {
  const c = { ...DEFAULTS };
  for (const key of Object.keys(DEFAULTS) as (keyof RotatorConfig)[]) {
    if (Object.hasOwn(cfg, key)) Object.assign(c, { [key]: cfg[key] });
  }
  c.port = clampInt(c.port, 1, 65535, DEFAULTS.port);
  c.retries = clampInt(c.retries, 1, 20, DEFAULTS.retries);
  c.maxErrors = clampInt(c.maxErrors, 0, 100, DEFAULTS.maxErrors);
  c.timeout = clampNum(c.timeout, 500, 60000, DEFAULTS.timeout);
  c.validationBaseUrl = sanitizeValidationBaseUrl(c.validationBaseUrl) ?? DEFAULTS.validationBaseUrl;
  c.validationMaxLatency = clampInt(c.validationMaxLatency, 500, 30000, DEFAULTS.validationMaxLatency);
  c.validationConnectTimeout = clampInt(c.validationConnectTimeout, 1, 30, DEFAULTS.validationConnectTimeout);
  c.validationThrottle = clampInt(c.validationThrottle, 0, 5000, DEFAULTS.validationThrottle);
  c.validationThreads = clampInt(c.validationThreads, 1, 200, DEFAULTS.validationThreads);
  c.validationMode = ensureMode(c.validationMode, DEFAULTS.validationMode);
  c.validationTtfbRatio = clampInt(c.validationTtfbRatio, 1, 100, DEFAULTS.validationTtfbRatio);
  c.validationMaxGap = clampInt(c.validationMaxGap, 0, 60000, DEFAULTS.validationMaxGap);
  c.validationTlsHost = sanitizeValidationTlsHost(c.validationTlsHost) ?? DEFAULTS.validationTlsHost;
  c.validationTlsPort = clampInt(c.validationTlsPort, 1, 65535, DEFAULTS.validationTlsPort);
  c.maxFatalErrors = clampInt(c.maxFatalErrors, 1, 100, DEFAULTS.maxFatalErrors);
  c.fatalBanMs = clampNum(c.fatalBanMs, 1000, 7 * 24 * 60 * 60 * 1000, DEFAULTS.fatalBanMs);
  c.banBaseMs = clampNum(c.banBaseMs, 1000, 60 * 60 * 1000, DEFAULTS.banBaseMs);
  c.banMultiplier = clampNum(c.banMultiplier, 1, 10, DEFAULTS.banMultiplier);
  c.banMaxMs = clampNum(c.banMaxMs, 1000, 24 * 60 * 60 * 1000, DEFAULTS.banMaxMs);
  if (c.banMaxMs < c.banBaseMs) {
    logger.warn({ banMaxMs: c.banMaxMs, banBaseMs: c.banBaseMs }, 'banMaxMs < banBaseMs, adjusting banMaxMs to banBaseMs');
    c.banMaxMs = c.banBaseMs;
  }
  c.pruneAfterMs = clampNum(c.pruneAfterMs, 60 * 1000, 30 * 24 * 60 * 60 * 1000, DEFAULTS.pruneAfterMs);
  c.validationInsecure = ensureBool(c.validationInsecure, DEFAULTS.validationInsecure);
  c.validationStrictTLS = ensureBool(c.validationStrictTLS, DEFAULTS.validationStrictTLS);
  c.validationPrune = ensureBool(c.validationPrune, DEFAULTS.validationPrune);
  c.validationAnonCheck = ensureBool(c.validationAnonCheck, DEFAULTS.validationAnonCheck);
  if (Array.isArray(c.targets)) {
    const targets = new Set<string>();
    for (const value of c.targets) {
      const target = sanitizeTarget(value);
      if (!target) {
        logger.warn({ target: value }, 'invalid or blocked target, removing');
      } else if (targets.size < 50) {
        targets.add(target);
      }
    }
    c.targets = [...targets];
  } else {
    c.targets = DEFAULTS.targets;
  }
  c.upstreamIdleTimeout = clampNum(c.upstreamIdleTimeout, 0, 120000, DEFAULTS.upstreamIdleTimeout);
  c.healthCheckInterval =
    c.healthCheckInterval === false || c.healthCheckInterval === 0
      ? false
      : (clampNum(c.healthCheckInterval as number, 1000, 300000, DEFAULTS.healthCheckInterval as number) as number | false);
  c.healthCheckCount = clampInt(c.healthCheckCount, 1, 200, DEFAULTS.healthCheckCount);
  c.healthCheckParallel = ensureBool(c.healthCheckParallel, DEFAULTS.healthCheckParallel);
  c.sessionAffinityMs = clampInt(c.sessionAffinityMs, 0, 86400000, DEFAULTS.sessionAffinityMs); // 0–24h
  c.preConnectJitterMs = clampInt(c.preConnectJitterMs, 0, 10000, DEFAULTS.preConnectJitterMs); // 0–10s
  c.maxConnections = clampInt(c.maxConnections, 1, 100000, DEFAULTS.maxConnections);
  c.proxyFile = ensureString(c.proxyFile, DEFAULTS.proxyFile, (s) => !s.includes('\0'));
  if (!path.isAbsolute(c.proxyFile)) c.proxyFile = path.resolve(resolveDataDir(), c.proxyFile);
  return c;
}

/**
 * Load configuration with the following precedence (lowest to highest):
 *   1. Compile-time DEFAULTS (lowest priority)
 *   2. JSON config file overrides
 *   3. Environment variable overrides (PROXY_FILE / WINNOW_PROXY_FILE, PORT / WINNOW_PORT,
 *      WINNOW_DATA_DIR / DATA_DIR, WINNOW_CONFIG)
 *   4. CLI argument overrides (applied in index.ts after loadConfig returns)
 *   5. sanitize() for bounds/validation (final pass)
 */

export function loadConfig(): RotatorConfig {
  const configPath = getConfigPath();
  let cfg: Record<string, unknown> = { ...DEFAULTS };
  try {
    if (fs.existsSync(configPath)) {
      const parsed: unknown = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) cfg = { ...cfg, ...(parsed as Record<string, unknown>) };
    } else {
      const dir = path.dirname(configPath);
      try {
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      } catch {}
      fs.writeFileSync(configPath, `${JSON.stringify(persistedConfig(sanitize({ ...DEFAULTS })), null, 2)}\n`);
    }
  } catch (e: unknown) {
    if (e instanceof SyntaxError) {
      logger.error({ err: (e as Error).message }, 'Parse error in config file');
    } else {
      logger.warn({ err: (e as Error).message }, 'Error reading config');
    }
  }
  {
    const proxyFile = process.env.PROXY_FILE?.trim();
    if (proxyFile) cfg.proxyFile = proxyFile;
  }
  {
    const winnowProxyFile = process.env.WINNOW_PROXY_FILE?.trim();
    if (winnowProxyFile) cfg.proxyFile = winnowProxyFile;
  }
  if (process.env.PORT?.trim()) {
    const port = Number(process.env.PORT.trim());
    if (/^\d+$/.test(process.env.PORT?.trim() ?? '') && Number.isInteger(port) && port >= 1 && port <= 65535) {
      cfg.port = port;
    } else {
      logger.warn({ port: process.env.PORT }, 'Invalid PORT env value, keeping previous value');
    }
  }
  if (process.env.WINNOW_PORT?.trim()) {
    const port = Number(process.env.WINNOW_PORT.trim());
    if (/^\d+$/.test(process.env.WINNOW_PORT.trim()) && Number.isInteger(port) && port >= 1 && port <= 65535) {
      cfg.port = port;
    } else {
      logger.warn({ port: process.env.WINNOW_PORT }, 'Invalid WINNOW_PORT env value, keeping previous value');
    }
  }
  return sanitize(cfg);
}

export function updateConfig(patch: Partial<RotatorConfig>, currentRuntime?: Partial<RotatorConfig>): RotatorConfig {
  let configPath = getConfigPath();
  let mode = 0o600;
  let current: Record<string, unknown> = {};
  try {
    const stat = fs.lstatSync(configPath);
    if (stat.isSymbolicLink()) configPath = fs.realpathSync(configPath);
    mode = fs.statSync(configPath).mode & 0o7777;
    const parsed: unknown = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('config file is not a JSON object; refusing to overwrite it');
    current = { ...(parsed as Record<string, unknown>) };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    if (fs.existsSync(configPath) || fs.lstatSync(configPath, { throwIfNoEntry: false })?.isSymbolicLink()) throw error;
  }
  // Apply runtime values (CLI overrides) as base before patch
  if (currentRuntime) {
    for (const k of API_ALLOWED_KEYS) {
      const rv = (currentRuntime as Record<string, unknown>)[k];
      if (rv !== undefined && (current as Record<string, unknown>)[k] === undefined) {
        current[k] = rv;
      }
    }
  }
  for (const k of API_ALLOWED_KEYS) {
    if ((patch as Record<string, unknown>)[k] !== undefined) current[k] = (patch as Record<string, unknown>)[k];
  }
  const sanitized = sanitize(current);
  const dir = path.dirname(configPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpFile = path.join(dir, `.${path.basename(configPath)}.tmp-${crypto.randomBytes(8).toString('hex')}`);
  let created = false;
  try {
    const fd = fs.openSync(tmpFile, 'wx', mode);
    created = true;
    try {
      fs.fchmodSync(fd, mode);
      fs.writeFileSync(fd, `${JSON.stringify(persistedConfig(sanitized), null, 2)}\n`, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpFile, configPath);
    created = false;
    let dirFd: number | undefined;
    try {
      dirFd = fs.openSync(dir, 'r');
      fs.fsyncSync(dirFd);
    } catch (error) {
      if (!['EINVAL', 'ENOTSUP', 'ENOSYS', 'EISDIR'].includes((error as NodeJS.ErrnoException).code || '')) throw error;
    } finally {
      if (dirFd !== undefined) fs.closeSync(dirFd);
    }
  } finally {
    if (created) fs.rmSync(tmpFile, { force: true });
  }
  return sanitized;
}
export { DEFAULTS };
