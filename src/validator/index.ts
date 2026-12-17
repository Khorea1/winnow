import fs from 'node:fs';
import { isIP } from 'node:net';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { atomicRewrite } from '../atomicRewrite.js';
import { loadConfig } from '../config/index.js';
import { createLogger } from '../logger.js';
import { replaceValidatedProxies } from '../proxy/proxyFile.js';
import { publicProxyKey, redactProxyText } from '../proxy/redact.js';
import { runValidation } from './runner.js';
import type { ProgressCallback, ProxyResult, Timeouts, ValidatorOptions, ValidatorOptionsOverrides } from './types.js';

const logger = createLogger('validator');

interface ValidationConfigFragment {
  validationThreads?: number;
  validationMode?: 'quick' | 'standard' | 'strict' | 'stream' | 'tcp-only';
  validationBaseUrl?: string;
  validationConnectTimeout?: number;
  validationMaxLatency?: number;
  validationTtfbRatio?: number;
  validationMaxGap?: number;
  validationInsecure?: boolean;
  validationStrictTLS?: boolean;
  validationAnonCheck?: boolean;
  validationThrottle?: number;
  validationTlsHost?: string;
  validationTlsPort?: number;
}

export function buildOptionsFromConfig(config: ValidationConfigFragment, overrides: ValidatorOptionsOverrides = {}): ValidatorOptions {
  const validModes = ['quick', 'standard', 'strict', 'stream', 'tcp-only'] as const;
  type ValidMode = (typeof validModes)[number];
  const configMode = config.validationMode && validModes.includes(config.validationMode as ValidMode) ? (config.validationMode as ValidMode) : undefined;
  if (!configMode && config.validationMode) {
    logger.warn({ mode: config.validationMode }, 'invalid validationMode, falling back to quick');
  }
  const clampInt = (v: unknown, min: number, max: number, def: number): number =>
    typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max ? v : def;
  const nonEmpty = (v: unknown, def: string): string => (typeof v === 'string' && v.trim() ? v.trim() : def);
  if (overrides.mode && !validModes.includes(overrides.mode as ValidMode)) {
    logger.warn({ mode: overrides.mode }, 'invalid CLI validation mode, falling back to config/default');
  }
  const mode = overrides.mode && validModes.includes(overrides.mode as ValidMode) ? (overrides.mode as ValidMode) : (configMode ?? 'quick');
  const connectSeconds = clampInt(overrides.connectTimeout ?? config.validationConnectTimeout, 1, 30, 4);
  const tcpMs = clampInt(connectSeconds * 1000, 1000, 30000, 4000);
  const maxLatency = clampInt(overrides.maxLatency ?? config.validationMaxLatency, 500, 30000, 7000);
  const timeouts: Timeouts = {
    tcpMs,
    httpMs: clampInt(maxLatency + tcpMs, 1500, 60000, 11000),
    tlsMs: clampInt(tcpMs, 1000, 30000, 4000),
    streamMs: clampInt(mode === 'strict' ? 35000 : 25000, 1000, 60000, 25000),
  };
  return {
    threads: clampInt(overrides.threads ?? config.validationThreads, 1, 200, 20),
    mode,
    baseUrl: nonEmpty(overrides.baseUrl ?? config.validationBaseUrl, 'http://httpbin.org'),
    timeouts,
    maxLatency,
    ttfbRatio: clampInt(overrides.ttfbRatio ?? config.validationTtfbRatio, 1, 100, 100),
    maxGap: clampInt(overrides.maxGap ?? config.validationMaxGap, 0, 60000, 5000),
    insecure: overrides.insecure ?? config.validationInsecure ?? false,
    strictTLS: overrides.strictTLS ?? config.validationStrictTLS ?? true,
    anonCheck: overrides.anonCheck ?? config.validationAnonCheck ?? true,
    throttle: clampInt(overrides.throttle ?? config.validationThrottle, 0, 5000, 100),
    tlsHost: nonEmpty(overrides.tlsHost ?? config.validationTlsHost, 'www.google.com'),
    tlsPort: clampInt(overrides.tlsPort ?? config.validationTlsPort, 1, 65535, 443),
  };
}
export async function validateFile(
  filePath: string,
  opts: ValidatorOptions,
  onProgress?: ProgressCallback,
  abortSignal?: AbortSignal,
): Promise<ValidationFileResult> {
  if (!fs.existsSync(filePath)) throw new Error(`File not found: ${filePath}`);
  const stat = fs.statSync(filePath);
  if (stat.size > 10 * 1024 * 1024) throw new Error('File too large');
  const uniqSet = new Set<string>();
  const rl = readline.createInterface({ input: fs.createReadStream(filePath, 'utf8'), crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith('#')) uniqSet.add(trimmed);
  }
  const uniq = Array.from(uniqSet);

  const result = await runValidation(uniq, opts, onProgress, abortSignal);

  return {
    total: uniq.length,
    valid: result.valid,
    invalid: result.invalid,
    results: result.results,
  };
}

export interface ValidationFileResult {
  total: number;
  valid: string[];
  invalid: { proxy: string; reason: string }[];
  results: ProxyResult[];
}

export async function writeValidatorOutputs(result: ValidationFileResult, output: string, jsonOutput: string) {
  if (output) {
    await atomicRewrite(output, (content) => replaceValidatedProxies(content, result.valid));
    console.log(`Saved to ${output}`);
  }

  if (jsonOutput) {
    const reasons: Record<string, number> = {};
    for (const inv of result.invalid) {
      reasons[inv.reason] = (reasons[inv.reason] || 0) + 1;
    }
    const json = {
      total: result.total,
      valid: result.valid.length,
      invalid: result.invalid.length,
      validProxies: result.valid,
      invalidProxies: result.invalid.map((i) => ({ proxy: i.proxy, reason: i.reason })),
      reasons,
    };
    await atomicRewrite(jsonOutput, () => JSON.stringify(json, null, 2));
  }
}

export function parseValidatorArgs(args: string[]) {
  let proxyFile = '';
  let positional = '';
  let output = '';
  let jsonOutput = '';
  let help = false;
  let positionalOnly = false;
  const overrides: ValidatorOptionsOverrides = {};
  const valueFlags: Record<string, string> = {
    '-f': 'file',
    '--file': 'file',
    '-t': 'threads',
    '--threads': 'threads',
    '-o': 'output',
    '--output': 'output',
    '-j': 'json',
    '--json': 'json',
    '--json-output': 'json',
    '-m': 'mode',
    '--mode': 'mode',
    '-b': 'baseUrl',
    '--base-url': 'baseUrl',
    '--timeout': 'maxLatency',
    '--max-latency': 'maxLatency',
    '--connect-timeout': 'connectTimeout',
    '--ttfb-ratio': 'ttfbRatio',
    '--max-gap': 'maxGap',
    '--tls-host': 'tlsHost',
    '--tls-port': 'tlsPort',
    '-T': 'throttle',
    '--throttle': 'throttle',
  };
  const booleanFlags: Record<string, [keyof ValidatorOptionsOverrides, boolean]> = {
    '-i': ['insecure', true],
    '--insecure': ['insecure', true],
    '--no-insecure': ['insecure', false],
    '-s': ['strictTLS', true],
    '--strict-tls': ['strictTLS', true],
    '--no-strict-tls': ['strictTLS', false],
    '-a': ['anonCheck', true],
    '--anon-check': ['anonCheck', true],
    '--no-anon-check': ['anonCheck', false],
  };
  const ranges: Record<string, [number, number]> = {
    threads: [1, 200],
    maxLatency: [500, 30000],
    connectTimeout: [1, 30],
    ttfbRatio: [1, 100],
    maxGap: [0, 60000],
    tlsPort: [1, 65535],
    throttle: [0, 5000],
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === undefined) continue;
    if (!positionalOnly && arg === '--') {
      positionalOnly = true;
      continue;
    }
    if (positionalOnly || !arg.startsWith('-')) {
      if (positional) throw new Error('duplicate positional proxy file');
      positional = arg;
      continue;
    }
    const equal = arg.indexOf('=');
    const flag = equal < 0 ? arg : arg.slice(0, equal);
    const inline = equal < 0 ? undefined : arg.slice(equal + 1);
    if (flag === '-h' || flag === '--help' || flag === '--ajuda') {
      if (inline !== undefined) throw new Error(`${flag} does not accept a value`);
      help = true;
      continue;
    }
    const booleanFlag = booleanFlags[flag];
    if (booleanFlag) {
      if (inline !== undefined) throw new Error(`${flag} does not accept a value`);
      const [key, value] = booleanFlag;
      Object.assign(overrides, { [key]: value });
      continue;
    }
    const key = valueFlags[flag];
    if (!key) throw new Error(`unknown option: ${flag}`);
    const value = inline === undefined ? args[++i] : inline;
    if (!value || (inline === undefined && value.startsWith('-'))) throw new Error(`missing or invalid value for ${flag}`);
    const range = ranges[key];
    if (range) {
      const number = Number(value);
      if (!/^-?\d+$/.test(value) || !Number.isSafeInteger(number) || number < range[0] || number > range[1]) {
        throw new Error(`${flag} must be an integer between ${range[0]} and ${range[1]}`);
      }
      Object.assign(overrides, { [key]: number });
    } else if (key === 'file') {
      proxyFile = value;
    } else if (key === 'output') {
      output = value;
    } else if (key === 'json') {
      jsonOutput = value;
    } else if (key === 'mode') {
      if (!['quick', 'standard', 'strict', 'tcp-only', 'stream'].includes(value)) throw new Error(`invalid mode: ${value}`);
      overrides.mode = value as ValidatorOptions['mode'];
    } else if (key === 'baseUrl') {
      let url: URL;
      try {
        url = new URL(value);
      } catch {
        throw new Error('invalid --base-url: expected an HTTP or HTTPS URL');
      }
      if (
        !['http:', 'https:'].includes(url.protocol) ||
        url.username ||
        url.password ||
        [...value].some((ch) => ch <= ' ' || ch.charCodeAt(0) === 127 || ch === '?' || ch === '#') ||
        /^https?:\/\/[^/]*@/i.test(value)
      ) {
        throw new Error('invalid --base-url: use HTTP or HTTPS without credentials, query, or fragment');
      }
      overrides.baseUrl = value.replace(/\/+$/, '');
    } else if (key === 'tlsHost') {
      const host = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
      const ip = isIP(host);
      if (
        (value.startsWith('[') && ip !== 6) ||
        (!ip && !/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$/.test(host))
      ) {
        throw new Error('invalid --tls-host: expected a hostname or IP address without a port');
      }
      overrides.tlsHost = host;
    }
  }
  if (proxyFile && positional) throw new Error('use either --file or a positional proxy file, not both');
  proxyFile ||= positional;
  return { proxyFile, output, jsonOutput, overrides, help };
}

export async function cliMain() {
  const { proxyFile, output, jsonOutput, overrides, help } = parseValidatorArgs(process.argv.slice(2));
  if (help) {
    console.log(`
Usage: validator [options] [<proxy-file>]

Options:
  --file <path>         Proxy file to validate
  --mode <mode>         quick | standard | strict | tcp-only | stream
  --threads <n>         Concurrent validation threads
  --timeout <ms>        Request timeout (alias for --max-latency)
  --base-url <url>      Base URL for HTTP checks
  --max-latency <ms>    Maximum acceptable latency
  --connect-timeout <s> TCP connect timeout (seconds)
  --ttfb-ratio <n>      TTFB ratio threshold
  --max-gap <ms>        Time gap check threshold
  --json <path>         Write JSON results to file
  --output <path>       Write valid proxies to file (one per line)
  --insecure            Allow invalid TLS certificates
  --no-insecure         Enforce valid TLS certificates
  --strict-tls          Reject self-signed / unauthorized certificates
  --no-strict-tls       Skip the explicit TLS certificate check
  --anon-check          Verify proxy anonymity (X-Forwarded-For)
  --no-anon-check       Skip the anonymity check
  --throttle <ms>       Minimum delay between checks
  --tls-host <host>     Target for explicit TLS check
  --tls-port <port>     Port for explicit TLS check (default 443)
  --help                Show this help message

Unset options fall back to config.json, then to built-in defaults.
Exit code 1 means validation failed for every proxy, or an error occurred.
Exit code 0 means at least one proxy is valid, or the input is empty.

Examples:
  node dist/validator/index.js proxies.txt
  node dist/validator/index.js --file proxies.txt --mode strict --json results.json
`);
    process.exitCode = 0;
    return;
  }
  if (!proxyFile) {
    throw new Error('usage: validator <file> [--threads 20] [--mode quick|standard|strict|tcp-only|stream] [--json out.json]');
  }

  // Base the CLI's option set on config.json (same file the server reads), then
  // apply any flags passed on the command line — mirrors the rest of the app's
  // "config file, then CLI flag" precedence instead of ignoring config.json outright.
  const opts: ValidatorOptions = buildOptionsFromConfig(loadConfig(), overrides);

  const onProgress: ProgressCallback = (res, _stats) => {
    if (res.valid) console.log(`[VALID] ${publicProxyKey(res.proxy)}`);
    else console.log(`[INVALID] ${publicProxyKey(res.proxy)} (${redactProxyText(res.error || 'error')})`);
  };

  const result = await validateFile(proxyFile, opts, onProgress);

  console.log(`\nTotal: ${result.valid.length} valid, ${result.invalid.length} invalid of ${result.total}`);

  await writeValidatorOutputs(result, output, jsonOutput);
  process.exitCode = result.total > 0 && result.valid.length === 0 ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  cliMain().catch((e) => {
    logger.error({ error: e instanceof Error ? e.message : String(e), stack: e instanceof Error ? e.stack : undefined }, 'validator cli error');
    process.exit(1);
  });
}
