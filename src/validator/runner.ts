import { createLogger } from '../logger.js';
import { publicProxyKey, redactProxyText } from '../proxy/redact.js';
import { httpCheck } from './checks/http.js';
import { streamingCheck } from './checks/streaming.js';
import { parseProxyForTcp, tcpCheck } from './checks/tcp.js';
import { tlsCheck } from './checks/tls.js';
import type { ProgressCallback, ProxyResult, Timeouts, ValidatorOptions } from './types.js';

const logger = createLogger('validator-runner');

/** Build a failure result consistently across all validation stages. */
function fail(proxy: string, stage: string, error: string, extra?: Partial<ProxyResult>): ProxyResult {
  return { proxy, valid: false, stage, ...extra, error: redactProxyText(extra?.error ?? error) };
}
// Helper: race a promise against an abort signal
function withAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new Error('aborted'));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new Error('aborted'));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

export function deriveTotalMs(timeouts: Omit<Timeouts, 'totalMs'>, mode: ValidatorOptions['mode'], strictTLS: boolean): number {
  if (mode === 'tcp-only') return timeouts.tcpMs;
  const quick = timeouts.httpMs + (strictTLS ? timeouts.tlsMs : 0);
  if (mode === 'strict') return quick + 2 * timeouts.streamMs;
  if (mode === 'standard' || mode === 'stream') return quick + timeouts.streamMs;
  return quick;
}

export async function validateSingleProxy(proxyRaw: string, opts: ValidatorOptions, abortSignal?: AbortSignal): Promise<ProxyResult> {
  const trimmed = proxyRaw.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return fail(proxyRaw, 'parse', 'empty line');
  }

  // Stage TCP
  const tcpInfo = parseProxyForTcp(trimmed);
  if (!tcpInfo) {
    return fail(trimmed, 'parse', 'invalid format');
  }

  const totalMs =
    Number.isFinite(opts.timeouts.totalMs) && opts.timeouts.totalMs > 0 ? opts.timeouts.totalMs : deriveTotalMs(opts.timeouts, opts.mode, opts.strictTLS);
  const deadline = performance.now() + totalMs;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), totalMs);
  const signal = abortSignal ? AbortSignal.any([abortSignal, controller.signal]) : controller.signal;
  const remaining = (phaseMs: number) => {
    if (signal.aborted) throw new Error('aborted');
    const left = deadline - performance.now();
    if (left <= 0) throw new Error('time budget exceeded');
    return Math.min(phaseMs, Math.ceil(left));
  };
  const interrupted = (stage: string): ProxyResult | undefined => {
    if (signal.aborted && signal.reason === abortSignal?.reason && abortSignal?.aborted) return fail(trimmed, 'cancelled', 'aborted');
    if (controller.signal.aborted || performance.now() >= deadline) return fail(trimmed, stage, `time budget exceeded (${totalMs}ms)`);
    return undefined;
  };

  try {
    try {
      await withAbort(tcpCheck(tcpInfo.host, tcpInfo.port, remaining(opts.timeouts.tcpMs), signal), signal);
    } catch {
      const result = interrupted('tcp');
      if (result) return result;
      return fail(trimmed, 'tcp', 'TCP unreachable', { httpCode: 0 });
    }

    {
      const result = interrupted('timeout');
      if (result) return result;
    }

    // Stage A - HTTP /ip
    if (opts.mode !== 'tcp-only') {
      try {
        const target = `${opts.baseUrl.replace(/\/$/, '')}/ip`;
        const res = await withAbort(
          httpCheck(trimmed, target, {
            connectTimeoutMs: remaining(opts.timeouts.tcpMs),
            timeoutMs: remaining(opts.timeouts.httpMs),
            maxLatency: opts.maxLatency,
            insecure: opts.insecure,
            strictTLS: opts.strictTLS,
            anonCheck: opts.anonCheck,
            abortSignal: signal,
          }),
          signal,
        );

        if (res.status !== 200) {
          return fail(trimmed, 'http', `HTTP ${res.status}`, { httpCode: res.status, latency: res.latency });
        }

        if (res.latency > opts.maxLatency) {
          return fail(trimmed, 'http', `latency ${res.latency}ms > ${opts.maxLatency}ms`, { httpCode: res.status, latency: res.latency });
        }

        // Only enforce 'origin' body content check if using httpbin.
        // Custom baseUrls just need a 200 OK within the latency budget.
        const isHttpbin = opts.baseUrl.includes('httpbin.org');
        if (isHttpbin && !res.body.includes('origin')) {
          return fail(trimmed, 'http', 'invalid content', { httpCode: res.status, latency: res.latency });
        }
        // Anonymity check: httpbin echoes the egress chain in `"origin"`. A
        // comma-separated value means the proxy forwarded the client IP
        // (X-Forwarded-For chain) — the proxy is transparent, not anonymous.
        // Response-header scanning alone (httpCheck) almost never fires because
        // the leak is in the body, not the headers.
        if (opts.anonCheck && isHttpbin) {
          const originMatch = res.body.match(/"origin"\s*:\s*"([^"]*)"/);
          if (originMatch?.[1]?.includes(',')) {
            return fail(trimmed, 'http', 'transparent proxy', { httpCode: res.status, latency: res.latency });
          }
        }
      } catch (e: unknown) {
        const result = interrupted('http');
        if (result) return result;
        const err = e instanceof Error ? e : new Error(String(e));
        const errCode = (err as Error & { code?: string }).code || '';
        const msg = err.message;
        if (msg.includes('transparent')) {
          return fail(trimmed, 'http', 'transparent proxy');
        }
        if (msg.includes('TLS invalid') || msg.includes('self-signed') || errCode === 'TLS_ERROR') {
          return fail(trimmed, 'tls', msg);
        }
        return fail(trimmed, 'http', msg);
      }
    }
    {
      const result = interrupted('timeout');
      if (result) return result;
    }

    // Stage TLS explicit - check self-signed if strictTLS=true
    if (opts.strictTLS && opts.mode !== 'tcp-only') {
      try {
        const tlsHost = opts.tlsHost || 'www.google.com';
        const tlsPort = opts.tlsPort || 443;
        const tlsRes = await withAbort(
          tlsCheck(trimmed, tlsHost, tlsPort, {
            connectTimeoutMs: remaining(opts.timeouts.tlsMs),
            insecure: opts.insecure,
            strictTLS: true,
            abortSignal: signal,
          }),
          signal,
        );
        if (!tlsRes.authorized && !opts.insecure) {
          return fail(trimmed, 'tls', `TLS invalid: ${tlsRes.error}`);
        }
      } catch (e: unknown) {
        const result = interrupted('tls');
        if (result) return result;
        const msg = e instanceof Error ? e.message : String(e);
        if (msg.includes('TLS invalid') || msg.includes('self-signed') || msg.includes('certificate')) {
          return fail(trimmed, 'tls', msg);
        }
        // Any other error (timeout, network) means TLS check failed
        return fail(trimmed, 'tls', `TLS check failed: ${msg}`);
      }
    }

    {
      const result = interrupted('timeout');
      if (result) return result;
    }

    // Stage B - light streaming
    if (opts.mode === 'standard' || opts.mode === 'strict' || opts.mode === 'stream') {
      try {
        const streamUrl = `${opts.baseUrl.replace(/\/$/, '')}/stream/5?delay=0.2`;
        const res = await withAbort(
          streamingCheck(trimmed, streamUrl, {
            connectTimeoutMs: remaining(opts.timeouts.tcpMs),
            maxTime: remaining(opts.timeouts.streamMs),
            ttfbRatio: opts.ttfbRatio,
            maxGap: opts.maxGap,
            insecure: opts.insecure,
            strictTLS: opts.strictTLS,
            expectedChunks: 5,
            abortSignal: signal,
          }),
          signal,
        );
        const minChunks = Math.max(1, Math.floor(5 * 0.5));
        if (res.chunks < minChunks) {
          return fail(trimmed, 'stream', `insufficient chunks ${res.chunks}/5`, { chunks: res.chunks, ttfb: res.ttfb });
        }
      } catch (e: unknown) {
        const result = interrupted('stream');
        if (result) return result;
        return fail(trimmed, 'stream', e instanceof Error ? e.message : String(e));
      }
    }

    {
      const result = interrupted('timeout');
      if (result) return result;
    }

    // Stage D - heavy streaming (no POST check yet)
    if (opts.mode === 'strict') {
      try {
        const stream20Url = `${opts.baseUrl.replace(/\/$/, '')}/stream/20?delay=0.1`;
        const res = await withAbort(
          streamingCheck(trimmed, stream20Url, {
            connectTimeoutMs: remaining(opts.timeouts.tcpMs),
            maxTime: remaining(opts.timeouts.streamMs),
            ttfbRatio: opts.ttfbRatio,
            maxGap: opts.maxGap,
            insecure: opts.insecure,
            strictTLS: opts.strictTLS,
            expectedChunks: 20,
            abortSignal: signal,
          }),
          signal,
        );
        if (res.chunks < Math.max(1, Math.floor(20 * 0.5))) {
          return fail(trimmed, 'stream20', `insufficient chunks ${res.chunks}/20`, { chunks: res.chunks });
        }
      } catch (e: unknown) {
        const result = interrupted('stream20');
        if (result) return result;
        return fail(trimmed, 'stream20', e instanceof Error ? e.message : String(e));
      }
    }

    return interrupted('timeout') ?? { proxy: trimmed, valid: true, stage: 'ok' };
  } finally {
    clearTimeout(timer);
  }
}

export async function runValidation(
  proxyList: string[],
  opts: ValidatorOptions,
  onProgress?: ProgressCallback,
  abortSignal?: AbortSignal,
): Promise<{ valid: string[]; invalid: { proxy: string; reason: string }[]; results: ProxyResult[] }> {
  const valid: string[] = [];
  const invalid: { proxy: string; reason: string }[] = [];
  const results: ProxyResult[] = [];
  const total = proxyList.length;
  let done = 0;
  // Flat worker pool: each worker pulls from a shared queue
  const queue = proxyList;
  let idx = 0;
  const threads = Number.isFinite(opts.threads) ? Math.max(1, Math.min(200, Math.floor(opts.threads))) : 1;
  const workerCount = Math.min(threads, queue.length);

  function reportProgress(result: ProxyResult) {
    try {
      onProgress?.(result, { total, done, valid: valid.length, invalid: invalid.length });
    } catch (error) {
      logger.warn({ error: redactProxyText(error instanceof Error ? error.message : String(error)) }, 'validation progress callback failed');
    }
  }

  async function worker() {
    try {
      while (idx < queue.length && !abortSignal?.aborted) {
        const proxy = queue[idx++];
        if (proxy === undefined) break;

        // Per-worker throttle — with N concurrent workers, effective rate is N / throttle
        if (opts.throttle > 0) {
          await new Promise<void>((r) => {
            const tid = setTimeout(() => {
              if (abortSignal) abortSignal.removeEventListener('abort', onAbort);
              r();
            }, opts.throttle);
            const onAbort = () => {
              clearTimeout(tid);
              r();
            };
            if (abortSignal) {
              abortSignal.addEventListener('abort', onAbort, { once: true });
            }
          });
        }
        if (abortSignal?.aborted) break;

        try {
          const res = await validateSingleProxy(proxy, opts, abortSignal);
          const displayResult = { ...res, proxy: publicProxyKey(res.proxy), ...(res.error ? { error: redactProxyText(res.error) } : {}) };
          results.push(displayResult);
          if (res.valid) valid.push(res.proxy);
          else invalid.push({ proxy: res.proxy, reason: res.error || 'error' });
          done++;
          reportProgress(res);
          logger.debug(
            {
              proxy: displayResult.proxy,
              valid: res.valid,
              stage: res.stage,
              error: displayResult.error,
              done,
              total,
              validCount: valid.length,
              invalidCount: invalid.length,
            },
            'validation result',
          );
        } catch (e: unknown) {
          const errMsg = e instanceof Error ? e.message : String(e);
          const r: ProxyResult = { proxy, valid: false, error: errMsg, stage: 'unknown' };
          results.push({ ...r, proxy: publicProxyKey(proxy), error: redactProxyText(errMsg) });
          invalid.push({ proxy, reason: errMsg });
          done++;
          reportProgress(r);
          logger.debug(
            {
              proxy: publicProxyKey(proxy),
              valid: false,
              stage: r.stage,
              error: redactProxyText(errMsg),
              done,
              total,
              validCount: valid.length,
              invalidCount: invalid.length,
            },
            'validation error',
          );
        }
      }
    } catch (e) {
      logger.error({ error: redactProxyText(e instanceof Error ? e.message : String(e)) }, 'validation worker error');
    }
  }

  await Promise.allSettled(Array.from({ length: workerCount }, () => worker()));
  return { valid, invalid, results };
}
