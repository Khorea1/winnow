import { redactProxy } from './proxy/redact.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVEL_MAP: Record<LogLevel, number> = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3,
};
const warnedLevels = new Set<string>();

function handleStderrError(error: NodeJS.ErrnoException): void {
  if (error.code !== 'EPIPE') throw error;
  process.stderr.once('error', handleStderrError);
}

process.stderr.once('error', handleStderrError);

function writeStderr(text: string): void {
  try {
    // Logs stay on stderr so stdout remains available for program output.
    process.stderr.write(text);
  } catch {
    // Logging must not interrupt the caller.
  }
}

function resolveMinLevel(): number {
  const raw = process.env.LOG_LEVEL?.trim() || 'info';
  const level = raw.toLowerCase();
  if (Object.hasOwn(LEVEL_MAP, level)) return LEVEL_MAP[level as LogLevel];
  if (!warnedLevels.has(raw)) {
    warnedLevels.add(raw);
    writeStderr(`Invalid LOG_LEVEL ${JSON.stringify(redactProxy(raw))}; using info\n`);
  }
  return LEVEL_MAP.info;
}

function sanitize(value: unknown, seen = new WeakMap<object, unknown>()): unknown {
  if (typeof value === 'string') return redactProxy(value);
  if (typeof value === 'bigint') return value.toString();
  if (value === null || typeof value !== 'object') return value;
  if (value instanceof Date) return value;
  const previous = seen.get(value);
  if (previous) return '[circular]';
  if (value instanceof Error) {
    const result: Record<string, unknown> = {};
    seen.set(value, result);
    for (const key of ['name', 'message', 'stack'] as const) {
      try {
        result[key] = sanitize(value[key], seen);
      } catch {
        result[key] = '[unreadable]';
      }
    }
    return result;
  }
  const result: Record<string, unknown> | unknown[] = Array.isArray(value) ? [] : Object.create(null);
  seen.set(value, result);
  for (const key of Object.keys(value)) {
    try {
      (result as Record<string, unknown>)[redactProxy(key)] = sanitize((value as Record<string, unknown>)[key], seen);
    } catch {
      (result as Record<string, unknown>)[redactProxy(key)] = '[unreadable]';
    }
  }
  return result;
}

function formatTime(d: Date): string {
  const Y = d.getFullYear();
  const M = String(d.getMonth() + 1).padStart(2, '0');
  const D = String(d.getDate()).padStart(2, '0');
  const h = String(d.getHours()).padStart(2, '0');
  const m = String(d.getMinutes()).padStart(2, '0');
  const s = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${Y}-${M}-${D} ${h}:${m}:${s}.${ms}`;
}

export interface Logger {
  debug(ctx: Record<string, unknown>, msg: string): void;
  info(ctx: Record<string, unknown>, msg: string): void;
  warn(ctx: Record<string, unknown>, msg: string): void;
  error(ctx: Record<string, unknown>, msg: string): void;
}

export function createLogger(name: string): Logger {
  function log(level: LogLevel, ctx: Record<string, unknown>, msg: string): void {
    try {
      if (LEVEL_MAP[level] < resolveMinLevel()) return;
      const entry: Record<string, unknown> = {
        time: formatTime(new Date()),
        level: level.toUpperCase(),
        name,
        msg: redactProxy(msg),
      };
      for (const k of Object.keys(ctx)) {
        if (k === 'time' || k === 'level' || k === 'name' || k === 'msg' || k === '_jsonError' || k === '_circular') continue;
        try {
          entry[redactProxy(k)] = ctx[k];
        } catch {
          entry[redactProxy(k)] = '[unreadable]';
        }
      }
      let jsonStr: string;
      try {
        jsonStr = JSON.stringify(sanitize(entry));
      } catch (e) {
        jsonStr = JSON.stringify({
          time: entry.time,
          level: entry.level,
          name: redactProxy(name),
          msg: entry.msg,
          _jsonError: redactProxy(e instanceof Error ? e.message : String(e)),
          _circular: true,
        });
      }
      writeStderr(`${jsonStr}\n`);
    } catch {
      // Logging must not interrupt the caller.
    }
  }

  return {
    debug: (ctx, msg) => log('debug', ctx, msg),
    info: (ctx, msg) => log('info', ctx, msg),
    warn: (ctx, msg) => log('warn', ctx, msg),
    error: (ctx, msg) => log('error', ctx, msg),
  };
}
