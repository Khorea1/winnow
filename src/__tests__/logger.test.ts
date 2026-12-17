import assert from 'node:assert/strict';
import { describe, it, mock } from 'node:test';
import { createLogger } from '../logger.js';

describe('logger hardening', () => {
  it('handles repeated asynchronous EPIPE errors on stderr', () => {
    const error = Object.assign(new Error('broken pipe'), { code: 'EPIPE' });
    assert.doesNotThrow(() => process.stderr.emit('error', error));
    assert.doesNotThrow(() => process.stderr.emit('error', error));
  });

  it('reports circular context without exposing credentials', () => {
    const lines: string[] = [];
    const write = mock.method(process.stderr, 'write', ((chunk: string) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    try {
      createLogger('test').error({ circular }, 'failed http://alice:secret@proxy.example:3128');
    } finally {
      write.mock.restore();
    }
    const entry = JSON.parse(lines[0]!);
    assert.equal(entry.circular.self, '[circular]');
    assert.ok(!lines[0]!.includes('secret'));
  });

  it('isolates unreadable context and serializes errors, bigint and redacted keys', () => {
    const lines: string[] = [];
    const write = mock.method(process.stderr, 'write', ((chunk: string) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    try {
      createLogger('test').error(
        {
          get broken(): string {
            throw new Error('unreadable');
          },
          safe: 'kept',
          error: new Error('failed http://alice:secret@proxy.example:3128'),
          count: 42n,
          'http://alice:secret@proxy.example:3128': 'key',
        },
        'message',
      );
    } finally {
      write.mock.restore();
    }
    const entry = JSON.parse(lines[0]!);
    assert.equal(entry.broken, '[unreadable]');
    assert.equal(entry.safe, 'kept');
    assert.equal(entry.error.message, 'failed http://***:***@proxy.example:3128');
    assert.equal(entry.error.name, 'Error');
    assert.equal(entry.count, '42');
    assert.equal(entry['http://***:***@proxy.example:3128'], 'key');
    assert.ok(!lines[0]!.includes('secret'));
  });

  it('warns once per invalid level and resolves the threshold on every log', () => {
    const previous = process.env.LOG_LEVEL;
    const lines: string[] = [];
    const write = mock.method(process.stderr, 'write', ((chunk: string) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    try {
      const logger = createLogger('dynamic-level-test');
      process.env.LOG_LEVEL = 'invalid-level-test-one';
      logger.debug({}, 'hidden');
      logger.info({}, 'visible');
      process.env.LOG_LEVEL = 'invalid-level-test-two';
      logger.info({}, 'also visible');
      process.env.LOG_LEVEL = 'error';
      logger.warn({}, 'filtered');
      logger.error({}, 'error visible');
      process.env.LOG_LEVEL = 'debug';
      logger.debug({}, 'debug visible');
    } finally {
      if (previous === undefined) delete process.env.LOG_LEVEL;
      else process.env.LOG_LEVEL = previous;
      write.mock.restore();
    }
    assert.equal(lines.filter((line) => line.includes('Invalid LOG_LEVEL')).length, 2);
    const entries = lines.filter((line) => line.startsWith('{')).map((line) => JSON.parse(line));
    assert.deepEqual(
      entries.map((entry) => entry.msg),
      ['visible', 'also visible', 'error visible', 'debug visible'],
    );
  });
});

describe('structured logging credential redaction', () => {
  it('redacts upstream credentials from scalar, nested, array, and message values', () => {
    const lines: string[] = [];
    const write = mock.method(process.stderr, 'write', ((chunk: string) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    try {
      createLogger('redaction-test').error(
        {
          proxy: 'http://alice:secret@proxy.example:3128',
          error: 'dial socks5://bob:pass123@proxy.example:1080 failed',
          nested: { upstreams: ['http://evelyn:topsecret@backup.example:8080'], attempts: 2 },
        },
        'failed via http://carol:password@proxy.example:80',
      );
    } finally {
      write.mock.restore();
    }

    assert.equal(lines.length, 1);
    const line = lines[0]!;
    for (const secret of ['alice', 'secret', 'bob', 'pass123', 'evelyn', 'topsecret', 'carol', 'password']) {
      assert.ok(!line.includes(secret), `${secret} leaked into logs`);
    }
    const value = JSON.parse(line);
    assert.equal(value.proxy, 'http://***:***@proxy.example:3128');
    assert.equal(value.error, 'dial socks5://***:***@proxy.example:1080 failed');
    assert.deepEqual(value.nested, { upstreams: ['http://***:***@backup.example:8080'], attempts: 2 });
    assert.equal(value.msg, 'failed via http://***:***@proxy.example:80');
    assert.equal(value.name, 'redaction-test');
    assert.equal(value.level, 'ERROR');
  });
});
