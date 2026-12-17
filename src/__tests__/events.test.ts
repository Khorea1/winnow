import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { ProxyEvent } from '../events.js';
import { EventLog } from '../events.js';

describe('EventLog', () => {
  it('starts empty', () => {
    const log = new EventLog(100);
    assert.equal(log.all.length, 0);
    assert.equal(log.recent().length, 0);
  });

  it('push returns event with id and ts', () => {
    const log = new EventLog(100);
    const e = log.push({ type: 'connect', proxy: '1.2.3.4:80', target: 'example.com:80', status: 'attempt' });
    assert.equal(e.id, 1);
    assert.equal(typeof e.ts, 'number');
    assert.ok(e.ts > 0);
    assert.equal(e.type, 'connect');
    assert.equal(e.status, 'attempt');
  });

  it('redacts proxy keys and embedded credentials before storing or notifying', async () => {
    const log = new EventLog(100);
    const observed: ProxyEvent[] = [];
    log.subscribe((event) => observed.push(event));
    const event = log.push({
      type: 'http',
      proxy: 'http://alice:secret@proxy.example:3128',
      target: 'example.com:443',
      status: 'failure',
      error: 'Could not reach http://alice:secret@proxy.example:3128',
      detail: 'tried alice:secret@proxy.example:3128',
    });
    await new Promise<void>((resolve) => process.nextTick(resolve));
    assert.equal(event.proxy, 'proxy.example:3128');
    assert.equal(event.error, 'Could not reach proxy.example:3128');
    assert.equal(event.detail, 'tried proxy.example:3128');
    assert.deepEqual(log.recent(1), [event]);
    assert.deepEqual(observed, [event]);
    assert.ok(!JSON.stringify(event).includes('secret'));
  });

  it('normalizes invalid capacities, floors fractions, and caps large capacities', () => {
    for (const capacity of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      const log = new EventLog(capacity);
      for (let i = 0; i < 2001; i++) {
        log.push({ type: 'connect', proxy: `p${i}`, target: 't', status: 'attempt' });
      }
      assert.equal(log.recent().length, 2000);
      assert.equal(log.recent()[0]?.proxy, 'p2000');
    }
    const fractional = new EventLog(1.9);
    fractional.push({ type: 'connect', proxy: 'first', target: 't', status: 'attempt' });
    fractional.push({ type: 'connect', proxy: 'second', target: 't', status: 'attempt' });
    assert.deepEqual(
      fractional.all.map((event) => event.proxy),
      ['second'],
    );
    const capped = new EventLog(100001);
    for (let i = 0; i < 100001; i++) {
      capped.push({ type: 'connect', proxy: 'p', target: 't', status: 'attempt' });
    }
    assert.equal(capped.all.length, 100000);
  });

  it('redacts target and error code and isolates returned and delivered events', async () => {
    const log = new EventLog();
    let observed = '';
    log.subscribe((event) => {
      event.target = 'modified by listener';
    });
    log.subscribe((event) => {
      observed = event.target;
    });
    const event = log.push({
      type: 'http',
      proxy: 'p',
      target: 'http://alice:secret@proxy.example:3128',
      errorCode: 'alice:secret@proxy.example:3128',
      status: 'failure',
    });
    assert.equal(event.target, 'proxy.example:3128');
    assert.equal(event.errorCode, 'proxy.example:3128');
    event.target = 'modified by caller';
    log.recent()[0]!.target = 'modified by reader';
    log.all[0]!.target = 'modified by all reader';
    const { promise, resolve } = Promise.withResolvers<void>();
    queueMicrotask(resolve);
    await promise;
    assert.equal(observed, 'proxy.example:3128');
    assert.equal(log.recent()[0]?.target, 'proxy.example:3128');
  });

  it('does not deliver an enqueued event after unsubscribe', async () => {
    const log = new EventLog();
    let received = false;
    const unsubscribe = log.subscribe(() => {
      received = true;
    });
    log.push({ type: 'connect', proxy: 'p', target: 't', status: 'attempt' });
    unsubscribe();
    const { promise, resolve } = Promise.withResolvers<void>();
    queueMicrotask(resolve);
    await promise;
    assert.equal(received, false);
  });

  it('push increments id', () => {
    const log = new EventLog(100);
    assert.equal(log.push({ type: 'connect', proxy: 'p1', target: 't1', status: 'attempt' }).id, 1);
    assert.equal(log.push({ type: 'connect', proxy: 'p2', target: 't1', status: 'success' }).id, 2);
    assert.equal(log.push({ type: 'ban', proxy: 'p3', target: 't2', status: 'info' }).id, 3);
  });

  it('recent returns last N events', () => {
    const log = new EventLog(100);
    for (let i = 0; i < 10; i++) {
      log.push({ type: 'connect', proxy: `p${i}`, target: 't', status: 'attempt' });
    }
    assert.equal(log.recent(3).length, 3);
    assert.equal(log.recent(3)[0]?.proxy, 'p9');
    assert.equal(log.recent(3)[2]?.proxy, 'p7');
  });

  it('recent returns all when limit >= size', () => {
    const log = new EventLog(100);
    for (let i = 0; i < 5; i++) {
      log.push({ type: 'connect', proxy: `p${i}`, target: 't', status: 'attempt' });
    }
    assert.equal(log.recent(10).length, 5);
    assert.equal(log.recent().length, 5);
  });

  it('trims to maxSize', () => {
    const log = new EventLog(5);
    for (let i = 0; i < 10; i++) {
      log.push({ type: 'connect', proxy: `p${i}`, target: 't', status: 'attempt' });
    }
    assert.equal(log.all.length, 5);
    assert.equal(log.all[0]?.proxy, 'p9');
  });

  it('clear empties the log', () => {
    const log = new EventLog(100);
    log.push({ type: 'connect', proxy: 'p1', target: 't', status: 'attempt' });
    log.clear();
    assert.equal(log.all.length, 0);
  });
  it('clear retains subscribers and emits no notification', async () => {
    const log = new EventLog();
    let received = 0;
    log.subscribe(() => received++);
    log.push({ type: 'connect', proxy: 'before', target: 't', status: 'attempt' });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(received, 1);
    log.clear();
    assert.equal(log.all.length, 0);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(received, 1);
    log.push({ type: 'connect', proxy: 'after', target: 't', status: 'attempt' });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(received, 2);
  });

  it('clear preserves SSE subscribers for subsequent events', async () => {
    const log = new EventLog(10);
    const received: number[] = [];
    log.subscribe((event) => received.push(event.id));
    log.clear();
    log.push({ type: 'connect', proxy: 'p', target: 't', status: 'success' });
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    assert.deepEqual(received, [1]);
  });

  it('subscribe receives events', async () => {
    const log = new EventLog(100);
    let received: ProxyEvent | undefined;
    log.subscribe((e) => {
      received = e;
    });
    const event = log.push({ type: 'connect', proxy: 'p', target: 't', status: 'attempt' });
    const { promise, resolve } = Promise.withResolvers<void>();
    process.nextTick(resolve);
    await promise;
    assert.ok(received, 'should have received event');
    assert.equal(received?.id, event.id);
  });

  it('subscribe does not receive events after unsubscribe', async () => {
    const log = new EventLog(100);
    let received = false;
    const unsub = log.subscribe(() => {
      received = true;
    });
    unsub();
    const { promise: p1, resolve: r1 } = Promise.withResolvers<void>();
    process.nextTick(r1);
    await p1;
    received = false;
    log.push({ type: 'connect', proxy: 'p', target: 't', status: 'attempt' });
    const { promise: p2, resolve: r2 } = Promise.withResolvers<void>();
    process.nextTick(r2);
    await p2;
    assert.equal(received, false);
  });

  it('listener exceptions do not crash push', () => {
    const log = new EventLog(100);
    log.subscribe(() => {
      throw new Error('boom');
    });
    assert.doesNotThrow(() => {
      log.push({ type: 'connect', proxy: 'p1', target: 't', status: 'attempt' });
    });
  });

  it('static safePush does nothing when el is undefined', () => {
    assert.doesNotThrow(() => EventLog.safePush(undefined, { type: 'connect', proxy: 'p', target: 't', status: 'attempt' }));
  });

  it('static safePush pushes when el is defined', () => {
    const log = new EventLog(100);
    EventLog.safePush(log, { type: 'connect', proxy: 'p1', target: 't', status: 'attempt' });
    assert.equal(log.all.length, 1);
  });

  it('static safePush does not crash on listener error', () => {
    const log = new EventLog(100);
    log.subscribe(() => {
      throw new Error('boom');
    });
    assert.doesNotThrow(() => EventLog.safePush(log, { type: 'connect', proxy: 'p', target: 't', status: 'attempt' }));
  });

  it('handles all event types', () => {
    const log = new EventLog(100);
    const types = ['connect', 'http', 'healthcheck', 'retry', 'ban', 'unban', 'freeze', 'classify', 'pool'] as const;
    for (const type of types) {
      const e = log.push({ type, proxy: 'p1', target: 't', status: 'info' });
      assert.equal(e.type, type);
    }
    assert.equal(log.all.length, types.length);
  });

  it('handles optional detail fields', () => {
    const log = new EventLog(100);
    const e = log.push({
      type: 'classify',
      proxy: 'p1',
      target: 't',
      status: 'failure',
      error: 'ECONNREFUSED',
      errorCode: 'ECONNREFUSED',
      errorClass: 'fatal',
      latency: 500,
      bytes: 1024,
      detail: 'connection refused',
    });
    assert.equal(e.error, 'ECONNREFUSED');
    assert.equal(e.errorCode, 'ECONNREFUSED');
    assert.equal(e.errorClass, 'fatal');
    assert.equal(e.latency, 500);
    assert.equal(e.bytes, 1024);
    assert.equal(e.detail, 'connection refused');
  });
});
