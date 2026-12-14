import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type net from 'node:net';
import { describe, it } from 'node:test';
import { startSocketTimeout, type TimeoutPhase } from '../proxy/timeout.js';

function fakeSocket(): net.Socket {
  return new EventEmitter() as net.Socket;
}

describe('startSocketTimeout', () => {
  it('reports ttfb when no data ever arrives', async () => {
    const sock = fakeSocket();
    const phase = await new Promise<TimeoutPhase>((resolve) => {
      startSocketTimeout([sock], 20, 20, resolve);
    });
    assert.equal(phase, 'ttfb');
  });

  it('reports idle when data flowed and then stopped', async () => {
    const sock = fakeSocket();
    const phasePromise = new Promise<TimeoutPhase>((resolve) => {
      startSocketTimeout([sock], 1000, 20, resolve);
    });
    sock.emit('data', Buffer.from('x'));
    assert.equal(await phasePromise, 'idle');
  });

  it('cancel prevents the timeout', async () => {
    const sock = fakeSocket();
    let fired = false;
    const cancel = startSocketTimeout([sock], 10, 10, () => {
      fired = true;
    });
    cancel();
    await new Promise((resolve) => setTimeout(resolve, 40));
    assert.equal(fired, false);
  });
});
