import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import net from 'node:net';
import { after, before, describe, it } from 'node:test';
import { httpCheck } from '../validator/checks/http.js';
import { streamingCheck } from '../validator/checks/streaming.js';

// Fake CONNECT proxy piping to a local raw target server. The target host in
// URLs is a public name (localhost targets are SSRF-blocked by design); the
// proxy ignores it and dials the local fixture.
async function fixture(onTarget: (sock: net.Socket) => void) {
  const target = net.createServer(onTarget);
  await new Promise<void>((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = (target.address() as AddressInfo).port;
  const proxy = net.createServer((client) => {
    let buf = '';
    client.on('data', function onData(d: Buffer) {
      buf += d.toString();
      if (!buf.includes('\r\n\r\n')) return;
      client.removeListener('data', onData);
      const upstream = net.connect(targetPort, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        client.pipe(upstream);
        upstream.pipe(client);
      });
      upstream.on('error', () => client.destroy());
    });
  });
  await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
  const proxyPort = (proxy.address() as AddressInfo).port;
  return {
    proxyRaw: `http://127.0.0.1:${proxyPort}`,
    close: async () => {
      proxy.close();
      target.close();
    },
  };
}

let previousPrivateUpstreams: string | undefined;
before(() => {
  previousPrivateUpstreams = process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS = '1';
});
after(() => {
  if (previousPrivateUpstreams === undefined) delete process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  else process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS = previousPrivateUpstreams;
});

const streamOpts = {
  connectTimeoutMs: 2000,
  maxTime: 5000,
  ttfbRatio: 100,
  maxGap: 0,
  insecure: false,
  strictTLS: true,
};

describe('streamingCheck chunk counting', () => {
  it('counts body lines, not TCP packets, and settles on keep-alive', async () => {
    const lines = Array.from({ length: 5 }, (_, i) => `{"id":${i}}\n`).join('');
    const fx = await fixture((sock) => {
      sock.once('data', () => {
        // One coalesced chunked write, socket stays open (keep-alive).
        const body = `${lines.length.toString(16)}\r\n${lines}\r\n0\r\n\r\n`;
        sock.write(`HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n${body}`);
      });
    });
    try {
      const started = Date.now();
      const res = await streamingCheck(fx.proxyRaw, 'http://example.com/stream/5', { ...streamOpts, expectedChunks: 5 });
      assert.equal(res.chunks, 5);
      assert.ok(Date.now() - started < 4000, 'must not wait for close/timeout');
    } finally {
      await fx.close();
    }
  });

  it('counts lines fragmented across packets and chunk boundaries', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', async () => {
        sock.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n');
        for (const line of ['{"id":0}\n', '{"id":1}\n', '{"id":2}\n']) {
          // Split each chunk frame mid-size-line and mid-body.
          const frame = `${line.length.toString(16)}\r\n${line}\r\n`;
          for (const ch of frame) {
            sock.write(ch);
            await new Promise((r) => setTimeout(r, 2));
          }
        }
        sock.write('0\r\n\r\n');
        sock.end();
      });
    });
    try {
      const res = await streamingCheck(fx.proxyRaw, 'http://example.com/stream/3', streamOpts);
      assert.equal(res.chunks, 3);
    } finally {
      await fx.close();
    }
  });

  it('rejects a chunked body truncated before the terminating chunk', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => {
        sock.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n');
        sock.end();
      });
    });
    try {
      await assert.rejects(streamingCheck(fx.proxyRaw, 'http://example.com/stream/5', streamOpts), /truncated chunked body/);
    } finally {
      await fx.close();
    }
  });

  it('rejects an endless chunk-size line instead of buffering it', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => {
        sock.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n');
        sock.write('a'.repeat(70_000));
      });
    });
    try {
      await assert.rejects(streamingCheck(fx.proxyRaw, 'http://example.com/stream/5', streamOpts), /invalid chunked encoding/);
    } finally {
      await fx.close();
    }
  });

  it('rejects non-200 as soon as headers arrive, without waiting for close', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\nno'));
    });
    try {
      const started = Date.now();
      await assert.rejects(streamingCheck(fx.proxyRaw, 'http://example.com/stream/5', streamOpts), /HTTP 500/);
      assert.ok(Date.now() - started < 4000);
    } finally {
      await fx.close();
    }
  });
});

describe('httpCheck cancellation', () => {
  it('settles promptly on abort instead of living until timeout', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial'));
    });
    try {
      const controller = new AbortController();
      const started = Date.now();
      const pending = httpCheck(fx.proxyRaw, 'http://example.com/ip', {
        connectTimeoutMs: 2000,
        timeoutMs: 10000,
        maxLatency: 10000,
        insecure: false,
        strictTLS: true,
        anonCheck: false,
        abortSignal: controller.signal,
      });
      setTimeout(() => controller.abort(), 150);
      await assert.rejects(pending, /aborted/);
      assert.ok(Date.now() - started < 4000, 'abort must settle the check, not the 10s timeout');
    } finally {
      await fx.close();
    }
  });
});
