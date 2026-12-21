import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import net from 'node:net';
import { after, before, describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';
import { httpCheck, parseHttpResponse } from '../validator/checks/http.js';
import { streamingCheck } from '../validator/checks/streaming.js';
import { buildOptionsFromConfig } from '../validator/index.js';
import { validateSingleProxy } from '../validator/runner.js';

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

  it('rejects headers over the size limit even when the terminator crosses it', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', async () => {
        // First block stays under 65,536 bytes; the block carrying the
        // terminator pushes the header block past the limit.
        sock.write(`HTTP/1.1 200 OK\r\nX-Pad: ${'a'.repeat(60_000)}`);
        await new Promise((r) => setTimeout(r, 20));
        sock.write(`${'a'.repeat(10_000)}\r\nContent-Length: 2\r\n\r\nok`);
        sock.end();
      });
    });
    try {
      await assert.rejects(streamingCheck(fx.proxyRaw, 'http://example.com/stream/5', streamOpts), /response headers too large/);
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

describe('HTTP response framing', () => {
  it('decodes chunks, extensions, trailers and embedded zero-chunk bytes', () => {
    const headers = 'HTTP/1.1 200 OK\r\nTransfer-Encoding:gzip, Chunked\r\n\r\n';
    const first = 'hel\r\n0\r\n';
    const partial = Buffer.from(`${headers}${first.length.toString(16)};foo=bar\r\n${first}\r\n`);
    assert.equal(parseHttpResponse(partial), null);
    const response = parseHttpResponse(Buffer.concat([partial, Buffer.from('3\r\nlo!\r\n0\r\nX-Test: yes\r\n\r\n')]));
    assert.equal(response?.body, 'hel\r\n0\r\nlo!');
  });

  it('joins a word split across chunks', () => {
    const response = parseHttpResponse(Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding:Chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n'));
    assert.equal(response?.body, 'hello');
  });

  it('parses LF-only headers after an informational response', () => {
    const response = parseHttpResponse(Buffer.from('HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nContent-Length: 5\n\nhello'));
    assert.equal(response?.status, 200);
    assert.equal(response?.body, 'hello');
  });

  it('decodes gzip and rejects invalid compressed data', () => {
    const compressed = gzipSync('hello');
    const headers = Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${compressed.length}\r\n\r\n`);
    assert.equal(parseHttpResponse(Buffer.concat([headers, compressed]))?.body, 'hello');
    assert.throws(() => parseHttpResponse(Buffer.from('HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nbad')), /gzip/);
  });

  it('rejects invalid and conflicting lengths and truncated chunked responses', () => {
    for (const length of ['-1', '1, 2']) {
      assert.throws(() => parseHttpResponse(Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${length}\r\n\r\n`)), /framing/);
    }
    assert.throws(() => parseHttpResponse(Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx'), true), /framing/);
  });

  it('waits for close when chunked is not the final transfer coding', () => {
    const response = Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\nbody');
    assert.equal(parseHttpResponse(response), null);
    assert.equal(parseHttpResponse(response, true)?.body, 'body');
  });
});

describe('httpCheck response framing', () => {
  const opts = {
    connectTimeoutMs: 2000,
    timeoutMs: 3000,
    maxLatency: 3000,
    insecure: false,
    strictTLS: true,
    anonCheck: true,
  };

  it('returns a complete Content-Length response without waiting for close; Via is not a leak', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 200 OK\r\nVia: proxy\r\nContent-Length: 5\r\n\r\nhello'));
    });
    try {
      const started = Date.now();
      const response = await httpCheck(fx.proxyRaw, 'http://example.com/', opts);
      assert.equal(response.body, 'hello');
      assert.ok(Date.now() - started < 2000);
    } finally {
      await fx.close();
    }
  });

  it('rejects X-Forwarded-For as a transparency leak', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 200 OK\r\nX-Forwarded-For: 192.0.2.1\r\nContent-Length: 0\r\n\r\n'));
    });
    try {
      await assert.rejects(httpCheck(fx.proxyRaw, 'http://example.com/', opts), /proxy transparent/);
    } finally {
      await fx.close();
    }
  });

  it('returns redirects without following them', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 302 Found\r\nLocation: http://example.net/\r\nContent-Length: 2\r\n\r\nno'));
    });
    try {
      const response = await httpCheck(fx.proxyRaw, 'http://example.com/', opts);
      assert.equal(response.status, 302);
      assert.equal(response.body, 'no');
    } finally {
      await fx.close();
    }
  });
});

describe('validator time budget', () => {
  // This integration test exercises the real deadline against a stalled socket.
  it('stops a stalled HTTP response at the global deadline', async () => {
    const fx = await fixture((sock) => {
      sock.once('data', () => sock.write('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial'));
    });
    try {
      const opts = buildOptionsFromConfig({}, { mode: 'strict', strictTLS: false, baseUrl: 'http://example.com' });
      opts.timeouts.totalMs = 150;
      const started = Date.now();
      const result = await validateSingleProxy(fx.proxyRaw, opts);
      assert.equal(result.valid, false);
      assert.notEqual(result.stage, 'cancelled');
      assert.match(result.error ?? '', /time budget exceeded.*150/);
      assert.ok(Date.now() - started < 2000);
    } finally {
      await fx.close();
    }
  });

  it('derives a budget when a direct caller omits it or supplies NaN', async () => {
    const fx = await fixture(() => {});
    try {
      for (const totalMs of [undefined, Number.NaN]) {
        const opts = buildOptionsFromConfig({}, { mode: 'tcp-only' });
        Object.assign(opts.timeouts, { totalMs });
        const result = await validateSingleProxy(fx.proxyRaw, opts);
        assert.equal(result.valid, true);
      }
    } finally {
      await fx.close();
    }
  });

  it('keeps caller cancellation distinct from the deadline', async () => {
    const controller = new AbortController();
    const fx = await fixture((sock) => {
      sock.once('data', () => controller.abort());
    });
    try {
      const opts = buildOptionsFromConfig({}, { strictTLS: false, baseUrl: 'http://example.com' });
      const result = await validateSingleProxy(fx.proxyRaw, opts, controller.signal);
      assert.equal(result.stage, 'cancelled');
      assert.equal(result.error, 'aborted');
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
