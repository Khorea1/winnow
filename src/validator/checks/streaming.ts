import type net from 'node:net';
import tls from 'node:tls';
import { dial, parseLine } from '../../proxy/dial.js';
import { isBlockedTarget } from '../../proxy/ssrf.js';

export interface StreamResult {
  chunks: number;
  ttfb: number;
  total: number;
  maxGap: number;
  status: number;
}

export async function streamingCheck(
  proxyRaw: string,
  targetUrl: string,
  opts: {
    connectTimeoutMs: number;
    maxTime: number;
    ttfbRatio: number;
    maxGap: number;
    insecure: boolean;
    strictTLS: boolean;
    abortSignal?: AbortSignal;
    /** Resolve as soon as this many body lines arrived (keep-alive safe). */
    expectedChunks?: number;
  },
): Promise<StreamResult> {
  const parsedProxy = parseLine(proxyRaw);
  if (!parsedProxy) throw new Error('invalid format');

  const u = new URL(targetUrl);
  const tHost = u.hostname;
  if (isBlockedTarget(tHost)) {
    throw new Error(`target ${tHost} is blocked`);
  }

  const tPort = parseInt(u.port, 10) || (u.protocol === 'https:' ? 443 : 80);
  const pathAndQuery = u.pathname + u.search || '/';

  const { sock: rawSock } = await dial(parsedProxy, tHost, tPort, opts.connectTimeoutMs);
  if (opts.abortSignal?.aborted) {
    rawSock.destroy();
    throw new Error('aborted');
  }
  let sock: net.Socket | tls.TLSSocket = rawSock as net.Socket;
  if (u.protocol === 'https:') {
    sock = tls.connect({
      socket: rawSock as net.Socket,
      servername: tHost,
      // Explicit insecure wins over strict: --insecure alone must work.
      rejectUnauthorized: !opts.insecure,
    });
    await new Promise<void>((resolve, reject) => {
      let tlsDone = false;
      const settle = (fn: () => void) => {
        if (tlsDone) return;
        tlsDone = true;
        clearTimeout(tlsTimer);
        opts.abortSignal?.removeEventListener('abort', onAbort);
        fn();
      };
      const onAbort = () =>
        settle(() => {
          sock.destroy();
          reject(new Error('aborted'));
        });
      const tlsTimer = setTimeout(
        () =>
          settle(() => {
            sock.destroy();
            reject(new Error('TLS handshake timeout'));
          }),
        opts.connectTimeoutMs,
      );
      opts.abortSignal?.addEventListener('abort', onAbort, { once: true });
      sock.once('secureConnect', () => settle(resolve));
      sock.once('error', (e) => settle(() => reject(e)));
    });
  }

  return new Promise((resolve, reject) => {
    let done = false;
    const start = Date.now();
    let firstByte = 0;
    let lastChunkTime = 0;
    let maxGap = 0;
    // `chunks` counts complete body lines, not TCP packets: coalescing or
    // fragmenting segments must not change the verdict for a good proxy.
    let chunks = 0;
    let status = 0;
    let headersDone = false;
    let headerBuf = '';
    let bodyTail = '';
    // Tail budget for a partial line. A target streaming one endless line must
    // not grow the heap; the tail is a partial-line buffer, not body storage.
    const MAX_PARTIAL_LINE = 65536;
    // Incremental chunked-transfer decoder state.
    let chunked = false;
    let chunkedComplete = false;
    let chunkBuf = '';
    let chunkRemaining = -1; // -1 = expecting a size line

    const timer = setTimeout(() => finish(new Error('stream timeout')), opts.maxTime);
    const unwatchAbort = () => opts.abortSignal?.removeEventListener('abort', onAbort);
    function finish(err?: Error) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      unwatchAbort();
      try {
        sock.destroy();
      } catch {}
      if (err) {
        reject(err);
        return;
      }
      const total = Date.now() - start;
      const ttfb = firstByte ? firstByte - start : total;
      if (opts.ttfbRatio < 100 && total > 0 && ttfb > 0) {
        const ratio = (ttfb * 100) / total;
        if (ratio > opts.ttfbRatio) {
          reject(new Error(`buffering ttfb ratio ${ratio.toFixed(0)}% > ${opts.ttfbRatio}%`));
          return;
        }
      }
      if (opts.maxGap > 0 && maxGap > opts.maxGap) {
        reject(new Error(`gap ${maxGap}ms > ${opts.maxGap}ms`));
        return;
      }
      resolve({ chunks, ttfb, total, maxGap, status: status || 200 });
    }
    const onAbort = () => finish(new Error('aborted'));
    if (opts.abortSignal?.aborted) {
      finish(new Error('aborted'));
      return;
    }
    opts.abortSignal?.addEventListener('abort', onAbort, { once: true });

    const noteLines = (text: string) => {
      bodyTail += text;
      let idx = bodyTail.indexOf('\n');
      while (idx !== -1) {
        const line = bodyTail.slice(0, idx).trim();
        bodyTail = bodyTail.slice(idx + 1);
        if (line) {
          const now = Date.now();
          chunks++;
          const gap = lastChunkTime ? now - lastChunkTime : 0;
          if (gap > maxGap) maxGap = gap;
          lastChunkTime = now;
        }
        idx = bodyTail.indexOf('\n');
      }
      if (bodyTail.length > MAX_PARTIAL_LINE) bodyTail = '';
    };

    const feedBody = (text: string) => {
      if (!chunked) {
        noteLines(text);
        return;
      }
      chunkBuf += text;
      for (;;) {
        if (chunkRemaining === -1) {
          const idx = chunkBuf.indexOf('\r\n');
          if (idx === -1) {
            // Same bound as the partial-line tail: an endless chunk-size
            // line must not grow chunkBuf without limit either.
            if (chunkBuf.length > MAX_PARTIAL_LINE) finish(new Error('invalid chunked encoding'));
            return;
          }
          const size = parseInt(chunkBuf.slice(0, idx).split(';')[0] || '', 16);
          if (!Number.isFinite(size) || size < 0) {
            finish(new Error('invalid chunked encoding'));
            return;
          }
          chunkBuf = chunkBuf.slice(idx + 2);
          if (size === 0) {
            chunkedComplete = true;
            finish();
            return;
          }
          chunkRemaining = size;
        }
        if (chunkBuf.length < chunkRemaining + 2) {
          // Consume what is body so far, keep the trailing CRLF pending.
          const usable = Math.max(0, chunkBuf.length - 2);
          if (usable > 0 && usable < chunkRemaining) {
            noteLines(chunkBuf.slice(0, usable));
            chunkRemaining -= usable;
            chunkBuf = chunkBuf.slice(usable);
          }
          return;
        }
        noteLines(chunkBuf.slice(0, chunkRemaining));
        chunkBuf = chunkBuf.slice(chunkRemaining + 2);
        chunkRemaining = -1;
      }
    };

    sock.on('data', (d: Buffer) => {
      if (done) return;
      if (firstByte === 0) firstByte = Date.now();
      const text = d.toString('utf8');
      if (!headersDone) {
        headerBuf += text;
        const idx = headerBuf.indexOf('\r\n\r\n');
        if (idx === -1) {
          if (headerBuf.length > 65536) finish(new Error('response headers too large'));
          return;
        }
        if (idx > 65536) {
          finish(new Error('response headers too large'));
          return;
        }
        const headerText = headerBuf.slice(0, idx);
        const firstLine = headerText.split('\r\n')[0] || '';
        status = parseInt(firstLine.split(' ')[1] || '0', 10);
        if (status === 100) {
          const rest = headerBuf.slice(idx + 4);
          headerBuf = '';
          // Reprocess the remainder as a fresh header block.
          if (rest) sock.emit('data', Buffer.from(rest));
          return;
        }
        chunked = /transfer-encoding:[^\r\n]*chunked/i.test(headerText);
        headersDone = true;
        const rest = headerBuf.slice(idx + 4);
        headerBuf = '';
        if (status !== 200) {
          // Do not wait for close/timeout to learn the status verdict.
          finish(new Error(`HTTP ${status}`));
          return;
        }
        if (rest) feedBody(rest);
      } else {
        feedBody(text);
      }
      if (!done && opts.expectedChunks && chunks >= opts.expectedChunks) finish();
    });

    sock.on('end', () => {
      if (done) return;
      if (!headersDone) {
        finish(new Error('no HTTP response headers received'));
        return;
      }
      if (chunked && !chunkedComplete) {
        // FIN before the terminating chunk: the body was truncated.
        finish(new Error('truncated chunked body'));
        return;
      }
      if (bodyTail.trim()) chunks++;
      finish();
    });
    sock.on('error', (e) => finish(e));
    sock.on('close', () => {
      if (done) return;
      // No 'end' before 'close' means the peer dropped the connection with
      // the response still in flight: report it instead of waiting for the
      // timeout, and do not count a partial body as a success.
      if (!headersDone) finish(new Error('connection closed before response'));
      else finish(new Error('connection closed before response completed'));
    });

    const req = `GET ${pathAndQuery} HTTP/1.1\r\nHost: ${tHost}\r\nConnection: close\r\nUser-Agent: winnow/4.0\r\nAccept: */*\r\n\r\n`;
    try {
      sock.write(req);
    } catch (e) {
      finish(e instanceof Error ? e : new Error(String(e)));
    }
  });
}
