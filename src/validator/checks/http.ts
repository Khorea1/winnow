import type net from 'node:net';
import tls from 'node:tls';
import { gunzipSync } from 'node:zlib';
import { dial, parseLine } from '../../proxy/dial.js';
import { isBlockedTarget } from '../../proxy/ssrf.js';

export interface HttpCheckResult {
  latency: number;
  ttfb: number;
  status: number;
  body: string;
  headers: string;
}

export interface ParsedHttpResponse {
  status: number;
  headers: string;
  body: string;
}

export function parseHttpResponse(buffer: Buffer, ended = false): ParsedHttpResponse | null {
  let offset = 0;
  for (;;) {
    const crlfEnd = buffer.indexOf('\r\n\r\n', offset);
    const lfEnd = buffer.indexOf('\n\n', offset);
    const headerEnd = crlfEnd < 0 ? lfEnd : lfEnd < 0 ? crlfEnd : Math.min(crlfEnd, lfEnd);
    if (headerEnd < 0) {
      if (ended) throw new Error('invalid HTTP framing: incomplete headers');
      return null;
    }
    const headers = buffer.toString('latin1', offset, headerEnd);
    const lines = headers.split(/\r?\n/);
    const match = /^HTTP\/\d+\.\d+ ([0-9]{3})(?:\s|$)/.exec(lines[0] ?? '');
    if (!match) throw new Error('invalid HTTP framing: invalid status line');
    const status = Number(match[1]);
    offset = headerEnd + (headerEnd === crlfEnd ? 4 : 2);
    if (status >= 100 && status < 200) continue;

    const fields = new Map<string, string[]>();
    for (const line of lines.slice(1)) {
      const colon = line.indexOf(':');
      if (colon <= 0) throw new Error('invalid HTTP framing: invalid header');
      const name = line.slice(0, colon).trim().toLowerCase();
      const values = fields.get(name) ?? [];
      values.push(line.slice(colon + 1).trim());
      fields.set(name, values);
    }
    const lengths = (fields.get('content-length') ?? []).flatMap((value) => value.split(',').map((part) => part.trim()));
    if (lengths.some((value) => !/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)))) {
      throw new Error('invalid HTTP framing: invalid Content-Length');
    }
    if (lengths.some((value) => Number(value) !== Number(lengths[0]))) {
      throw new Error('invalid HTTP framing: conflicting Content-Length');
    }
    const encodings = (fields.get('transfer-encoding') ?? []).flatMap((value) => value.split(',').map((token) => token.trim().toLowerCase()));
    const chunked = encodings.at(-1) === 'chunked';
    let body: Buffer;
    if (status === 204 || status === 304) {
      body = Buffer.alloc(0);
    } else if (chunked) {
      const chunks: Buffer[] = [];
      let pos = offset;
      for (;;) {
        const lineEnd = buffer.indexOf('\r\n', pos);
        if (lineEnd < 0) {
          if (ended) throw new Error('invalid HTTP framing: truncated chunk size');
          return null;
        }
        const sizeText = buffer.toString('ascii', pos, lineEnd).split(';', 1)[0] ?? '';
        if (!/^[0-9a-f]+$/i.test(sizeText)) throw new Error('invalid HTTP framing: invalid chunk size');
        const size = Number.parseInt(sizeText, 16);
        if (!Number.isSafeInteger(size)) throw new Error('invalid HTTP framing: invalid chunk size');
        pos = lineEnd + 2;
        if (size === 0) {
          for (;;) {
            const trailerEnd = buffer.indexOf('\r\n', pos);
            if (trailerEnd < 0) {
              if (ended) throw new Error('invalid HTTP framing: truncated trailers');
              return null;
            }
            if (trailerEnd === pos) break;
            if (buffer.indexOf(':', pos) < pos || buffer.indexOf(':', pos) >= trailerEnd) {
              throw new Error('invalid HTTP framing: invalid trailer');
            }
            pos = trailerEnd + 2;
          }
          body = Buffer.concat(chunks);
          break;
        }
        if (buffer.length - pos < size + 2) {
          if (ended) throw new Error('invalid HTTP framing: truncated chunk');
          return null;
        }
        chunks.push(buffer.subarray(pos, pos + size));
        pos += size;
        if (buffer[pos] !== 13 || buffer[pos + 1] !== 10) {
          throw new Error('invalid HTTP framing: invalid chunk terminator');
        }
        pos += 2;
      }
    } else if (lengths.length > 0 && encodings.length === 0) {
      const length = Number(lengths[0]);
      if (buffer.length - offset < length) {
        if (ended) throw new Error('invalid HTTP framing: truncated body');
        return null;
      }
      body = buffer.subarray(offset, offset + length);
    } else {
      if (!ended) return null;
      body = buffer.subarray(offset);
    }
    if (status !== 204 && status !== 304 && (fields.get('content-encoding') ?? []).some((value) => value.trim().toLowerCase() === 'gzip')) {
      try {
        body = gunzipSync(body, { maxOutputLength: 2 * 1024 * 1024 });
      } catch {
        throw new Error('invalid HTTP response: gzip decompression failed');
      }
    }
    // Redirects are returned to the caller rather than followed to another target.
    return { status, headers, body: body.toString() };
  }
}

export async function httpCheck(
  proxyRaw: string,
  targetUrl: string,
  opts: {
    connectTimeoutMs: number;
    timeoutMs: number;
    maxLatency: number;
    insecure: boolean;
    strictTLS: boolean;
    anonCheck: boolean;
    abortSignal?: AbortSignal;
  },
): Promise<HttpCheckResult> {
  const parsedProxy = parseLine(proxyRaw);
  if (!parsedProxy) throw new Error('invalid format');

  const u = new URL(targetUrl);
  const tHost = u.hostname;
  if (isBlockedTarget(tHost)) {
    throw new Error(`target ${tHost} is blocked`);
  }

  const tPort = parseInt(u.port, 10) || (u.protocol === 'https:' ? 443 : 80);
  const isHttps = u.protocol === 'https:';
  const pathAndQuery = u.pathname + u.search || '/';

  const start = Date.now();
  let ttfb = 0;

  // Dial via proxy
  const { sock } = await dial(parsedProxy, tHost, tPort, opts.connectTimeoutMs);

  let socket: net.Socket | tls.TLSSocket = sock as net.Socket;

  // Abort must destroy sockets — otherwise withAbort() only wins the race
  // while the connection leaks until its own timeout.
  const onAbort = () => {
    try {
      socket.destroy();
    } catch {}
    try {
      sock.destroy();
    } catch {}
  };
  if (opts.abortSignal?.aborted) {
    onAbort();
    throw new Error('aborted');
  }
  opts.abortSignal?.addEventListener('abort', onAbort, { once: true });
  const unwatchAbort = () => opts.abortSignal?.removeEventListener('abort', onAbort);

  // If target is HTTPS, wrap the connection in TLS once (single TLSSocket, no pre-check)
  try {
    if (isHttps) {
      let tlsDone = false;
      const tlsSocket: tls.TLSSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const ts = tls.connect(
          {
            socket: sock,
            servername: tHost,
            rejectUnauthorized: !opts.insecure,
          } satisfies tls.ConnectionOptions,
          () => {
            if (tlsDone) return;
            tlsDone = true;
            clearTimeout(tlsTo);
            resolve(ts);
          },
        );
        ts.on('error', (err) => {
          if (tlsDone) return;
          tlsDone = true;
          clearTimeout(tlsTo);
          try {
            sock.destroy();
          } catch {}
          reject(err);
        });
        const tlsTo = setTimeout(() => {
          if (tlsDone) return;
          tlsDone = true;
          try {
            sock.destroy();
          } catch {}
          reject(new Error('TLS timeout'));
        }, opts.connectTimeoutMs);
      });
      socket = tlsSocket;
    }
  } catch (e) {
    // A failed handshake must not leave the abort listener (and its socket
    // closure) registered on the run signal for the rest of the run.
    unwatchAbort();
    throw e;
  }

  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    let firstByteTime = 0;
    let done = false;
    const processResponse = (ended = false) => {
      if (done) return;
      let response: ParsedHttpResponse | null;
      try {
        response = parseHttpResponse(buf, ended);
      } catch (error) {
        done = true;
        clearTimeout(timeout);
        unwatchAbort();
        socket.destroy();
        reject(error);
        return;
      }
      if (!response) return;
      done = true;
      clearTimeout(timeout);
      unwatchAbort();
      const totalLatency = Date.now() - start;
      const { status, headers, body } = response;
      if (opts.anonCheck && status === 200) {
        const leakedHeaders = ['x-forwarded-for', 'forwarded', 'x-real-ip', 'client-ip', 'x-client-ip'];
        const headerLines = headers.split(/\r?\n/);
        for (let i = 1; i < headerLines.length; i++) {
          const line = headerLines[i];
          if (line === undefined) continue;
          const sep = line.indexOf(':');
          if (sep === -1) continue;
          const name = line.slice(0, sep).trim().toLowerCase();
          if (leakedHeaders.includes(name)) {
            try {
              socket.destroy();
            } catch {}
            reject(new Error('proxy transparent'));
            return;
          }
        }
      }
      try {
        socket.destroy();
      } catch {}
      resolve({ latency: totalLatency, ttfb, status, body, headers });
    };
    const timeout = setTimeout(() => {
      if (!done) {
        done = true;
        unwatchAbort();
        try {
          socket.destroy();
        } catch {}
        reject(new Error('HTTP timeout'));
      }
    }, opts.timeoutMs);

    const onData = (chunk: Buffer) => {
      if (done) return;
      if (firstByteTime === 0) {
        firstByteTime = Date.now();
        ttfb = firstByteTime - start;
      }
      if (buf.length + chunk.length > 2 * 1024 * 1024) {
        done = true;
        clearTimeout(timeout);
        unwatchAbort();
        socket.destroy();
        reject(new Error('response too large'));
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      processResponse();
    };

    socket.on('data', onData);
    socket.on('end', () => processResponse(true));
    // destroy() (abort path) emits only 'close', no 'end'/'error': without
    // this the promise and its timer lived until timeoutMs after cancel.
    socket.on('close', () => {
      if (!done) {
        done = true;
        clearTimeout(timeout);
        unwatchAbort();
        reject(new Error(opts.abortSignal?.aborted ? 'aborted' : 'connection closed before response'));
      }
    });

    socket.on('error', (e: Error) => {
      if (!done) {
        done = true;
        clearTimeout(timeout);
        unwatchAbort();
        try {
          socket.destroy();
        } catch {}
        reject(e);
      }
    });

    // Envia request
    const reqStr = `GET ${pathAndQuery} HTTP/1.1\r\nHost: ${tHost}\r\nConnection: close\r\nUser-Agent: winnow/4.0\r\nAccept: */*\r\n\r\n`;
    try {
      socket.write(reqStr);
    } catch (e) {
      if (!done) {
        done = true;
        clearTimeout(timeout);
        unwatchAbort();
        try {
          socket.destroy();
        } catch {}
        reject(e);
      }
    }
  });
}
