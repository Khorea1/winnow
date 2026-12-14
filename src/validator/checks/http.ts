import type net from 'node:net';
import tls from 'node:tls';
import { dial, parseLine } from '../../proxy/dial.js';
import { isBlockedTarget } from '../../proxy/ssrf.js';

export interface HttpCheckResult {
  latency: number;
  ttfb: number;
  status: number;
  body: string;
  headers: string;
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
    let headersFound = false;
    let firstByteTime = 0;
    let done = false;
    let isChunked = false;
    const processResponse = () => {
      if (done) return;
      done = true;
      clearTimeout(timeout);
      unwatchAbort();
      const totalLatency = Date.now() - start;
      let full = buf.toString();
      let headerEndIdx = full.indexOf('\r\n\r\n');
      let headerStr = '';
      let bodyStr = '';
      let status = 0;
      while (headerEndIdx !== -1) {
        headerStr = full.slice(0, headerEndIdx);
        bodyStr = full.slice(headerEndIdx + 4);
        const firstLine = headerStr.split('\r\n')[0] || '';
        status = parseInt(firstLine.split(' ')[1] || '0', 10);
        if (status === 100) {
          full = bodyStr;
          headerEndIdx = full.indexOf('\r\n\r\n');
        } else {
          break;
        }
      }
      if (headerEndIdx === -1) {
        bodyStr = full;
      }
      if (opts.anonCheck && status === 200) {
        const LEAKED_HEADERS = new Set(['x-forwarded-for', 'via', 'forwarded', 'x-real-ip', 'client-ip', 'x-client-ip', 'x-forwarded', 'x-forwarded-host']);
        const headerLines = headerStr.split('\r\n');
        for (let i = 1; i < headerLines.length; i++) {
          const line = headerLines[i];
          if (line === undefined) continue;
          const sep = line.indexOf(':');
          if (sep === -1) continue;
          const name = line.slice(0, sep).trim().toLowerCase();
          if (LEAKED_HEADERS.has(name)) {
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
      resolve({ latency: totalLatency, ttfb, status, body: bodyStr, headers: headerStr });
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
        unwatchAbort();
        socket.destroy();
        reject(new Error('response too large'));
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      if (!headersFound) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx !== -1) {
          headersFound = true;
          const headerLines = buf.slice(0, idx).toString().toLowerCase();
          if (headerLines.includes('transfer-encoding: chunked')) {
            isChunked = true;
          }
        }
      }
      if (headersFound && isChunked) {
        const headerEnd = buf.indexOf('\r\n\r\n') + 4;
        if (headerEnd > 3) {
          const body = buf.slice(headerEnd);
          // Check if the last chunk is a zero-length chunk (trailing 0\r\n)
          const trailingZero = body.lastIndexOf(Buffer.from('\r\n0\r\n'));
          if (trailingZero !== -1 && trailingZero + 5 >= body.length - 2) {
            processResponse();
          }
        }
      }
    };

    socket.on('data', onData);
    socket.on('end', processResponse);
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
