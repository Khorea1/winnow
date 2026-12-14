import { dial, parseLine } from '../../proxy/dial.js';
import { isSoftTlsError, tlsHandshake } from '../../proxy/tls.js';

export interface TlsCheckResult {
  authorized: boolean;
  error?: string;
  selfSigned: boolean;
  protocol?: string;
}

export async function tlsCheck(
  proxyRaw: string,
  targetHost: string,
  targetPort: number,
  opts: {
    connectTimeoutMs: number;
    insecure: boolean;
    strictTLS: boolean;
    abortSignal?: AbortSignal;
  },
): Promise<TlsCheckResult> {
  const parsedProxy = parseLine(proxyRaw);
  if (!parsedProxy) throw new Error('invalid format');

  const { sock } = await dial(parsedProxy, targetHost, targetPort, opts.connectTimeoutMs);
  // Abort destroys the in-handshake socket so the TLS layer settles promptly
  // instead of leaking until its own timeout.
  const onAbort = () => {
    try {
      sock.destroy();
    } catch {}
  };
  if (opts.abortSignal?.aborted) {
    onAbort();
    throw new Error('aborted');
  }
  opts.abortSignal?.addEventListener('abort', onAbort, { once: true });
  try {
    const res = await tlsHandshake(sock, targetHost, { insecure: opts.insecure, timeout: opts.connectTimeoutMs });

    const selfSigned = isSoftTlsError(res);

    if (opts.strictTLS && !opts.insecure && !res.authorized) {
      const err = new Error(`TLS invalid/self-signed: ${res.authorizationError || 'unauthorized'}`);
      Object.assign(err, { tlsResult: res });
      throw err;
    }

    return {
      authorized: res.authorized,
      ...(res.authorizationError ? { error: res.authorizationError } : {}),
      selfSigned,
      ...(res.protocol ? { protocol: res.protocol } : {}),
    };
  } finally {
    opts.abortSignal?.removeEventListener('abort', onAbort);
  }
}
