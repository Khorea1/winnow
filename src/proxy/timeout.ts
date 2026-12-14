import type net from 'node:net';

// TTFB + idle timeout for single-socket upstream or bi-directional CONNECT.
// The phase matters for health accounting: a TTFB timeout means the upstream
// never produced anything (proxy/target failure), while an idle timeout
// after data flowed is a policy close of a tunnel/response that already
// proved itself — callers must not record it as a proxy failure.
export type TimeoutPhase = 'ttfb' | 'idle';
export function startSocketTimeout(sockets: net.Socket[], ttfbMs: number, idleMs: number, onTimeout: (phase: TimeoutPhase) => void): () => void {
  let ttfbTimer: NodeJS.Timeout | null = setTimeout(() => {
    if (ttfbTimer === null) return;
    const t = idleTimer;
    ttfbTimer = null;
    idleTimer = null;
    if (t) clearTimeout(t);
    onTimeout('ttfb');
  }, ttfbMs);
  let idleTimer: NodeJS.Timeout | null = null;

  function onData() {
    if (ttfbTimer) {
      clearTimeout(ttfbTimer);
      ttfbTimer = null;
      idleTimer = setTimeout(() => onTimeout('idle'), idleMs);
    } else if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => onTimeout('idle'), idleMs);
    }
  }

  for (const s of sockets) s.on('data', onData);

  return function cancel() {
    if (ttfbTimer) {
      clearTimeout(ttfbTimer);
      ttfbTimer = null;
    }
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    for (const s of sockets) s.off('data', onData);
  };
}
