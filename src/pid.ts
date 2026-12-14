import fs from 'node:fs';

type PidClaim = 'claimed' | 'running' | 'unavailable';

export function claimPidFile(pidPath: string, signal: (pid: number) => void = (pid) => process.kill(pid, 0)): PidClaim {
  try {
    fs.writeFileSync(pidPath, String(process.pid), { flag: 'wx' });
    return 'claimed';
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') return 'unavailable';
  }

  try {
    const existingPid = Number(fs.readFileSync(pidPath, 'utf8').trim());
    // A pidfile naming our own pid is stale by definition: in a container
    // the app is PID 1 in every incarnation, so after a kill/crash the
    // leftover file points at the new process itself and signal(1, 0)
    // succeeds — the restart would refuse to start forever.
    if (existingPid === process.pid) {
      fs.writeFileSync(pidPath, String(process.pid), 'utf8');
      return 'claimed';
    }
    if (Number.isSafeInteger(existingPid) && existingPid > 0) {
      try {
        signal(existingPid);
        return 'running';
      } catch (e: unknown) {
        // EPERM means an existing process cannot be signalled, not that it exited.
        if ((e as NodeJS.ErrnoException).code !== 'ESRCH') return 'running';
      }
    }
    fs.writeFileSync(pidPath, String(process.pid), 'utf8');
    return 'claimed';
  } catch {
    return 'unavailable';
  }
}
