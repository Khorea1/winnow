import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import path from 'node:path';

function getAuthToken(): string | null {
  return process.env.WINNOW_TOKEN || process.env.DASHBOARD_TOKEN || process.env.API_TOKEN || null;
}

export function isAuthorized(req: IncomingMessage): boolean {
  const token = getAuthToken();
  if (!token) return true;
  const auth = req.headers.authorization;
  if (!auth || typeof auth !== 'string') return false;
  try {
    const bearerPrefix = 'Bearer ';
    const authValue = auth.startsWith(bearerPrefix) ? auth.slice(bearerPrefix.length) : auth;
    if (!authValue) return false;
    const provided = crypto.createHash('sha256').update(authValue).digest();
    const expected = crypto.createHash('sha256').update(token).digest();
    return crypto.timingSafeEqual(provided, expected);
  } catch {
    return false;
  }
}

export function isSafeProxyFile(filePath: string, allowedDir: string): boolean {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) return false;
  try {
    const base = fs.realpathSync(allowedDir);
    let candidate = path.resolve(filePath);
    while (true) {
      try {
        const resolved = fs.realpathSync(candidate);
        const relative = path.relative(base, resolved);
        return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return false;
        try {
          fs.lstatSync(candidate);
          return false;
        } catch (statError) {
          if ((statError as NodeJS.ErrnoException).code !== 'ENOENT') return false;
        }
        const parent = path.dirname(candidate);
        if (parent === candidate) return false;
        candidate = parent;
      }
    }
  } catch {
    return false;
  }
}
