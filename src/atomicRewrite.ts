import { randomUUID } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { lstat, open, realpath, rename, stat, unlink } from 'node:fs/promises';
import path from 'node:path';

type Transform = (content: string) => string | null | Promise<string | null>;

const pendingByPath = new Map<string, Promise<void>>();

/**
 * Serialize a read-transform-replace operation for this process and target path.
 * The transform sees the latest UTF-8 file contents and may return null to leave
 * the existing file unchanged. The transform may run again after a concurrent
 * change and must be pure or idempotent with respect to its input.
 */
export async function atomicRewrite(filePath: string, transform: Transform): Promise<string | null> {
  const resolvedPath = path.resolve(filePath);
  // Register in the queue synchronously, before any await: callers that
  // start together must serialize in call order, not in the order their
  // path resolutions happen to complete. Symlink aliases of one target use
  // separate queues, but rewrite() rechecks file identity before renaming,
  // so a concurrent alias write is retried against the latest contents.
  const previous = pendingByPath.get(resolvedPath) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(() => current);
  pendingByPath.set(resolvedPath, tail);

  await previous;
  try {
    let targetPath: string;
    try {
      targetPath = await realpath(resolvedPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      try {
        if ((await lstat(resolvedPath)).isSymbolicLink()) throw new Error(`Cannot rewrite dangling symlink: ${resolvedPath}`);
      } catch (lstatError) {
        if ((lstatError as NodeJS.ErrnoException).code !== 'ENOENT') throw lstatError;
      }
      targetPath = resolvedPath;
    }
    return await rewrite(targetPath, transform);
  } finally {
    release();
    if (pendingByPath.get(resolvedPath) === tail) pendingByPath.delete(resolvedPath);
  }
}

async function rewrite(targetPath: string, transform: Transform): Promise<string | null> {
  for (let attempt = 0; attempt < 5; attempt++) {
    let original = '';
    let identity: BigIntStats | null = null;
    let source: FileHandle | undefined;
    try {
      source = await open(targetPath, 'r');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (source) {
      try {
        identity = await source.stat({ bigint: true });
        if (identity.nlink > 1n) throw new Error(`Cannot rewrite hardlinked file: ${targetPath}`);
        const bytes = await source.readFile();
        try {
          original = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch {
          throw new Error(`Cannot rewrite non-UTF-8 file: ${targetPath}`);
        }
      } finally {
        await source.close();
      }
    }

    const replacement = await transform(original);
    if (replacement === null) return null;
    const mode = identity ? Number(identity.mode & 0o777n) : 0o600;
    const directory = path.dirname(targetPath);
    const temporaryPath = path.join(directory, `.${path.basename(targetPath)}.${process.pid}.${randomUUID()}.tmp`);
    let handle: FileHandle | undefined;
    let created = false;
    try {
      handle = await open(temporaryPath, 'wx', mode);
      created = true;
      await handle.chmod(mode);
      await handle.writeFile(replacement, 'utf8');
      await handle.sync();
      await handle.close();
      handle = undefined;

      const latest = await getIdentity(targetPath);
      if (
        (identity === null) !== (latest === null) ||
        (identity &&
          latest &&
          (identity.ino !== latest.ino || identity.size !== latest.size || identity.mtimeNs !== latest.mtimeNs || identity.nlink !== latest.nlink))
      ) {
        await unlink(temporaryPath);
        created = false;
        continue;
      }

      await rename(temporaryPath, targetPath);
      created = false;
      const directoryHandle = await open(directory, 'r');
      try {
        try {
          await directoryHandle.sync();
        } catch (error) {
          if (!['EINVAL', 'ENOTSUP'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error;
        }
      } finally {
        await directoryHandle.close();
      }
      return replacement;
    } catch (error) {
      if (handle) await handle.close().catch(() => {});
      if (created) await unlink(temporaryPath).catch(() => {});
      throw error;
    }
  }
  throw new Error(`Cannot rewrite ${targetPath}: file changed during all 5 attempts`);
}

async function getIdentity(targetPath: string) {
  try {
    return await stat(targetPath, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
}
