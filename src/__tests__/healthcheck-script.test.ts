import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

const script = path.resolve(import.meta.dirname, '../../scripts/healthcheck.mjs');

describe('scripts/healthcheck.mjs', () => {
  it('uses the config port and gives WINNOW_PORT precedence', async () => {
    const server = http.createServer((req, res) => {
      if (req.url !== '/__stats' || req.headers.authorization !== 'Bearer secret') {
        res.writeHead(401).end();
        return;
      }
      res.end('{"total":1}');
    });
    const listening = Promise.withResolvers<void>();
    server.listen(0, listening.resolve);
    await listening.promise;
    const address = server.address();
    assert.ok(address && typeof address !== 'string');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'winnow-healthcheck-test-'));
    const config = path.join(dir, 'config.json');
    const run = (env: NodeJS.ProcessEnv) => {
      const { promise, resolve, reject } = Promise.withResolvers<number | null>();
      const child = spawn(process.execPath, [script], {
        env: { ...process.env, WINNOW_TOKEN: 'secret', DASHBOARD_TOKEN: '', API_TOKEN: '', ...env },
        stdio: 'ignore',
      });
      child.on('error', reject);
      child.on('exit', resolve);
      return promise;
    };
    try {
      fs.writeFileSync(config, JSON.stringify({ port: address.port }));
      assert.equal(await run({ WINNOW_CONFIG: config, WINNOW_PORT: '' }), 0);
      fs.writeFileSync(config, JSON.stringify({ port: 1 }));
      assert.equal(await run({ WINNOW_CONFIG: config, WINNOW_PORT: String(address.port) }), 0);
      fs.writeFileSync(config, JSON.stringify({ port: address.port }));
      assert.equal(await run({ WINNOW_CONFIG: '', WINNOW_DATA_DIR: dir, WINNOW_PORT: '1abc' }), 0);
    } finally {
      const closed = Promise.withResolvers<void>();
      server.close((error) => (error ? closed.reject(error) : closed.resolve()));
      await closed.promise;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
