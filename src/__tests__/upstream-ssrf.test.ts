import assert from 'node:assert/strict';
import dns from 'node:dns';
import net from 'node:net';
import { it } from 'node:test';
import { dial, parseLine } from '../proxy/dial.js';
import { tcpCheck } from '../validator/checks/tcp.js';

it('blocks private upstreams before connecting and permits explicit opt-in', async (t) => {
  const previous = process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  t.after(() => {
    if (previous === undefined) delete process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
    else process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS = previous;
  });
  delete process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  let connections = 0;
  const server = net.createServer((socket) => {
    connections++;
    socket.on('data', () => socket.end('HTTP/1.1 200 Connection Established\r\n\r\n'));
    socket.on('error', () => {});
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const port = (server.address() as net.AddressInfo).port;
  for (const host of ['127.0.0.1', 'localhost']) {
    const proxy = parseLine(`http://${host}:${port}`)!;
    for (const mode of ['tunnel', 'forward'] as const) {
      await assert.rejects(dial(proxy, '8.8.8.8', 443, 1000, mode), /WINNOW_ALLOW_PRIVATE_UPSTREAMS/);
    }
    await assert.rejects(tcpCheck(host, port, 1000), /WINNOW_ALLOW_PRIVATE_UPSTREAMS/);
  }
  assert.equal(connections, 0);
  const proxy = parseLine(`http://127.0.0.1:${port}`)!;
  for (const value of ['1', 'TrUe', 'YES']) {
    process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS = value;
    await tcpCheck('127.0.0.1', port, 1000);
    const { sock } = await dial(proxy, '8.8.8.8', 443, 1000);
    sock.destroy();
  }
  assert.equal(connections, 6);
});

it('rejects mixed DNS answers and pins approved upstream addresses for dial and TCP checks', async (t) => {
  const previous = process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  delete process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
  t.after(() => {
    if (previous === undefined) delete process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS;
    else process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS = previous;
  });
  const server = net.createServer((socket) => {
    socket.on('data', () => socket.end('HTTP/1.1 200 Connection Established\r\n\r\n'));
    socket.on('error', () => {});
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const port = (server.address() as net.AddressInfo).port;
  const proxy = parseLine(`http://upstream.example:${port}`)!;
  let mixed = true;
  let queries = 0;
  t.mock.method(dns.promises, 'lookup', async () => {
    queries++;
    return mixed
      ? [
          { address: '8.8.8.8', family: 4 },
          { address: '127.0.0.1', family: 4 },
        ]
      : [{ address: '8.8.8.8', family: 4 }];
  });
  await assert.rejects(dial(proxy, '8.8.4.4', 443, 1000), /WINNOW_ALLOW_PRIVATE_UPSTREAMS/);
  await assert.rejects(tcpCheck('upstream.example', port, 1000), /WINNOW_ALLOW_PRIVATE_UPSTREAMS/);
  mixed = false;
  const connect = net.connect.bind(net);
  const seen: string[] = [];
  t.mock.method(net, 'connect', ((p: number, host: string) => {
    seen.push(host);
    return connect(p, '127.0.0.1');
  }) as typeof net.connect);
  const { sock } = await dial(proxy, '8.8.4.4', 443, 1000);
  sock.destroy();
  const forward = await dial(proxy, '8.8.4.4', 80, 1000, 'forward');
  forward.sock.destroy();
  await tcpCheck('upstream.example', port, 1000);
  assert.deepEqual(seen, ['8.8.8.8', '8.8.8.8', '8.8.8.8']);
  assert.equal(queries, 5);
});
