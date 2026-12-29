import assert from 'node:assert/strict';
import dns from 'node:dns';
import { describe, it } from 'node:test';
import { isBlockedTarget, resolveTargetAddress } from '../proxy/ssrf.js';

describe('special-use and translated targets', () => {
  it('blocks special ranges and preserves adjacent public addresses', () => {
    for (const host of [
      '198.18.0.0',
      '198.19.255.255',
      '192.0.0.1',
      '224.0.0.1',
      '239.255.255.255',
      '192.0.2.1',
      '198.51.100.42',
      '203.0.113.1',
      '240.0.0.0',
      '255.255.255.255',
      'fc00::1',
      'fd00:ec2::254',
      'ff02::1',
      '100::1',
      '2001:db8::1',
    ]) {
      assert.equal(isBlockedTarget(host), true, host);
    }
    for (const host of [
      '198.17.255.255',
      '198.20.0.0',
      '192.0.1.1',
      '192.0.3.1',
      '198.51.101.1',
      '203.0.114.1',
      '223.255.255.255',
      'fec0::1',
      '2606:4700:4700::1111',
      '8.8.8.8',
    ]) {
      assert.equal(isBlockedTarget(host), false, host);
    }
  });

  it('checks embedded IPv4 in translated addresses', () => {
    for (const host of ['64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '64:ff9b:1:a9fe:a9:fe00::', '2002:a9fe:a9fe::1', '::ffff:0:7f00:1']) {
      assert.equal(isBlockedTarget(host), true, host);
    }
    for (const host of ['64:ff9b::808:808', '64:ff9b:1:808:8:800::', '2002:808:808::1', '::ffff:0:808:808']) {
      assert.equal(isBlockedTarget(host), false, host);
    }
  });
});

describe('isBlockedTarget — IPv4', () => {
  it('blocks 127.0.0.1 (loopback)', () => {
    assert.equal(isBlockedTarget('127.0.0.1'), true);
  });

  it('blocks 10.0.0.1 (RFC 1918 10/8)', () => {
    assert.equal(isBlockedTarget('10.0.0.1'), true);
  });

  it('blocks 172.16.0.1 (RFC 1918 172.16/12)', () => {
    assert.equal(isBlockedTarget('172.16.0.1'), true);
  });

  it('blocks 192.168.1.1 (RFC 1918 192.168/16)', () => {
    assert.equal(isBlockedTarget('192.168.1.1'), true);
  });

  it('blocks 100.64.0.1 (RFC 6598 CGNAT)', () => {
    assert.equal(isBlockedTarget('100.64.0.1'), true);
  });

  it('blocks 169.254.169.254 (link-local / cloud metadata)', () => {
    assert.equal(isBlockedTarget('169.254.169.254'), true);
  });

  it('blocks 0.0.0.0', () => {
    assert.equal(isBlockedTarget('0.0.0.0'), true);
  });

  it('does not block 8.8.8.8 (public IP)', () => {
    assert.equal(isBlockedTarget('8.8.8.8'), false);
  });
});

describe('isBlockedTarget — IPv6 native', () => {
  it('blocks ::1 (loopback)', () => {
    assert.equal(isBlockedTarget('::1'), true);
  });

  it('blocks :: (unspecified)', () => {
    assert.equal(isBlockedTarget('::'), true);
  });

  it('blocks fc00::1 (ULA)', () => {
    assert.equal(isBlockedTarget('fc00::1'), true);
  });

  it('blocks fe80::/10 link-local addresses', () => {
    assert.equal(isBlockedTarget('fe80::1'), true);
    assert.equal(isBlockedTarget('febf::1'), true);
    assert.equal(isBlockedTarget('fec0::1'), false);
  });

  it('blocks bracketed IPv6 URL hostnames and bracketed zone IDs', () => {
    assert.equal(isBlockedTarget('[::1]'), true);
    assert.equal(isBlockedTarget('[fe80::1]'), true);
    assert.equal(isBlockedTarget('[fe80::1%eth0]'), true);
  });
});

describe('isBlockedTarget — IPv4-mapped IPv6 (SSRF bypass vectors)', () => {
  it('blocks ::ffff:127.0.0.1 (IPv4-mapped loopback)', () => {
    assert.equal(isBlockedTarget('::ffff:127.0.0.1'), true);
  });

  it('blocks ::ffff:10.0.0.1 (IPv4-mapped private 10/8)', () => {
    assert.equal(isBlockedTarget('::ffff:10.0.0.1'), true);
  });

  it('blocks ::ffff:169.254.169.254 (IPv4-mapped link-local / metadata)', () => {
    assert.equal(isBlockedTarget('::ffff:169.254.169.254'), true);
  });

  it('blocks ::ffff:7f00:1 (hex-encoded IPv4-mapped loopback → 127.0.0.1)', () => {
    assert.equal(isBlockedTarget('::ffff:7f00:1'), true);
  });

  it('blocks 0:0:0:0:0:ffff:7f00:1 (expanded hex-encoded IPv4-mapped loopback)', () => {
    assert.equal(isBlockedTarget('0:0:0:0:0:ffff:7f00:1'), true);
  });

  it('does not block ::ffff:8.8.8.8 (IPv4-mapped public IP)', () => {
    assert.equal(isBlockedTarget('::ffff:8.8.8.8'), false);
  });
});

describe('isBlockedTarget — alternative IPv4 spellings', () => {
  it('blocks inet_aton-style loopback spellings', () => {
    for (const host of ['0x7f000001', '2130706433', '0177.0.0.1', '0x7f.1', '127.1', '0177.0.0.1.', '[0:0:0:0:0:ffff:127.0.0.1]']) {
      assert.equal(isBlockedTarget(host), true, host);
    }
  });

  it('does not block alternative spellings of public addresses', () => {
    for (const host of ['0x08080808', '134744072', '010.0.0.1']) {
      assert.equal(isBlockedTarget(host), false, host);
    }
  });
});

describe('isBlockedTarget — hostnames', () => {
  it('does not block example.com (normal hostname)', () => {
    assert.equal(isBlockedTarget('example.com'), false);
  });

  it('blocks *.local suffix', () => {
    assert.equal(isBlockedTarget('myhost.local'), true);
  });

  it('blocks *.internal suffix', () => {
    assert.equal(isBlockedTarget('myhost.internal'), true);
  });

  it('blocks localhost', () => {
    assert.equal(isBlockedTarget('localhost'), true);
  });

  it('blocks metadata.google.internal (GCP metadata endpoint)', () => {
    assert.equal(isBlockedTarget('metadata.google.internal'), true);
  });
});

describe('resolveTargetAddress — DNS rebinding boundary', () => {
  it('pins a public address after checking every DNS answer', async (t) => {
    let queries = 0;
    t.mock.method(dns.promises, 'lookup', async () => {
      queries++;
      return [
        { address: '93.184.216.34', family: 4 },
        { address: '2001:4860:4860::8888', family: 6 },
      ];
    });
    assert.equal(await resolveTargetAddress('public.example'), '93.184.216.34');
    assert.equal(queries, 1);
  });

  it('rejects an entire DNS answer set containing even one private address', async (t) => {
    t.mock.method(dns.promises, 'lookup', async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ]);
    await assert.rejects(resolveTargetAddress('rebind.example'), /blocked by SSRF/);
  });

  it('rejects a private IPv4-mapped IPv6 DNS answer', async (t) => {
    t.mock.method(dns.promises, 'lookup', async () => [{ address: '::ffff:7f00:1', family: 6 }]);
    await assert.rejects(resolveTargetAddress('mapped.example'), /blocked by SSRF/);
  });

  it('fails closed on DNS errors and empty answers', async (t) => {
    const lookup = t.mock.method(dns.promises, 'lookup', async () => {
      throw new Error('ENOTFOUND');
    });
    await assert.rejects(resolveTargetAddress('unknown.example'), /target DNS resolution failed/);
    lookup.mock.mockImplementation((async () => []) as unknown as typeof dns.promises.lookup);
    await assert.rejects(resolveTargetAddress('unknown.example'), /target DNS resolution failed/);
  });

  it('does not query DNS for literal IPs or denied hostnames', async (t) => {
    const lookup = t.mock.method(dns.promises, 'lookup', async () => [{ address: '93.184.216.34', family: 4 }]);
    assert.equal(await resolveTargetAddress('8.8.8.8'), '8.8.8.8');
    assert.equal(await resolveTargetAddress('[2001:4860:4860::8888]'), '2001:4860:4860::8888');
    await assert.rejects(resolveTargetAddress('metadata.google.internal'), /blocked by SSRF/);
    await assert.rejects(resolveTargetAddress('fe80::1%eth0'), /blocked by SSRF/);
    assert.equal(lookup.mock.callCount(), 0);
  });
});

describe('isBlockedTarget — range boundaries', () => {
  // Every blocked range pinned at both edges: an off-by-one in any bound
  // (the classic mutation) must fail here.
  const blocked = [
    '127.255.255.255',
    '0.1.2.3',
    '169.254.0.1',
    '169.254.255.255',
    '10.255.255.255',
    '100.64.0.0',
    '100.127.255.255',
    '172.16.0.0',
    '172.31.255.255',
    '192.168.0.0',
    '192.168.255.255',
    '100.100.100.200',
  ];
  const allowed = [
    '128.0.0.1',
    '1.0.0.0',
    '169.253.0.1',
    '169.255.0.1',
    '11.0.0.1',
    '100.63.255.255',
    '100.128.0.0',
    '172.15.255.255',
    '172.32.0.0',
    '192.167.255.255',
    '192.169.0.0',
    '8.8.4.4',
  ];
  it('blocks just inside every range', () => {
    for (const host of blocked) assert.equal(isBlockedTarget(host), true, host);
  });
  it('allows just outside every range', () => {
    for (const host of allowed) assert.equal(isBlockedTarget(host), false, host);
  });
});

describe('isBlockedTarget — hostname classes', () => {
  it('blocks localhost variants and metadata names, case-insensitively', () => {
    for (const host of [
      'LOCALHOST',
      'localhost.localdomain',
      'foo.LOCAL',
      'foo.Internal',
      'metadata.internal',
      'instance-data',
      'instance-data.ec2.internal',
    ]) {
      assert.equal(isBlockedTarget(host), true, host);
    }
  });
  it('does not block lookalikes', () => {
    for (const host of ['local', 'internal', 'instance-datax', 'notlocalhost', 'example.local.com', 'metadata.example.com']) {
      assert.equal(isBlockedTarget(host), false, host);
    }
  });
});

describe('isBlockedTarget — IPv6 forms', () => {
  it('blocks expanded/padded loopback and zone-id link-local', () => {
    assert.equal(isBlockedTarget('0:0:0:0:0:0:0:1'), true);
    assert.equal(isBlockedTarget('0000::0001'), true);
    assert.equal(isBlockedTarget('fe80::1%eth0'), true);
    assert.equal(isBlockedTarget('fe7f::1'), false);
  });
  it('blocks IPv4-compatible and mapped forms at range edges', () => {
    assert.equal(isBlockedTarget('::127.0.0.1'), true);
    assert.equal(isBlockedTarget('::8.8.8.8'), false);
    assert.equal(isBlockedTarget('::ffff:a00:1'), true); // 10.0.0.1
    assert.equal(isBlockedTarget('::ffff:6440:1'), true); // 100.64.0.1 CGNAT edge
    assert.equal(isBlockedTarget('::ffff:6380:1'), false); // 99.128.0.1, just outside
    assert.equal(isBlockedTarget('::ffff:808:808'), false); // 8.8.8.8
    assert.equal(isBlockedTarget('[2606:4700:4700::1111]'), false);
  });
});
