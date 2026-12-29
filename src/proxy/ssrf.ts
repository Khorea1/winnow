import dns from 'node:dns';
import net from 'node:net';
import { createLogger } from '../logger.js';

const logger = createLogger('ssrf');

// ── SSRF prevention ─────────────────────────────────────────────────────────
// Block private and special-use targets, including translated IPv4 addresses.

function normalizeIPv6(host: string): string {
  // Only call after net.isIPv6(host) confirmed true
  const zoneIdx = host.indexOf('%');
  const cleanHost = zoneIdx !== -1 ? host.slice(0, zoneIdx) : host;
  const lower = cleanHost.toLowerCase();
  // Expand ::
  let groups: string[];
  if (lower.includes('::')) {
    const parts = lower.split('::');
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    // Count right slots: a dot-containing group counts as 2 (IPv4 embedded)
    const rightSlotCount = right.reduce((sum, g) => sum + (g.includes('.') ? 2 : 1), 0);
    const missing = 8 - left.length - rightSlotCount;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = lower.split(':');
  }
  // Strip leading zeros from each hex group; preserve embedded IPv4 groups
  groups = groups.map((g) => (g.includes('.') ? g : g.replace(/^0+/g, '') || '0'));
  // Convert any embedded IPv4 dot-decimal group to two hex words
  const result: string[] = [];
  for (const g of groups) {
    const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(g);
    if (ipv4Match) {
      const h1 = (parseInt(ipv4Match[1]!, 10) << 8) + parseInt(ipv4Match[2]!, 10);
      const h2 = (parseInt(ipv4Match[3]!, 10) << 8) + parseInt(ipv4Match[4]!, 10);
      result.push(h1.toString(16), h2.toString(16));
    } else {
      result.push(g);
    }
  }
  return result.join(':');
}

/** Decode inet_aton-style IPv4 spellings (`0x7f000001`, `2130706433`,
 * `0177.0.0.1`, `127.1`) to a dotted quad, or return null when the host is
 * not such a spelling. Resolvers and URL parsers accept these forms, so the
 * guard must judge the decoded address instead of the spelling — without
 * depending on the platform resolver parsing them the same way. */
function decodeAlternativeIPv4(host: string): string | null {
  const trimmed = host.endsWith('.') ? host.slice(0, -1) : host;
  const parts = trimmed.split('.');
  if (parts.length > 4) return null;
  const values: number[] = [];
  for (const part of parts) {
    let value: number;
    if (/^0x[0-9a-f]+$/i.test(part)) value = parseInt(part, 16);
    else if (/^0[0-7]+$/.test(part)) value = parseInt(part, 8);
    else if (/^(0|[1-9]\d*)$/.test(part)) value = parseInt(part, 10);
    else return null;
    values.push(value);
  }
  const lastLimit = 256 ** (5 - values.length);
  if (values.slice(0, -1).some((value) => value > 255) || values[values.length - 1]! >= lastLimit) return null;
  let total = values[values.length - 1]!;
  for (let i = 0; i < values.length - 1; i++) total += values[i]! * 256 ** (3 - i);
  return [24, 16, 8, 0].map((shift) => Math.floor(total / 2 ** shift) % 256).join('.');
}

export function isBlockedTarget(host: string): boolean {
  // Remove brackets from IPv6 URL hostnames and strip any zone ID.
  const unbracketedHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const zoneIdx = unbracketedHost.indexOf('%');
  const cleanHost = zoneIdx !== -1 ? unbracketedHost.slice(0, zoneIdx) : unbracketedHost;
  // Hostname-based blocking (SSRF prevention for internal hostnames)
  const lower = cleanHost.toLowerCase();
  if (lower === 'localhost' || lower === 'localhost.localdomain' || lower === '127.0.0.1' || lower === '::1' || lower === '0.0.0.0' || lower === '::')
    return true;
  if (lower.endsWith('.local') || lower.endsWith('.internal')) return true;

  const alternativeIPv4 = decodeAlternativeIPv4(cleanHost);
  if (alternativeIPv4 && alternativeIPv4 !== cleanHost) return isBlockedTarget(alternativeIPv4);
  // IPv4 checks
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(cleanHost);
  if (m) {
    const [a, b] = [parseInt(m[1]!, 10), parseInt(m[2]!, 10)];
    if (a === 127 || a === 0) return true; // loopback / 0.0.0.0/8
    if (a === 169 && b === 254) return true; // link-local (incl. AWS IMDS)
    if (a === 10) return true; // RFC 1918 10/8
    if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918 172.16/12
    if (a === 192 && b === 168) return true; // RFC 1918 192.168/16
    if (a === 192 && b === 0 && Number(m[3]) === 0) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224 && a <= 239) return true; // multicast 224.0.0.0/4
    if ((a === 192 && b === 0 && Number(m[3]) === 2) || (a === 198 && b === 51 && Number(m[3]) === 100) || (a === 203 && b === 0 && Number(m[3]) === 113))
      return true; // documentation TEST-NET-1/2/3
    if (a >= 240 && a <= 255) return true;
  }
  // IPv6 checks
  if (net.isIPv6(cleanHost)) {
    const normalized = normalizeIPv6(cleanHost);
    const words = normalized.split(':').map((word) => Number.parseInt(word, 16));
    const [a = 0, b = 0, c = 0, d = 0, e = 0, f = 0, g = 0, h = 0] = words;
    if ((a & 0xffc0) === 0xfe80 || (a & 0xfe00) === 0xfc00 || (a & 0xff00) === 0xff00) return true;
    if (a === 0x100 && b === 0 && c === 0 && d === 0) return true;
    if (a === 0x2001 && b === 0xdb8) return true;
    if (normalized === '0:0:0:0:0:0:0:1' || normalized === '0:0:0:0:0:0:0:0') return true;

    let ipv4: number[] | undefined;
    if (a === 0x2002) ipv4 = [b >> 8, b & 255, c >> 8, c & 255];
    else if (a === 0x64 && b === 0xff9b && c === 1) ipv4 = [d >> 8, d & 255, e & 255, f >> 8];
    else if (
      (a === 0x64 && b === 0xff9b && c === 0 && d === 0 && e === 0 && f === 0) ||
      (a === 0 && b === 0 && c === 0 && d === 0 && ((e === 0 && (f === 0 || f === 0xffff)) || (e === 0xffff && f === 0))) ||
      /\d+\.\d+\.\d+\.\d+$/.test(cleanHost)
    )
      ipv4 = [g >> 8, g & 255, h >> 8, h & 255];
    if (ipv4) return isBlockedTarget(ipv4.join('.'));
  }
  // Additional blocked hostnames for SSRF protection (pre-DNS)
  // Cloud metadata endpoints
  if (
    lower === 'metadata.google.internal' ||
    lower === 'metadata.internal' ||
    lower === '169.254.169.254' ||
    lower === '100.100.100.200' ||
    lower === 'instance-data' ||
    lower.startsWith('instance-data.')
  )
    return true;
  // Hostname resolution is pinned at the dial boundary via resolveTargetAddress.
  return false;
}

async function lookupAddresses(host: string): Promise<dns.LookupAddress[]> {
  let timer: NodeJS.Timeout | undefined;
  try {
    const lookupPromise = dns.promises.lookup(host, { all: true });
    const timeoutPromise = new Promise<dns.LookupAddress[]>((_, reject) => {
      timer = setTimeout(() => reject(new Error('DNS lookup timed out')), 1000);
      timer.unref?.();
    });
    const addresses = await Promise.race([lookupPromise, timeoutPromise]);
    if (!addresses.length || addresses.some((entry) => !net.isIP(entry.address))) throw new Error('invalid DNS answer');
    return addresses;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Resolve an upstream hostname to the single address the TCP connection
 * will use. `WINNOW_ALLOW_PRIVATE_UPSTREAMS` relaxes only which address
 * ranges are allowed; it never disables pinning. Handing the hostname to
 * `net.connect` would re-resolve it at connect time, reopening the
 * DNS-rebinding window between approval and connection. */
export async function resolveUpstreamAddress(host: string): Promise<string> {
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (!/^(1|true|yes)$/i.test(process.env.WINNOW_ALLOW_PRIVATE_UPSTREAMS ?? '')) {
    try {
      return await resolveTargetAddress(cleanHost);
    } catch (error) {
      if (error instanceof Error && error.message.includes('blocked by SSRF')) {
        throw new Error(`upstream blocked by SSRF rules: ${host}; set WINNOW_ALLOW_PRIVATE_UPSTREAMS=1 to allow private upstreams`, { cause: error });
      }
      throw error;
    }
  }
  // A literal address (optionally zone-scoped) is already pinned.
  const zoneIdx = cleanHost.indexOf('%');
  const literalHost = zoneIdx !== -1 ? cleanHost.slice(0, zoneIdx) : cleanHost;
  if (net.isIP(literalHost)) return cleanHost;
  try {
    const addresses = await lookupAddresses(cleanHost);
    return addresses[0]!.address;
  } catch (error) {
    logger.warn({ host, error: error instanceof Error ? error.message : String(error) }, 'upstream DNS resolution failed');
    const wrapped = new Error(`upstream DNS resolution failed: ${host}`, { cause: error });
    // Preserve the resolver code (e.g. ENOTFOUND): health classification
    // treats upstream DNS failure as fatal, as it did when net.connect
    // performed the lookup.
    const code = error instanceof Error && 'code' in error ? (error as { code?: unknown }).code : undefined;
    if (typeof code === 'string') Object.assign(wrapped, { code });
    throw wrapped;
  }
}

/** Resolve and approve a target before selecting an upstream. Never hand the
 * original hostname to an upstream for another DNS lookup. */
export async function resolveTargetAddress(host: string): Promise<string> {
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (isBlockedTarget(cleanHost) || cleanHost.includes('%')) throw new Error(`target blocked by SSRF rules: ${host}`);
  if (net.isIP(cleanHost)) return cleanHost;
  try {
    const addresses = await lookupAddresses(cleanHost);
    if (addresses.some((entry) => isBlockedTarget(entry.address))) throw new Error(`target blocked by SSRF rules: ${host}`);
    return addresses[0]!.address;
  } catch (e) {
    if (e instanceof Error && e.message.includes('blocked by SSRF')) throw e;
    logger.warn({ host, error: e instanceof Error ? e.message : String(e) }, 'target DNS resolution failed');
    throw new Error(`target DNS resolution failed: ${host}`, { cause: e });
  }
}
