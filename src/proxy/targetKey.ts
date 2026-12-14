/**
 * Canonical `host:port` key for a target. Hostnames are case-insensitive and
 * IPv6 literals arrive bracketed from WHATWG URL but bare from CONNECT
 * parsing, so every producer of a target key must go through here — otherwise
 * the same target splits into several health rows and tracked targets
 * silently never match.
 *
 * This module has no dependencies so the config sanitizer and the proxy path
 * can share it without importing each other.
 */
export function canonicalTargetKey(host: string, port: number): string {
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const lower = bare.toLowerCase().replace(/\.$/, '');
  return lower.includes(':') ? `[${lower}]:${port}` : `${lower}:${port}`;
}
