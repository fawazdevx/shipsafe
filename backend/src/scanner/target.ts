// Target validation: the SSRF boundary. Every URL the scanner touches, including
// every redirect hop, passes through validateUrl() and resolveSafe() first.

import { isIP } from "node:net";
import dns from "node:dns/promises";
import { TargetError } from "./types";

export type Resolver = (hostname: string) => Promise<string[]>;

export const ALLOWED_PORTS = new Set(["", "80", "443"]);

export const defaultResolver: Resolver = async (hostname) => {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
};

/** Parse user input into a normalized http(s) URL, or throw TargetError. */
export function parseTarget(raw: string): URL {
  let input = (raw ?? "").trim();
  if (!input) throw new TargetError("invalid_url", "Enter a website address, like example.com.");
  if (input.length > 2048) throw new TargetError("invalid_url", "That address is too long.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) input = `https://${input}`;
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new TargetError("invalid_url", `"${raw}" is not a valid website address.`);
  }
  validateUrl(url);
  return url;
}

/** Structural checks that need no DNS. Used for the target and every redirect hop. */
export function validateUrl(url: URL): void {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TargetError("invalid_url", `Only http and https are supported (got ${url.protocol}).`);
  }
  if (url.username || url.password) {
    throw new TargetError("invalid_url", "Addresses with embedded credentials are not allowed.");
  }
  if (!ALLOWED_PORTS.has(url.port)) {
    throw new TargetError("blocked_port", `Only the standard ports 80 and 443 are assessed (got ${url.port}).`);
  }
  const host = hostOf(url);
  if (!host) throw new TargetError("invalid_url", "The address has no hostname.");
  if (isIP(host)) {
    if (!isPublicIp(host)) {
      throw new TargetError("blocked_address", `${host} is a private or reserved address and cannot be assessed.`);
    }
    throw new TargetError("invalid_url", "Enter a domain name rather than a raw IP address.");
  }
  const lower = host.toLowerCase();
  if (
    !lower.includes(".") ||
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".lan") ||
    lower.endsWith(".home.arpa") ||
    lower === "metadata.google.internal"
  ) {
    throw new TargetError("blocked_address", `${host} is not a public domain.`);
  }
  if (!/^[a-z0-9.-]+$/.test(lower) || lower.split(".").some((l) => !l || l.length > 63)) {
    throw new TargetError("invalid_url", `${host} is not a valid domain name.`);
  }
}

/** Hostname without IPv6 brackets or a trailing dot. URL already punycodes IDNs. */
export function hostOf(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

/**
 * Resolve and require that EVERY address is public. Returns the address the
 * connection will be pinned to, so a later DNS answer cannot change it.
 */
export async function resolveSafe(hostname: string, resolver: Resolver): Promise<string> {
  let addrs: string[];
  try {
    addrs = await withTimeout(resolver(hostname), 5000);
  } catch (e) {
    throw new TargetError("dns_failure", `Could not resolve ${hostname}: ${(e as Error).message}`);
  }
  if (!addrs.length) throw new TargetError("dns_failure", `${hostname} has no DNS records.`);
  for (const a of addrs) {
    if (!isPublicIp(a)) {
      throw new TargetError(
        "blocked_address",
        `${hostname} resolves to ${a}, a private or reserved address. ShipSafe only assesses public websites.`,
      );
    }
  }
  // Prefer IPv4 for reach; every address was already checked.
  return addrs.find((a) => isIP(a) === 4) ?? addrs[0]!;
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("DNS timeout")), ms);
    p.then(
      (v) => (clearTimeout(t), resolve(v)),
      (e) => (clearTimeout(t), reject(e)),
    );
  });
}

// ---------- address classification ----------

const V4_BLOCKED: [string, number][] = [
  ["0.0.0.0", 8], // this network
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // CGNAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local incl. cloud metadata 169.254.169.254
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved + broadcast
];

function v4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

function inV4(ip: string, [base, bits]: [string, number]): boolean {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (v4ToInt(ip) & mask) === (v4ToInt(base) & mask);
}

function expandV6(ip: string): number[] | null {
  let s = ip.toLowerCase().split("%")[0]!;
  // Embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = v4ToInt(v4[1]!);
    s = s.replace(v4[1]!, `${((n >>> 16) & 0xffff).toString(16)}:${(n & 0xffff).toString(16)}`);
  }
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const fill = parts.length === 2 ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array(fill).fill("0"), ...tail].map((g) => parseInt(g, 16));
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}

export function isPublicIp(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) return !V4_BLOCKED.some((r) => inV4(ip, r));
  if (kind === 6) {
    const g = expandV6(ip);
    if (!g) return false;
    const [a, b, , , , f] = g as [number, number, number, number, number, number, number, number];
    if (g.every((x) => x === 0)) return false; // ::
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false; // ::1
    // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d -> judge the IPv4
    if (g.slice(0, 5).every((x) => x === 0) && (f === 0xffff || f === 0)) {
      const v4 = `${g[6]! >> 8}.${g[6]! & 0xff}.${g[7]! >> 8}.${g[7]! & 0xff}`;
      return isPublicIp(v4);
    }
    if (a === 0x64 && b === 0xff9b) return false; // NAT64 64:ff9b::/96 can reach internal v4
    if ((a & 0xfe00) === 0xfc00) return false; // fc00::/7 unique local (incl. fd00:ec2::254 metadata)
    if ((a & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
    if ((a & 0xffc0) === 0xfec0) return false; // site-local (deprecated)
    if ((a & 0xff00) === 0xff00) return false; // multicast
    if (a === 0x2001 && b === 0x0db8) return false; // documentation
    if (a === 0x2002) return false; // 6to4 can embed private v4
    if (a === 0x0100 && g.slice(1, 4).every((x) => x === 0)) return false; // discard-only
    return (a & 0xe000) === 0x2000; // only global unicast 2000::/3
  }
  return false;
}
