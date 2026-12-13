import type { FriendlyError } from "@/lib/hl-types";

export const ALLOWED_PORTS = new Set([80, 443, 8080, 8443]);

const PASTE_HINT = "Run curl -I yourself and paste it in Paste mode.";

export class ScanError extends Error {
  readonly code: string;
  readonly detail: string | undefined;

  constructor(code: string, detail?: string) {
    super(detail ?? code);
    this.name = "ScanError";
    this.code = code;
    this.detail = detail;
  }
}

export function friendlyError(code: string, detail?: string): FriendlyError {
  switch (code) {
    case "ssrf":
      return {
        code,
        message: "Blocked by SSRF policy (private/internal address).",
        suggestion: PASTE_HINT,
      };
    case "blocked":
      return {
        code,
        message: "Target blocked our scanner (403/429/bot protection).",
        suggestion: PASTE_HINT,
      };
    case "timeout":
      return { code, message: "Timed out.", suggestion: PASTE_HINT };
    case "dns":
      return { code, message: "DNS lookup failed.", suggestion: PASTE_HINT };
    case "tls":
      return { code, message: "TLS/certificate error.", suggestion: PASTE_HINT };
    case "redirects":
      return { code, message: "Too many redirects.", suggestion: PASTE_HINT };
    case "loop":
      return {
        code,
        message: "Too many redirects (redirect loop).",
        suggestion: PASTE_HINT,
      };
    case "invalid":
      return {
        code,
        message: detail ? `Invalid URL. ${detail}` : "Invalid URL.",
        suggestion: PASTE_HINT,
      };
    case "rate":
      return {
        code,
        message: "Too many scans from this network. Wait a few minutes and try again.",
        suggestion: PASTE_HINT,
      };
    default:
      return {
        code: "network",
        message: "Could not connect to the target.",
        suggestion: PASTE_HINT,
      };
  }
}

export type RateLimiter = {
  allow: (ip: string, now?: number) => boolean;
};

export function createRateLimiter(limit = 20, windowMs = 10 * 60 * 1000): RateLimiter {
  const buckets = new Map<string, number[]>();
  return {
    allow(ip: string, now = Date.now()): boolean {
      const prev = buckets.get(ip) ?? [];
      const fresh = prev.filter((stamp) => now - stamp < windowMs);
      if (fresh.length >= limit) {
        buckets.set(ip, fresh);
        return false;
      }
      fresh.push(now);
      buckets.set(ip, fresh);
      return true;
    },
  };
}

export const scanRateLimiter = createRateLimiter();

function parsePart(part: string): number | null {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const value = Number.parseInt(part, 16);
    return Number.isFinite(value) ? value : null;
  }
  if (/^0[0-7]+$/.test(part)) return Number.parseInt(part, 8);
  if (/^\d+$/.test(part)) return Number.parseInt(part, 10);
  return null;
}

/** inet_aton-style IPv4, including hex, octal, and short forms. Returns dotted decimal or null. */
export function parseIPv4Loose(input: string): string | null {
  const value = input.trim().toLowerCase();
  if (!value || value.includes(":")) return null;
  const parts = value.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parsePart(part);
    if (parsed === null || parsed < 0) return null;
    nums.push(parsed);
  }
  const a = nums[0];
  if (a === undefined) return null;
  let ip = 0;
  if (nums.length === 1) {
    if (a > 0xffffffff) return null;
    ip = a;
  } else if (nums.length === 2) {
    const b = nums[1];
    if (b === undefined || a > 0xff || b > 0xffffff) return null;
    ip = ((a << 24) >>> 0) + b;
  } else if (nums.length === 3) {
    const b = nums[1];
    const c = nums[2];
    if (b === undefined || c === undefined || a > 0xff || b > 0xff || c > 0xffff) return null;
    ip = ((a << 24) >>> 0) + ((b << 16) >>> 0) + c;
  } else {
    const b = nums[1];
    const c = nums[2];
    const d = nums[3];
    if (
      b === undefined ||
      c === undefined ||
      d === undefined ||
      a > 0xff ||
      b > 0xff ||
      c > 0xff ||
      d > 0xff
    ) {
      return null;
    }
    ip = ((a << 24) >>> 0) + ((b << 16) >>> 0) + ((c << 8) >>> 0) + d;
  }
  ip >>>= 0;
  return `${(ip >>> 24) & 255}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
}

export function expandIPv6(input: string): Uint8Array | null {
  let value = input.trim().toLowerCase();
  if (value.startsWith("[")) {
    if (!value.endsWith("]")) return null;
    value = value.slice(1, -1);
  }
  if (!value) return null;
  const v4 = value.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4) {
    const dotted = v4[2];
    const head = v4[1];
    if (!dotted || head === undefined) return null;
    const octets = dotted.split(".").map((part) => Number(part));
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const o0 = octets[0] ?? 0;
    const o1 = octets[1] ?? 0;
    const o2 = octets[2] ?? 0;
    const o3 = octets[3] ?? 0;
    const g1 = ((o0 << 8) | o1).toString(16);
    const g2 = ((o2 << 8) | o3).toString(16);
    value = `${head}${g1}:${g2}`;
  }
  if (value.split("::").length > 2) return null;
  const compressed = value.includes("::");
  const halves = compressed ? value.split("::") : [value, ""];
  const leftRaw = halves[0] ?? "";
  const rightRaw = compressed ? (halves[1] ?? "") : "";
  const left = leftRaw ? leftRaw.split(":") : [];
  const right = compressed && rightRaw ? rightRaw.split(":") : [];
  const groupOk = (group: string) =>
    group.length > 0 && group.length <= 4 && /^[0-9a-f]+$/.test(group);
  if (left.some((group) => !groupOk(group))) return null;
  if (right.some((group) => !groupOk(group))) return null;
  if (!compressed && left.length !== 8) return null;
  if (compressed && left.length + right.length > 7) return null;
  const missing = 8 - left.length - right.length;
  const groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index] ?? "0";
    const n = Number.parseInt(group, 16);
    bytes[index * 2] = (n >> 8) & 0xff;
    bytes[index * 2 + 1] = n & 0xff;
  }
  return bytes;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((part) => Number(part));
  const a = parts[0] ?? 0;
  const b = parts[1] ?? 0;
  const c = parts[2] ?? 0;
  const d = parts[3] ?? 0;
  return (((a << 24) >>> 0) + (b << 16) + (c << 8) + d) >>> 0;
}

function inCidr(ip: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

const V4_BLOCKS: readonly [string, number, string][] = [
  ["0.0.0.0", 8, "this-host"],
  ["10.0.0.0", 8, "rfc1918"],
  ["100.64.0.0", 10, "cgnat"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link-local"],
  ["172.16.0.0", 12, "rfc1918"],
  ["192.0.0.0", 24, "ietf"],
  ["192.0.2.0", 24, "test-net"],
  ["192.168.0.0", 16, "rfc1918"],
  ["198.18.0.0", 15, "benchmark"],
  ["198.51.100.0", 24, "test-net-2"],
  ["203.0.113.0", 24, "test-net-3"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved"],
];

export function ipv4Blocked(ip: string): string | null {
  for (const [base, bits, reason] of V4_BLOCKS) {
    if (inCidr(ip, base, bits)) return reason;
  }
  return null;
}

function prefixMatch(bytes: Uint8Array, prefix: number[], bits: number): boolean {
  const full = Math.floor(bits / 8);
  const rem = bits % 8;
  for (let index = 0; index < full; index += 1) {
    if ((bytes[index] ?? 0) !== (prefix[index] ?? 0)) return false;
  }
  if (rem === 0) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return ((bytes[full] ?? 0) & mask) === ((prefix[full] ?? 0) & mask);
}

function embeddedV4(bytes: Uint8Array, start: number): string {
  return `${bytes[start] ?? 0}.${bytes[start + 1] ?? 0}.${bytes[start + 2] ?? 0}.${bytes[start + 3] ?? 0}`;
}

export type IpClassification = {
  blocked: boolean;
  reason: string;
  normalized: string;
  kind: "ipv4" | "ipv6" | "none";
};

export function classifyIp(input: string): IpClassification {
  const raw = input.trim().toLowerCase();
  const unbracketed = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (!unbracketed.includes(":")) {
    const v4 = parseIPv4Loose(unbracketed);
    if (!v4) return { blocked: false, reason: "not-ip", normalized: unbracketed, kind: "none" };
    const reason = ipv4Blocked(v4);
    return { blocked: reason !== null, reason: reason ?? "public", normalized: v4, kind: "ipv4" };
  }
  const bytes = expandIPv6(unbracketed);
  if (!bytes)
    return { blocked: true, reason: "invalid-ipv6", normalized: unbracketed, kind: "ipv6" };
  const mapped =
    bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (mapped) {
    const v4 = embeddedV4(bytes, 12);
    const reason = ipv4Blocked(v4);
    return {
      blocked: reason !== null,
      reason: reason ? `v4-mapped-${reason}` : "public-mapped",
      normalized: `::ffff:${v4}`,
      kind: "ipv6",
    };
  }
  const compatible = bytes.slice(0, 12).every((b) => b === 0);
  if (compatible) {
    const v4 = embeddedV4(bytes, 12);
    const reason = ipv4Blocked(v4);
    return {
      blocked: reason !== null,
      reason: reason ? `v4-compatible-${reason}` : "public-compatible",
      normalized: v4,
      kind: "ipv6",
    };
  }
  if (prefixMatch(bytes, [0x20, 0x02], 16)) {
    return { blocked: true, reason: "6to4", normalized: unbracketed, kind: "ipv6" };
  }
  if (prefixMatch(bytes, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], 96)) {
    return { blocked: true, reason: "nat64", normalized: unbracketed, kind: "ipv6" };
  }
  if (prefixMatch(bytes, [0xfc], 7)) {
    return { blocked: true, reason: "ula", normalized: unbracketed, kind: "ipv6" };
  }
  if (prefixMatch(bytes, [0xfe, 0x80], 10)) {
    return { blocked: true, reason: "link-local", normalized: unbracketed, kind: "ipv6" };
  }
  if (prefixMatch(bytes, [0xff], 8)) {
    return { blocked: true, reason: "multicast", normalized: unbracketed, kind: "ipv6" };
  }
  if (prefixMatch(bytes, [0x20, 0x01, 0x0d, 0xb8], 32)) {
    return { blocked: true, reason: "documentation", normalized: unbracketed, kind: "ipv6" };
  }
  return { blocked: false, reason: "public", normalized: unbracketed, kind: "ipv6" };
}

export function hostnameBlocked(hostname: string): string | null {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  host = host.replace(/\.+$/, "");
  if (!host) return "empty-host";
  if (host === "localhost" || host.endsWith(".localhost")) return "localhost";
  if (
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa")
  ) {
    return "special-use";
  }
  if (!host.includes(".") && !host.includes(":")) return "single-label";
  return null;
}

function looksLikeIp(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (host.includes(":")) return true;
  return /^[0-9.]+$/.test(host) || /^0x[0-9a-f]+$/i.test(host);
}

export type AssessedUrl = {
  ok: true;
  url: URL;
  hostname: string;
  port: number;
  secure: boolean;
  ipLiteral: string | null;
};

export type AssessFailure = { ok: false; error: FriendlyError };

export function assessUrl(input: string): AssessedUrl | AssessFailure {
  const trimmed = input.trim();
  if (!trimmed) return { ok: false, error: friendlyError("invalid", "Enter a URL to scan.") };
  let raw = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) raw = `https://${raw}`;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: friendlyError("invalid") };
  }
  if (url.username || url.password) {
    return { ok: false, error: friendlyError("invalid", "Embedded credentials are not allowed.") };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: friendlyError("invalid", "Only http and https are allowed.") };
  }
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  if (!Number.isInteger(port) || !ALLOWED_PORTS.has(port)) {
    return {
      ok: false,
      error: friendlyError("invalid", "Only ports 80, 443, 8080, and 8443 are allowed."),
    };
  }
  const hostname = url.hostname.replace(/\.+$/, "");
  if (!hostname) return { ok: false, error: friendlyError("invalid") };
  if (looksLikeIp(hostname) || hostname.startsWith("[")) {
    const classified = classifyIp(hostname);
    if (classified.kind === "none") {
      const reason = hostnameBlocked(hostname);
      if (reason) return { ok: false, error: friendlyError("ssrf") };
    } else if (classified.blocked) {
      return { ok: false, error: friendlyError("ssrf") };
    } else {
      const literal =
        classified.kind === "ipv4" ? classified.normalized : hostname.replace(/^\[|\]$/g, "");
      return {
        ok: true,
        url,
        hostname: hostname.replace(/^\[|\]$/g, ""),
        port,
        secure: url.protocol === "https:",
        ipLiteral: literal,
      };
    }
  }
  const reason = hostnameBlocked(hostname);
  if (reason) return { ok: false, error: friendlyError("ssrf") };
  return {
    ok: true,
    url,
    hostname,
    port,
    secure: url.protocol === "https:",
    ipLiteral: null,
  };
}

export function canonicalUrl(input: string): string {
  const url = new URL(input);
  url.hash = "";
  url.hostname = url.hostname.toLowerCase().replace(/\.+$/, "");
  return url.toString();
}
