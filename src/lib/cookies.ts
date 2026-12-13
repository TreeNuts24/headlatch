import type { CookieChip, Finding, Hop, ParsedCookie } from "@/lib/hl-types";
import { headerIndex } from "@/lib/headers-parse";

const COOKIE_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie";
const SESSIONISH = /session|sid|token|auth|jwt/i;

function splitParts(raw: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (const ch of raw) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === ";") {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts;
}

export function parseSetCookie(raw: string, secureTransport: boolean): ParsedCookie {
  const parts = splitParts(raw);
  const first = (parts[0] ?? "").trim();
  const eq = first.indexOf("=");
  const name = eq === -1 ? first : first.slice(0, eq).trim();
  const value = eq === -1 ? "" : first.slice(eq + 1).trim();
  const attrs = new Map<string, string | true>();
  for (const part of parts.slice(1)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const at = trimmed.indexOf("=");
    if (at === -1) attrs.set(trimmed.toLowerCase(), true);
    else attrs.set(trimmed.slice(0, at).trim().toLowerCase(), trimmed.slice(at + 1).trim());
  }
  const sameRaw = attrs.get("samesite");
  let sameSite: ParsedCookie["sameSite"] = null;
  if (typeof sameRaw === "string") {
    const lower = sameRaw.toLowerCase();
    if (lower === "strict") sameSite = "Strict";
    else if (lower === "lax") sameSite = "Lax";
    else if (lower === "none") sameSite = "None";
  }
  const domain = typeof attrs.get("domain") === "string" ? String(attrs.get("domain")) : null;
  const path = typeof attrs.get("path") === "string" ? String(attrs.get("path")) : null;
  const maxRaw = attrs.get("max-age");
  const maxAge = typeof maxRaw === "string" && /^-?\d+$/.test(maxRaw) ? Number(maxRaw) : null;
  const expires = typeof attrs.get("expires") === "string" ? String(attrs.get("expires")) : null;
  const prefix: ParsedCookie["prefix"] = name.startsWith("__Host-")
    ? "host"
    : name.startsWith("__Secure-")
      ? "secure"
      : null;
  const secure = attrs.has("secure");
  const httpOnly = attrs.has("httponly");
  const sessionish = SESSIONISH.test(name);
  const chips: CookieChip[] = [
    {
      label: "Secure",
      ok: secure,
      detail: secure ? "Secure is set" : "Missing Secure",
    },
    {
      label: "HttpOnly",
      ok: httpOnly || !sessionish,
      detail: httpOnly
        ? "HttpOnly is set"
        : sessionish
          ? "Session cookie missing HttpOnly"
          : "HttpOnly not set",
    },
    {
      label: "SameSite",
      ok: sameSite === "Strict" || sameSite === "Lax" || (sameSite === "None" && secure),
      detail: sameSite
        ? sameSite === "None" && !secure
          ? "SameSite=None requires Secure"
          : `SameSite=${sameSite}`
        : "SameSite not set (browsers default to Lax)",
    },
    {
      label: "Path",
      ok: prefix !== "host" || path === "/",
      detail: path ? `Path=${path}` : "Path not set",
    },
    {
      label: "Domain",
      ok: !domain || (!domain.startsWith(".") && domain.includes(".")),
      detail: domain ? `Domain=${domain}` : "No Domain (host-only)",
    },
  ];
  return {
    name,
    value,
    secure,
    httpOnly,
    sameSite,
    domain,
    path,
    maxAge,
    expires,
    raw,
    prefix,
    sessionish,
    secureTransport,
    chips,
  };
}

export function cookiesFromHop(hop: Hop): ParsedCookie[] {
  return headerIndex(hop.headers)
    .getAll("set-cookie")
    .map((raw) => parseSetCookie(raw, hop.secure));
}

export function cookiesFromHops(hops: Hop[]): ParsedCookie[] {
  return hops.flatMap((hop) => cookiesFromHop(hop));
}

function push(findings: Finding[], finding: Finding) {
  findings.push(finding);
}

export function cookieFindings(hops: Hop[]): Finding[] {
  const findings: Finding[] = [];
  const all = hops.flatMap((hop) => cookiesFromHop(hop).map((cookie) => ({ hop, cookie })));
  if (all.length === 0) return findings;

  const httpInsecure = all.filter((item) => !item.hop.secure && !item.cookie.secure);
  if (httpInsecure.length > 0) {
    push(findings, {
      id: "cookie-http-insecure",
      title: "Cookie set over HTTP without Secure",
      severity: "high",
      scoreDelta: -15,
      kind: "penalty",
      evidence: httpInsecure.map((item) => item.cookie.name).join(", "),
      why: "A cookie set on plain HTTP can be intercepted or injected before the browser ever sees HTTPS.",
      fix: "Set cookies only on the HTTPS response and add the Secure attribute.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const sessionNoSecure = all.filter(
    (item) => item.hop.secure && item.cookie.sessionish && !item.cookie.secure,
  );
  if (sessionNoSecure.length > 0) {
    push(findings, {
      id: "cookie-session-insecure",
      title: "Session cookie missing Secure",
      severity: "high",
      scoreDelta: -10,
      kind: "penalty",
      evidence: sessionNoSecure.map((item) => `${item.cookie.name}=…`).join(", "),
      why: "Names that look like sessions or tokens should never be readable on an unencrypted hop.",
      fix: "Add Secure (and prefer the __Host- prefix) to every session cookie.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const sessionNoHttpOnly = all.filter((item) => item.cookie.sessionish && !item.cookie.httpOnly);
  if (sessionNoHttpOnly.length > 0) {
    push(findings, {
      id: "cookie-session-no-httponly",
      title: "Session cookie missing HttpOnly",
      severity: "medium",
      scoreDelta: -5,
      kind: "penalty",
      evidence: sessionNoHttpOnly.map((item) => item.cookie.name).join(", "),
      why: "Without HttpOnly, script injected into the page can read the session cookie.",
      fix: "Add HttpOnly so document.cookie cannot see this cookie.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const noneInsecure = all.filter((item) => item.cookie.sameSite === "None" && !item.cookie.secure);
  if (noneInsecure.length > 0) {
    push(findings, {
      id: "cookie-samesite-none",
      title: "SameSite=None without Secure",
      severity: "high",
      scoreDelta: -10,
      kind: "penalty",
      evidence: noneInsecure.map((item) => item.cookie.name).join(", "),
      why: "Browsers reject SameSite=None unless Secure is also set, and the intent is a cross-site cookie.",
      fix: "Pair SameSite=None with Secure, or use Lax/Strict if the cookie is first-party.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const prefixBad = all.filter((item) => {
    const cookie = item.cookie;
    if (cookie.prefix === "host") {
      return !cookie.secure || cookie.domain !== null || cookie.path !== "/";
    }
    if (cookie.prefix === "secure") return !cookie.secure;
    return false;
  });
  if (prefixBad.length > 0) {
    push(findings, {
      id: "cookie-prefix",
      title: "Cookie prefix rules are not met",
      severity: "medium",
      scoreDelta: -5,
      kind: "penalty",
      evidence: prefixBad.map((item) => item.cookie.raw).join(" | "),
      why: "__Host- cookies must be Secure, Path=/, and have no Domain. __Secure- cookies must be Secure.",
      fix: "Match the prefix rules or rename the cookie.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const broad = all.filter((item) => {
    const domain = item.cookie.domain;
    if (!domain) return false;
    if (domain.startsWith(".")) return true;
    const stripped = domain.replace(/^\./, "");
    return !stripped.includes(".");
  });
  if (broad.length > 0) {
    push(findings, {
      id: "cookie-broad-domain",
      title: "Cookie Domain is overly broad",
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: broad
        .map((item) => `${item.cookie.name} Domain=${item.cookie.domain ?? ""}`)
        .join(", "),
      why: "A leading dot or a single-label Domain shares the cookie more widely than a host-only cookie.",
      fix: "Omit Domain so the cookie stays host-only, or scope it to a specific host.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const longLived = all.filter((item) => {
    if (!item.cookie.sessionish) return false;
    if (item.cookie.maxAge !== null && item.cookie.maxAge > 60 * 60 * 24 * 400) return true;
    return false;
  });
  if (longLived.length > 0) {
    push(findings, {
      id: "cookie-long-lived",
      title: "Session cookie lives a very long time",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: longLived
        .map((item) => `${item.cookie.name} Max-Age=${item.cookie.maxAge ?? ""}`)
        .join(", "),
      why: "Long-lived session cookies widen the window if one is stolen.",
      fix: "Prefer a shorter Max-Age and rotate the session.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }

  const clean = findings.every((finding) => finding.kind !== "penalty");
  if (clean) {
    push(findings, {
      id: "cookie-ok",
      title: "Cookies look locked down",
      severity: "pass",
      scoreDelta: 0,
      kind: "note",
      evidence: all.map((item) => item.cookie.name).join(", "),
      why: "Secure, HttpOnly, and prefix rules checked out for the cookies we saw.",
      fix: "Keep setting session cookies as host-only, Secure, and HttpOnly.",
      reference: COOKIE_REF,
      category: "cookies",
    });
  }
  return findings;
}
