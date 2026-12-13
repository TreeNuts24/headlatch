import { cookieFindings, cookiesFromHops } from "@/lib/cookies";
import { corsFindings } from "@/lib/cors";
import { cspFindings } from "@/lib/csp";
import { headerIndex, hostOf, pathOf } from "@/lib/headers-parse";
import {
  CATEGORY_LABELS,
  LIMITATIONS,
  RUBRIC_VERSION,
  type Analysis,
  type AnalysisMode,
  type CategoryId,
  type CategoryScore,
  type Finding,
  type Hop,
} from "@/lib/hl-types";

const HSTS_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security";
const NOSNIFF_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options";
const REFERRER_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy";
const PP_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy";
const COOP_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy";
const COEP_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy";
const CORP_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy";
const CACHE_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control";
const OWASP = "https://owasp.org/www-project-secure-headers/";

export const GRADE_BANDS: { grade: string; range: string; min: number }[] = [
  { grade: "A+", range: "100+", min: 100 },
  { grade: "A", range: "90–99", min: 90 },
  { grade: "A-", range: "85–89", min: 85 },
  { grade: "B+", range: "80–84", min: 80 },
  { grade: "B", range: "70–79", min: 70 },
  { grade: "B-", range: "65–69", min: 65 },
  { grade: "C+", range: "60–64", min: 60 },
  { grade: "C", range: "50–59", min: 50 },
  { grade: "C-", range: "45–49", min: 45 },
  { grade: "D+", range: "40–44", min: 40 },
  { grade: "D", range: "30–39", min: 30 },
  { grade: "D-", range: "25–29", min: 25 },
  { grade: "F", range: "0–24", min: 0 },
];

export function gradeFor(score: number): string {
  const clamped = Math.max(0, Math.min(145, score));
  for (const band of GRADE_BANDS) {
    if (clamped >= band.min) return band.grade;
  }
  return "F";
}

export function scoreFindings(findings: Finding[]): {
  score: number;
  penaltyScore: number;
  bonusesApplied: boolean;
} {
  let penaltyScore = 100;
  for (const item of findings) {
    if (item.kind === "penalty") penaltyScore += item.scoreDelta;
  }
  const bonusesApplied = penaltyScore >= 90;
  let score = penaltyScore;
  if (bonusesApplied) {
    for (const item of findings) {
      if (item.kind === "bonus") score += item.scoreDelta;
    }
  }
  penaltyScore = Math.max(0, Math.min(145, penaltyScore));
  score = Math.max(0, Math.min(145, score));
  return { score, penaltyScore, bonusesApplied };
}

export function categoryScores(findings: Finding[]): CategoryScore[] {
  const ids = Object.keys(CATEGORY_LABELS) as CategoryId[];
  return ids.map((id) => {
    let score = 100;
    for (const item of findings) {
      if (item.category === id && item.kind === "penalty") score += item.scoreDelta;
    }
    return { id, label: CATEGORY_LABELS[id], score: Math.max(0, Math.min(100, score)) };
  });
}

type Hsts = {
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
  valid: boolean;
};

function parseHsts(value: string): Hsts {
  let maxAge: number | null = null;
  let includeSubDomains = false;
  let preload = false;
  let valid = false;
  for (const part of value.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    const key = (eq === -1 ? trimmed : trimmed.slice(0, eq)).trim().toLowerCase();
    const raw = eq === -1 ? "" : trimmed.slice(eq + 1).trim();
    if (key === "max-age" && /^\d+$/.test(raw)) {
      maxAge = Number(raw);
      valid = true;
    } else if (key === "includesubdomains") includeSubDomains = true;
    else if (key === "preload") preload = true;
  }
  return { maxAge, includeSubDomains, preload, valid };
}

function hstsFindings(hops: Hop[]): Finding[] {
  const findings: Finding[] = [];
  const finalHop = hops[hops.length - 1];
  if (!finalHop) return findings;
  for (const hop of hops) {
    if (hop.secure) continue;
    const value = headerIndex(hop.headers).get("strict-transport-security");
    if (!value) continue;
    findings.push({
      id: "hsts-http-ignored",
      title: "HSTS on plain HTTP is ignored",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: value,
      why: "Browsers ignore Strict-Transport-Security unless the response arrived over HTTPS.",
      fix: "Send HSTS only on the HTTPS response.",
      reference: HSTS_REF,
      category: "transport",
    });
    break;
  }
  if (!finalHop.secure) return findings;
  const value = headerIndex(finalHop.headers).get("strict-transport-security");
  if (!value) {
    findings.push({
      id: "hsts-missing",
      title: "Strict-Transport-Security is missing",
      severity: "high",
      scoreDelta: -20,
      kind: "penalty",
      evidence: "(not set)",
      why: "Without HSTS, a visitor can be downgraded to HTTP on their next visit.",
      fix: "Send max-age of at least 15552000, plus includeSubDomains when every host is ready.",
      reference: HSTS_REF,
      category: "transport",
    });
    return findings;
  }
  const parsed = parseHsts(value);
  if (!parsed.valid || parsed.maxAge === null) {
    findings.push({
      id: "hsts-invalid",
      title: "Strict-Transport-Security is invalid",
      severity: "high",
      scoreDelta: -20,
      kind: "penalty",
      evidence: value,
      why: "A missing or non-numeric max-age means browsers will not apply HSTS.",
      fix: "Set a numeric max-age of at least 15552000 seconds.",
      reference: HSTS_REF,
      category: "transport",
    });
    return findings;
  }
  if (parsed.maxAge === 0) {
    findings.push({
      id: "hsts-zero",
      title: "HSTS max-age is zero",
      severity: "high",
      scoreDelta: -20,
      kind: "penalty",
      evidence: value,
      why: "max-age=0 clears HSTS and leaves the next visit unprotected.",
      fix: "Use a max-age of at least one year once you are ready to stay on HTTPS.",
      reference: HSTS_REF,
      category: "transport",
    });
    return findings;
  }
  if (parsed.maxAge < 15552000) {
    findings.push({
      id: "hsts-short",
      title: "HSTS max-age is under six months",
      severity: "medium",
      scoreDelta: -10,
      kind: "penalty",
      evidence: value,
      why: "A short max-age expires quickly, so a single missed visit drops protection.",
      fix: "Raise max-age to 15552000 (six months) or 31536000 (one year).",
      reference: HSTS_REF,
      category: "transport",
    });
  } else if (!parsed.includeSubDomains) {
    findings.push({
      id: "hsts-no-subdomains",
      title: "HSTS is missing includeSubDomains",
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: value,
      why: "Without includeSubDomains, a cookie or page on a sibling host can still be reached over HTTP.",
      fix: "Add includeSubDomains after every subdomain serves HTTPS.",
      reference: HSTS_REF,
      category: "transport",
    });
  } else {
    findings.push({
      id: "hsts-ok",
      title: "HSTS max-age is at least six months",
      severity: "pass",
      scoreDelta: 0,
      kind: "note",
      evidence: value,
      why: "Browsers will stick to HTTPS for this host for the stated lifetime.",
      fix: "Consider a one-year max-age and preload once every subdomain is ready.",
      reference: HSTS_REF,
      category: "transport",
    });
  }
  if (parsed.maxAge >= 31536000 && parsed.includeSubDomains) {
    findings.push({
      id: "hsts-bonus-year",
      title: "HSTS is a year or longer with includeSubDomains",
      severity: "pass",
      scoreDelta: 5,
      kind: "bonus",
      evidence: value,
      why: "A long lifetime plus subdomains is the baseline the preload list expects.",
      fix: "Keep the value stable so returning visitors stay pinned to HTTPS.",
      reference: HSTS_REF,
      category: "transport",
    });
  }
  if (parsed.preload) {
    findings.push({
      id: "hsts-preload-note",
      title: "HSTS preload is a commitment",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: value,
      why: "Preload bakes HTTPS into browsers. Removing it later takes a long time to propagate.",
      fix: "Submit to the preload list only when every subdomain will stay on HTTPS.",
      reference: "https://hstspreload.org/",
      category: "transport",
    });
    if (parsed.maxAge >= 31536000 && parsed.includeSubDomains) {
      findings.push({
        id: "hsts-bonus-preload",
        title: "HSTS preload token",
        severity: "pass",
        scoreDelta: 5,
        kind: "bonus",
        evidence: value,
        why: "The preload token, a long max-age, and includeSubDomains match the preload requirements.",
        fix: "Confirm the host is actually submitted if you want first-visit protection.",
        reference: "https://hstspreload.org/",
        category: "transport",
      });
    }
  }
  return findings;
}

function transportFindings(hops: Hop[]): Finding[] {
  const findings: Finding[] = [];
  const first = hops[0];
  const finalHop = hops[hops.length - 1];
  if (!first || !finalHop) return findings;
  for (let index = 0; index < hops.length - 1; index += 1) {
    const current = hops[index];
    const next = hops[index + 1];
    if (current?.secure && next && !next.secure) {
      findings.push({
        id: "transport-downgrade",
        title: "Redirect downgrades HTTPS to HTTP",
        severity: "critical",
        scoreDelta: -30,
        kind: "penalty",
        evidence: `${current.url} → ${next.url}`,
        why: "A downgrade puts the rest of the session, including cookies, on cleartext.",
        fix: "Redirect only toward HTTPS and keep every later hop on HTTPS.",
        reference: HSTS_REF,
        category: "transport",
      });
      break;
    }
  }
  if (!first.secure) {
    const reachedHttps = hops.some((hop) => hop.secure);
    const next = hops[1];
    const permanent = first.status === 301 || first.status === 308;
    if (!reachedHttps) {
      findings.push({
        id: "transport-no-https",
        title: "HTTP response never upgrades to HTTPS",
        severity: "high",
        scoreDelta: -20,
        kind: "penalty",
        evidence: first.url,
        why: "The first hop is cleartext and nothing in the chain moves the browser to HTTPS.",
        fix: "Answer HTTP with a 301 or 308 straight to the HTTPS URL.",
        reference: HSTS_REF,
        category: "transport",
      });
    } else if (!(permanent && next?.secure)) {
      findings.push({
        id: "transport-indirect-upgrade",
        title: "HTTP does not immediately 301/308 to HTTPS",
        severity: "medium",
        scoreDelta: -10,
        kind: "penalty",
        evidence: `${first.status} ${first.location ?? ""}`.trim(),
        why: "A temporary or multi-hop upgrade leaves a window on HTTP and is weaker than a permanent redirect.",
        fix: "Use a single 301 or 308 from the HTTP URL to the final HTTPS URL.",
        reference: HSTS_REF,
        category: "transport",
      });
    } else {
      findings.push({
        id: "transport-upgrade-ok",
        title: "HTTP redirects permanently to HTTPS",
        severity: "pass",
        scoreDelta: 0,
        kind: "note",
        evidence: `${first.status} ${first.location ?? ""}`.trim(),
        why: "The first hop is a permanent redirect onto HTTPS.",
        fix: "Add HSTS on the HTTPS response so the browser skips HTTP next time.",
        reference: HSTS_REF,
        category: "transport",
      });
    }
  }
  const hosts = new Set(hops.map((hop) => hostOf(hop.url)).filter(Boolean));
  if (hosts.size > 1) {
    findings.push({
      id: "transport-cross-host",
      title: "Redirect chain changes host",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: [...hosts].join(" → "),
      why: "Cross-host redirects are common (www, CDN) but they are where cookies and HSTS get dropped.",
      fix: "Confirm each host sets its own HSTS and does not set cookies on the HTTP hop.",
      reference: HSTS_REF,
      category: "transport",
    });
  }
  const protocol = finalHop.tls?.protocol ?? null;
  if (protocol && protocol !== "TLSv1.2" && protocol !== "TLSv1.3") {
    findings.push({
      id: "transport-tls-old",
      title: "TLS protocol is older than 1.2",
      severity: "high",
      scoreDelta: -15,
      kind: "penalty",
      evidence: `${protocol} (best effort)`,
      why: "TLS 1.0 and 1.1 are obsolete and no longer considered safe.",
      fix: "Disable TLS below 1.2 on the server or edge.",
      reference: "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
      category: "transport",
    });
  }
  return findings;
}

const OK_REFERRERS = new Set([
  "no-referrer",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
  "origin",
  "origin-when-cross-origin",
]);

function splitPermissions(value: string): string[] {
  const parts: string[] = [];
  let current = "";
  let depth = 0;
  for (const ch of value) {
    if (ch === "(") depth += 1;
    if (ch === ")" && depth > 0) depth -= 1;
    if (ch === "," && depth === 0) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts;
}

function featureLocked(value: string, feature: string): boolean {
  for (const part of splitPermissions(value)) {
    const [name, allow] = part.split("=");
    if ((name ?? "").trim().toLowerCase() !== feature) continue;
    const list = (allow ?? "").trim();
    return list === "()" || list === "";
  }
  return false;
}

function coreFindings(hop: Hop): Finding[] {
  const findings: Finding[] = [];
  const index = headerIndex(hop.headers);
  const nosniff = (index.get("x-content-type-options") ?? "").trim().toLowerCase();
  if (nosniff === "nosniff") {
    findings.push({
      id: "nosniff-ok",
      title: "X-Content-Type-Options is nosniff",
      severity: "pass",
      scoreDelta: 0,
      kind: "note",
      evidence: "nosniff",
      why: "The browser will not MIME-sniff a response into a different type.",
      fix: "Keep the value exactly nosniff.",
      reference: NOSNIFF_REF,
      category: "core",
    });
  } else {
    findings.push({
      id: "nosniff-missing",
      title: "X-Content-Type-Options is missing",
      severity: "medium",
      scoreDelta: -5,
      kind: "penalty",
      evidence: nosniff || "(not set)",
      why: "Without nosniff, some browsers may treat a user-controlled file as HTML or script.",
      fix: "Set X-Content-Type-Options: nosniff.",
      reference: NOSNIFF_REF,
      category: "core",
    });
  }

  const referrer = (index.get("referrer-policy") ?? "").trim().toLowerCase();
  if (!referrer || referrer === "unsafe-url" || referrer === "no-referrer-when-downgrade") {
    findings.push({
      id: "referrer-weak",
      title: referrer ? "Referrer-Policy leaks more than it should" : "Referrer-Policy is missing",
      severity: "medium",
      scoreDelta: -5,
      kind: "penalty",
      evidence: referrer || "(not set)",
      why: "unsafe-url and no-referrer-when-downgrade can send full URLs, including path and query, to other sites.",
      fix: "Set Referrer-Policy: strict-origin-when-cross-origin.",
      reference: REFERRER_REF,
      category: "core",
    });
  } else if (OK_REFERRERS.has(referrer)) {
    findings.push({
      id: "referrer-ok",
      title: "Referrer-Policy is a safe value",
      severity: "pass",
      scoreDelta: 0,
      kind: "note",
      evidence: referrer,
      why: "This value avoids sending the full URL to cross-site requests in the common cases.",
      fix: "strict-origin-when-cross-origin is a solid default.",
      reference: REFERRER_REF,
      category: "core",
    });
  }

  const permissions = index.get("permissions-policy");
  const featurePolicy = index.get("feature-policy");
  if (featurePolicy) {
    findings.push({
      id: "feature-policy",
      title: "Feature-Policy is deprecated",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: featurePolicy,
      why: "Feature-Policy was replaced by Permissions-Policy. Browsers are moving off the old name.",
      fix: "Send Permissions-Policy instead.",
      reference: PP_REF,
      category: "core",
    });
  }
  if (
    permissions &&
    ["camera", "microphone", "geolocation"].every((name) => featureLocked(permissions, name))
  ) {
    findings.push({
      id: "permissions-bonus",
      title: "Camera, microphone, and geolocation are locked",
      severity: "pass",
      scoreDelta: 5,
      kind: "bonus",
      evidence: permissions,
      why: "An empty allow-list stops embedded frames from requesting those sensors.",
      fix: "Keep the empty lists unless a page truly needs the feature.",
      reference: PP_REF,
      category: "core",
    });
  } else {
    findings.push({
      id: "permissions-open",
      title: "Permissions-Policy does not lock camera, microphone, and geolocation",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: permissions || "(not set)",
      why: "Those three sensors are the usual ones to deny by default on sites that do not need them.",
      fix: "Set camera=(), microphone=(), and geolocation=().",
      reference: PP_REF,
      category: "core",
    });
  }

  const path = pathOf(hop.url).toLowerCase();
  const sensitive =
    index.has("set-cookie") || /login|account|admin|api|session|auth|checkout/.test(path);
  if (sensitive) {
    const cache = (index.get("cache-control") ?? "").toLowerCase();
    const stored = cache.includes("no-store") || cache.includes("private");
    if (!stored) {
      findings.push({
        id: "cache-sensitive",
        title: "Sensitive response may be cached",
        severity: "medium",
        scoreDelta: -10,
        kind: "penalty",
        evidence:
          index.get("cache-control") ||
          index.get("pragma") ||
          index.get("expires") ||
          "(no cache header)",
        why: "A shared cache can store a response that sets a cookie or sits on an account or API path.",
        fix: "Send Cache-Control: no-store on authenticated and cookie-setting responses.",
        reference: CACHE_REF,
        category: "core",
      });
    }
  }

  const xss = index.get("x-xss-protection");
  if (xss !== undefined) {
    const value = xss.trim().toLowerCase();
    if (value === "0") {
      findings.push({
        id: "xss-protection-off",
        title: "X-XSS-Protection is disabled",
        severity: "pass",
        scoreDelta: 0,
        kind: "note",
        evidence: xss,
        why: "The legacy XSS auditor is retired. 0 tells old browsers not to apply it.",
        fix: "Leaving the header off is also fine. Do not set 1; mode=block.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection",
        category: "core",
      });
    } else {
      findings.push({
        id: "xss-protection-on",
        title: "X-XSS-Protection should be 0 or absent",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: xss,
        why: "The auditor is deprecated and 1; mode=block has caused filter bugs. It is not a substitute for CSP.",
        fix: "Remove the header or set it to 0.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection",
        category: "core",
      });
    }
  }

  if (index.has("public-key-pins")) {
    findings.push({
      id: "hpkp",
      title: "Public-Key-Pins is obsolete",
      severity: "medium",
      scoreDelta: -5,
      kind: "penalty",
      evidence: index.get("public-key-pins") ?? "",
      why: "HPKP was removed from browsers. A bad pin can lock users out, and it no longer helps.",
      fix: "Remove Public-Key-Pins.",
      reference: OWASP,
      category: "core",
    });
  }
  if (index.has("expect-ct")) {
    findings.push({
      id: "expect-ct",
      title: "Expect-CT is obsolete",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: index.get("expect-ct") ?? "",
      why: "Certificate Transparency is enforced by browsers now. Expect-CT does not add a control.",
      fix: "Remove Expect-CT.",
      reference: OWASP,
      category: "core",
    });
  }
  return findings;
}

function isolationFindings(hop: Hop): Finding[] {
  const index = headerIndex(hop.headers);
  const findings: Finding[] = [];
  const coop = (index.get("cross-origin-opener-policy") ?? "").trim().toLowerCase();
  const coep = (index.get("cross-origin-embedder-policy") ?? "").trim().toLowerCase();
  const corp = (index.get("cross-origin-resource-policy") ?? "").trim().toLowerCase();
  if (!coop && !coep && !corp) {
    findings.push({
      id: "isolation-missing",
      title: "Cross-origin isolation headers are not set",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: "(not set)",
      why: "COOP, COEP, and CORP separate your browsing context from other sites. They are a bonus, not a baseline.",
      fix: "If the page can opt in, use COOP same-origin, COEP require-corp, and CORP same-origin.",
      reference: COOP_REF,
      category: "isolation",
    });
    return findings;
  }
  if (coop === "same-origin") {
    findings.push({
      id: "coop-bonus",
      title: "COOP is same-origin",
      severity: "pass",
      scoreDelta: 5,
      kind: "bonus",
      evidence: coop,
      why: "same-origin stops other sites from holding a reference to this window.",
      fix: "Keep it if you do not need cross-origin popups.",
      reference: COOP_REF,
      category: "isolation",
    });
  } else if (coop) {
    findings.push({
      id: "coop-weak",
      title: "COOP is not same-origin",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: coop,
      why: "same-origin-allow-popups is a compromise. unsafe-none does not isolate the window.",
      fix: "Use same-origin when popups are not required.",
      reference: COOP_REF,
      category: "isolation",
    });
  }
  if (coep === "require-corp") {
    findings.push({
      id: "coep-bonus",
      title: "COEP is require-corp",
      severity: "pass",
      scoreDelta: 5,
      kind: "bonus",
      evidence: coep,
      why: "require-corp plus COOP same-origin is what unlocks cross-origin isolation.",
      fix: "Make sure every cross-origin asset sends CORP or CORS.",
      reference: COEP_REF,
      category: "isolation",
    });
  } else if (coep) {
    findings.push({
      id: "coep-other",
      title: "COEP is set",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: coep,
      why: "credentialless is a milder opt-in. require-corp is the stricter choice.",
      fix: "Use require-corp if every embedded resource can opt in.",
      reference: COEP_REF,
      category: "isolation",
    });
  }
  if (corp === "same-origin" || corp === "same-site") {
    findings.push({
      id: "corp-bonus",
      title: "CORP restricts who can embed this response",
      severity: "pass",
      scoreDelta: 5,
      kind: "bonus",
      evidence: corp,
      why: "same-origin or same-site stops other sites from loading this response into their page.",
      fix: "Use cross-origin only for assets you intend to share.",
      reference: CORP_REF,
      category: "isolation",
    });
  } else if (corp) {
    findings.push({
      id: "corp-open",
      title: "CORP allows cross-origin loads",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: corp,
      why: "cross-origin is explicit and fine for public assets. It is not an isolation bonus.",
      fix: "Prefer same-origin on documents and APIs.",
      reference: CORP_REF,
      category: "isolation",
    });
  }
  return findings;
}

const BENIGN_SERVER =
  /^(cloudflare|vercel|nginx|apache|iis|gws|caddy|akamaighost|cloudflare-nginx)$/i;

function disclosureFindings(hop: Hop): Finding[] {
  const index = headerIndex(hop.headers);
  const findings: Finding[] = [];
  const server = index.get("server");
  if (server) {
    if (BENIGN_SERVER.test(server.trim()) && !/\d/.test(server)) {
      findings.push({
        id: "server-benign",
        title: "Server token has no version",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: server,
        why: "A bare edge name such as cloudflare or vercel is not treated as a version leak.",
        fix: "Leave it, or strip it if your platform allows.",
        reference: OWASP,
        category: "disclosure",
      });
    } else if (/\d/.test(server)) {
      findings.push({
        id: "server-version",
        title: "Server header exposes a version",
        severity: "low",
        scoreDelta: -5,
        kind: "penalty",
        evidence: server,
        why: "Version numbers help an attacker match a known bug to this host.",
        fix: "Strip the version, or remove the Server header where the platform allows it.",
        reference: OWASP,
        category: "disclosure",
      });
    } else {
      findings.push({
        id: "server-token",
        title: "Server header names the software",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: server,
        why: "A product name without a version is a mild fingerprint.",
        fix: "Remove it if you can do so without breaking the platform.",
        reference: OWASP,
        category: "disclosure",
      });
    }
  }
  const leaks: [string, string][] = [
    ["x-powered-by", "X-Powered-By"],
    ["x-aspnet-version", "X-AspNet-Version"],
    ["x-aspnetmvc-version", "X-AspNetMvc-Version"],
    ["x-generator", "X-Generator"],
    ["x-runtime", "X-Runtime"],
  ];
  for (const [id, label] of leaks) {
    const value = index.get(id);
    if (!value) continue;
    findings.push({
      id: `leak-${id}`,
      title: `${label} leaks implementation detail`,
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: value,
      why: "Framework banners tell an attacker which stack, and sometimes which version, is running.",
      fix: `Remove ${label}.`,
      reference: OWASP,
      category: "disclosure",
    });
  }
  for (const header of hop.headers) {
    if (!header.name.toLowerCase().startsWith("x-drupal")) continue;
    findings.push({
      id: "leak-drupal",
      title: "Drupal version headers are present",
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: `${header.name}: ${header.value}`,
      why: "X-Drupal-* headers advertise the CMS and its version.",
      fix: "Disable those response headers in the CMS.",
      reference: OWASP,
      category: "disclosure",
    });
    break;
  }
  const backend = index.get("x-backend-server");
  if (backend) {
    findings.push({
      id: "leak-backend",
      title: "Backend server name is exposed",
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: backend,
      why: "Internal hostnames in X-Backend-Server map the network behind the edge.",
      fix: "Strip X-Backend-Server at the proxy.",
      reference: OWASP,
      category: "disclosure",
    });
  }
  const via = index.get("via");
  if (via) {
    findings.push({
      id: "leak-via",
      title: "Via identifies a proxy",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: via,
      why: "Via is a standard proxy hop marker. It is noted, not heavily penalized.",
      fix: "Remove it only if your proxy configuration allows.",
      reference: OWASP,
      category: "disclosure",
    });
  }
  return findings;
}

export function collectFindings(hops: Hop[]): Finding[] {
  const finalHop = hops[hops.length - 1];
  if (!finalHop) return [];
  const csp = cspFindings(finalHop);
  return [
    ...transportFindings(hops),
    ...hstsFindings(hops),
    ...csp.findings,
    ...coreFindings(finalHop),
    ...isolationFindings(finalHop),
    ...corsFindings(finalHop),
    ...cookieFindings(hops),
    ...disclosureFindings(finalHop),
  ];
}

export function scoreHops(
  hops: Hop[],
  meta?: { mode?: AnalysisMode; label?: string; partial?: boolean },
): Analysis {
  const finalHop = hops[hops.length - 1];
  const findings = collectFindings(hops);
  const scored = scoreFindings(findings);
  const csp = finalHop ? cspFindings(finalHop).view : null;
  return {
    rubricVersion: RUBRIC_VERSION,
    mode: meta?.mode ?? "paste",
    label: meta?.label ?? finalHop?.url ?? "Scan",
    finalUrl: finalHop?.url ?? "",
    hops,
    findings,
    score: scored.score,
    penaltyScore: scored.penaltyScore,
    grade: gradeFor(scored.score),
    bonusesApplied: scored.bonusesApplied,
    categories: categoryScores(findings),
    topFixes: [],
    cookies: cookiesFromHops(hops),
    csp,
    partial: meta?.partial ?? false,
    limitations: LIMITATIONS,
  };
}

export const CHECK_DOCS: { title: string; body: string }[] = [
  {
    title: "Baseline",
    body: "Every scan starts at 100. Penalties apply first. Bonuses apply only when the post-penalty score is still 90 or higher. The result is clamped between 0 and 145.",
  },
  {
    title: "Strict-Transport-Security",
    body: "On HTTPS, max-age under six months is a penalty, max-age of 0 fails, and a missing header fails. includeSubDomains and a one-year max-age earn a bonus. Preload is a bonus and a commitment. HSTS sent over plain HTTP is ignored.",
  },
  {
    title: "Content-Security-Policy",
    body: "Missing CSP is a heavy penalty. The parser walks each directive, keeps the first duplicate, and intersects multiple CSP headers. 'unsafe-inline' in script-src is neutralized only when a nonce or hash is paired with 'strict-dynamic'. object-src, base-uri, and frame-ancestors are called out separately. style-src 'unsafe-inline' is a small penalty.",
  },
  {
    title: "Framing, nosniff, referrer, permissions",
    body: "frame-ancestors or X-Frame-Options DENY/SAMEORIGIN covers clickjacking. nosniff must be exact. Referrer-Policy fails on missing, unsafe-url, and no-referrer-when-downgrade. Locking camera, microphone, and geolocation is a bonus.",
  },
  {
    title: "Cross-origin isolation",
    body: "COOP same-origin, COEP require-corp, and CORP same-origin or same-site are bonuses. They are not required for a passing grade.",
  },
  {
    title: "CORS and cookies",
    body: "Access-Control-Allow-Origin * with Allow-Credentials true is critical. A reflected origin plus credentials is a warning. Cookies are parsed for Secure, HttpOnly, SameSite, Domain, Path, and the __Host-/__Secure- prefixes. Session-like names are held to a stricter bar. A cookie set on HTTP without Secure is a high finding.",
  },
  {
    title: "Disclosure and deprecated headers",
    body: "Versioned Server, X-Powered-By, and ASP.NET version headers are penalties. A bare cloudflare or vercel token is informational. X-XSS-Protection should be 0 or absent. Public-Key-Pins and Expect-CT are obsolete.",
  },
  {
    title: "Redirects",
    body: "An HTTP first hop should 301 or 308 straight to HTTPS. An HTTPS to HTTP downgrade is critical. Cross-host hops are noted. TLS below 1.2 is a high finding when the socket reports it. TLS details are best effort.",
  },
];
