import type { Analysis, AnalysisMode, Hop, RawHeader, TopFix } from "@/lib/hl-types";
import { GRADE_BANDS, scoreHops } from "@/lib/rubric";

export const STRICT_CSP =
  "default-src 'none'; script-src 'nonce-headlatch' 'strict-dynamic'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests";

export const STRONG_HSTS = "max-age=63072000; includeSubDomains; preload";

const PERMISSIONS = "camera=(), microphone=(), geolocation=()";

export type FixOption = {
  id: string;
  title: string;
  detail: string;
};

const CATALOG: FixOption[] = [
  {
    id: "hsts",
    title: "Send a strong HSTS policy",
    detail: "Two-year max-age, includeSubDomains, and preload.",
  },
  {
    id: "csp",
    title: "Enforce a strict Content-Security-Policy",
    detail: "Nonce plus strict-dynamic. Test it as Report-Only first.",
  },
  { id: "nosniff", title: "Add X-Content-Type-Options: nosniff", detail: "Stops MIME sniffing." },
  {
    id: "referrer",
    title: "Set a strict Referrer-Policy",
    detail: "strict-origin-when-cross-origin.",
  },
  {
    id: "framing",
    title: "Deny framing",
    detail: "X-Frame-Options DENY and frame-ancestors when CSP exists.",
  },
  {
    id: "permissions",
    title: "Lock camera, microphone, and geolocation",
    detail: "Empty Permissions-Policy allow-lists.",
  },
  { id: "isolation", title: "Turn on cross-origin isolation", detail: "COOP, COEP, and CORP." },
  {
    id: "cors",
    title: "Remove permissive CORS",
    detail: "Drops wildcard or credentialed CORS headers.",
  },
  {
    id: "cookies",
    title: "Harden Set-Cookie flags",
    detail: "Adds Secure, HttpOnly, and a SameSite value.",
  },
  {
    id: "disclosure",
    title: "Remove fingerprint headers",
    detail: "Drops version banners the platform lets you unset.",
  },
  { id: "cache", title: "Mark sensitive responses no-store", detail: "Cache-Control: no-store." },
  { id: "xss", title: "Retire X-XSS-Protection", detail: "Removes the legacy auditor header." },
];

function idsOf(analysis: Analysis): Set<string> {
  return new Set(analysis.findings.map((finding) => finding.id));
}

export function applicableFixes(analysis: Analysis): FixOption[] {
  const ids = idsOf(analysis);
  const want = new Set<string>();
  if (
    ["hsts-missing", "hsts-short", "hsts-zero", "hsts-invalid", "hsts-no-subdomains"].some((id) =>
      ids.has(id),
    )
  ) {
    want.add("hsts");
  }
  if (
    [
      "csp-missing",
      "csp-unsafe-inline-script",
      "csp-no-script-control",
      "csp-wildcard-script",
      "csp-object-src",
      "csp-base-uri",
      "csp-frame-ancestors",
      "csp-unsafe-eval",
      "csp-bad-scheme-script",
      "csp-style-unsafe-inline",
      "csp-wildcard-object",
    ].some((id) => ids.has(id))
  ) {
    want.add("csp");
  }
  if (ids.has("nosniff-missing")) want.add("nosniff");
  if (ids.has("referrer-weak")) want.add("referrer");
  if (ids.has("csp-frame-ancestors")) want.add("framing");
  if (ids.has("permissions-open")) want.add("permissions");
  if (ids.has("isolation-missing") || ids.has("coop-weak")) want.add("isolation");
  if (
    [
      "cors-wildcard-credentials",
      "cors-wildcard",
      "cors-null",
      "cors-reflected-credentials",
      "cors-methods",
    ].some((id) => ids.has(id))
  ) {
    want.add("cors");
  }
  if (
    [
      "cookie-http-insecure",
      "cookie-session-insecure",
      "cookie-session-no-httponly",
      "cookie-samesite-none",
      "cookie-prefix",
      "cookie-broad-domain",
    ].some((id) => ids.has(id))
  ) {
    want.add("cookies");
  }
  if ([...ids].some((id) => id.startsWith("leak-") || id === "server-version" || id === "hpkp")) {
    want.add("disclosure");
  }
  if (ids.has("cache-sensitive")) want.add("cache");
  if (ids.has("xss-protection-on")) want.add("xss");
  return CATALOG.filter((item) => want.has(item.id));
}

function without(headers: RawHeader[], names: string[]): RawHeader[] {
  const drop = new Set(names.map((name) => name.toLowerCase()));
  return headers.filter((header) => !drop.has(header.name.toLowerCase()));
}

function upsert(headers: RawHeader[], name: string, value: string): RawHeader[] {
  return [...without(headers, [name]), { name, value }];
}

function hardenCookie(raw: string): string {
  const parts = raw
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean);
  const first = parts[0] ?? "session=1";
  const eq = first.indexOf("=");
  const name = eq === -1 ? first : first.slice(0, eq).trim();
  const value = eq === -1 ? "" : first.slice(eq + 1).trim();
  const attrs = new Map<string, string | true>();
  for (const part of parts.slice(1)) {
    const at = part.indexOf("=");
    if (at === -1) attrs.set(part.toLowerCase(), true);
    else attrs.set(part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim());
  }
  const sameRaw =
    typeof attrs.get("samesite") === "string" ? String(attrs.get("samesite")).toLowerCase() : "";
  const sameSite = sameRaw === "none" ? "None" : sameRaw === "strict" ? "Strict" : "Lax";
  const bits = [`${name}=${value}`, "Secure", "HttpOnly", `SameSite=${sameSite}`];
  if (name.startsWith("__Host-")) bits.push("Path=/");
  else if (typeof attrs.get("path") === "string") bits.push(`Path=${String(attrs.get("path"))}`);
  if (!name.startsWith("__Host-") && typeof attrs.get("domain") === "string") {
    const domain = String(attrs.get("domain"));
    if (!domain.startsWith(".") && domain.includes(".")) bits.push(`Domain=${domain}`);
  }
  return bits.join("; ");
}

function mergeFrameAncestors(csp: string): string {
  if (/frame-ancestors/i.test(csp)) {
    return csp.replace(/frame-ancestors[^;]*/i, "frame-ancestors 'none'");
  }
  const trimmed = csp.trim().replace(/;$/, "");
  return `${trimmed}; frame-ancestors 'none'`;
}

export function applyFixIds(hops: Hop[], fixIds: string[]): Hop[] {
  const selected = new Set(fixIds);
  return hops.map((hop, index) => {
    const isFinal = index === hops.length - 1;
    let headers = hop.headers.map((header) => ({ ...header }));
    if (selected.has("cookies")) {
      headers = headers.map((header) =>
        header.name.toLowerCase() === "set-cookie"
          ? { ...header, value: hardenCookie(header.value) }
          : header,
      );
    }
    if (!isFinal) return { ...hop, headers };
    if (selected.has("hsts") && hop.secure)
      headers = upsert(headers, "Strict-Transport-Security", STRONG_HSTS);
    if (selected.has("csp")) headers = upsert(headers, "Content-Security-Policy", STRICT_CSP);
    if (selected.has("nosniff")) headers = upsert(headers, "X-Content-Type-Options", "nosniff");
    if (selected.has("referrer")) {
      headers = upsert(headers, "Referrer-Policy", "strict-origin-when-cross-origin");
    }
    if (selected.has("framing")) {
      headers = upsert(headers, "X-Frame-Options", "DENY");
      const current = headers.find(
        (header) => header.name.toLowerCase() === "content-security-policy",
      );
      if (current) current.value = mergeFrameAncestors(current.value);
    }
    if (selected.has("permissions")) headers = upsert(headers, "Permissions-Policy", PERMISSIONS);
    if (selected.has("isolation")) {
      headers = upsert(headers, "Cross-Origin-Opener-Policy", "same-origin");
      headers = upsert(headers, "Cross-Origin-Embedder-Policy", "require-corp");
      headers = upsert(headers, "Cross-Origin-Resource-Policy", "same-origin");
    }
    if (selected.has("cors")) {
      headers = without(headers, [
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
      ]);
    }
    if (selected.has("disclosure")) {
      headers = without(headers, [
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
        "x-runtime",
        "x-backend-server",
        "public-key-pins",
      ]);
      headers = headers.filter((header) => !header.name.toLowerCase().startsWith("x-drupal"));
      headers = headers.map((header) => {
        if (header.name.toLowerCase() !== "server") return header;
        if (!/\d/.test(header.value)) return header;
        return { ...header, value: header.value.split("/")[0]?.trim() || "server" };
      });
      headers = headers.filter(
        (header) => !(header.name.toLowerCase() === "server" && /\d/.test(header.value)),
      );
    }
    if (selected.has("cache")) headers = upsert(headers, "Cache-Control", "no-store");
    if (selected.has("xss")) headers = without(headers, ["x-xss-protection"]);
    return { ...hop, headers };
  });
}

function rankFixes(
  hops: Hop[],
  meta?: { mode?: AnalysisMode; label?: string; partial?: boolean },
): TopFix[] {
  const base = scoreHops(hops, meta);
  const options = applicableFixes(base);
  const ranked = options.map((option) => {
    const next = scoreHops(applyFixIds(hops, [option.id]), meta);
    return {
      id: option.id,
      title: option.title,
      projectedScore: next.score,
      projectedGrade: next.grade,
      delta: next.score - base.score,
    };
  });
  return ranked
    .filter((item) => item.delta > 0)
    .sort((a, b) => b.delta - a.delta || a.title.localeCompare(b.title))
    .slice(0, 3);
}

type GradeMove = { titles: string[]; delta: number; grade: string };

/** Plain-language line for the grade card. Never pretends a fix changes the letter when it does not. */
export function topFixSummary(analysis: Analysis): string {
  const meta = { mode: analysis.mode, label: analysis.label, partial: analysis.partial };
  const singles = applicableFixes(analysis)
    .map((option) => {
      const next = scoreHops(applyFixIds(analysis.hops, [option.id]), meta);
      return {
        id: option.id,
        title: option.title,
        delta: next.score - analysis.score,
        grade: next.grade,
      };
    })
    .filter((item) => item.delta > 0)
    .sort((a, b) => b.delta - a.delta || a.title.localeCompare(b.title));

  if (analysis.grade === "A+") {
    return singles[0]
      ? `Already at the top grade; optional: ${singles[0].title}.`
      : "Already at the top grade.";
  }

  const rank = new Map(GRADE_BANDS.map((band, index) => [band.grade, index]));
  const baseRank = rank.get(analysis.grade) ?? GRADE_BANDS.length;
  const improves = (grade: string) => (rank.get(grade) ?? GRADE_BANDS.length) < baseRank;
  const single = singles.find((item) => improves(item.grade));
  if (single) return `Top fix: ${single.title} (+${single.delta} → ${single.grade}).`;

  let best: { move: GradeMove | null } = { move: null };
  const maxSize = Math.min(singles.length, 6);
  for (let size = 2; size <= maxSize; size += 1) {
    const chosen: number[] = [];
    const visit = (start: number): void => {
      if (chosen.length === size) {
        const picked = chosen.map((index) => singles[index]!);
        const next = scoreHops(
          applyFixIds(
            analysis.hops,
            picked.map((item) => item.id),
          ),
          meta,
        );
        if (!improves(next.grade)) return;
        const move: GradeMove = {
          titles: picked.map((item) => item.title),
          delta: next.score - analysis.score,
          grade: next.grade,
        };
        const current = best.move;
        if (
          !current ||
          move.delta > current.delta ||
          (move.delta === current.delta &&
            move.titles.join().localeCompare(current.titles.join()) < 0)
        ) {
          best = { move };
        }
        return;
      }
      for (let index = start; index < singles.length; index += 1) {
        chosen.push(index);
        visit(index + 1);
        chosen.pop();
      }
    };
    visit(0);
    if (best.move) break;
  }

  if (best.move) {
    return `Next grade: ${best.move.titles.join(" + ")} (+${best.move.delta} → ${best.move.grade}).`;
  }
  if (singles[0]) return `Top fix: ${singles[0].title} (+${singles[0].delta} points).`;
  return "No single fix raises the score further.";
}

export function buildAnalysis(
  hops: Hop[],
  meta?: { mode?: AnalysisMode; label?: string; partial?: boolean },
): Analysis {
  const base = scoreHops(hops, meta);
  return { ...base, topFixes: rankFixes(hops, meta) };
}

export function projectFixes(
  hops: Hop[],
  fixIds: string[],
  meta?: { mode?: AnalysisMode; label?: string; partial?: boolean },
): Analysis {
  const next = scoreHops(applyFixIds(hops, fixIds), meta);
  return { ...next, topFixes: [] };
}

export type Recommended = {
  set: { key: string; value: string }[];
  remove: string[];
};

export function recommendedHeaders(analysis: Analysis): Recommended {
  const ids = idsOf(analysis);
  const finalHop = analysis.hops[analysis.hops.length - 1];
  const set: { key: string; value: string }[] = [];
  const remove: string[] = [];
  if (
    finalHop?.secure &&
    ["hsts-missing", "hsts-short", "hsts-zero", "hsts-invalid", "hsts-no-subdomains"].some((id) =>
      ids.has(id),
    )
  ) {
    set.push({ key: "Strict-Transport-Security", value: STRONG_HSTS });
  }
  if (applicableFixes(analysis).some((item) => item.id === "csp")) {
    set.push({ key: "Content-Security-Policy", value: STRICT_CSP });
  }
  if (ids.has("nosniff-missing")) set.push({ key: "X-Content-Type-Options", value: "nosniff" });
  if (ids.has("referrer-weak")) {
    set.push({ key: "Referrer-Policy", value: "strict-origin-when-cross-origin" });
  }
  if (ids.has("csp-frame-ancestors")) set.push({ key: "X-Frame-Options", value: "DENY" });
  if (ids.has("permissions-open")) set.push({ key: "Permissions-Policy", value: PERMISSIONS });
  if (ids.has("isolation-missing")) {
    set.push({ key: "Cross-Origin-Opener-Policy", value: "same-origin" });
    set.push({ key: "Cross-Origin-Embedder-Policy", value: "require-corp" });
    set.push({ key: "Cross-Origin-Resource-Policy", value: "same-origin" });
  }
  if (ids.has("cache-sensitive")) set.push({ key: "Cache-Control", value: "no-store" });
  if ([...ids].some((id) => id.startsWith("leak-") || id === "server-version")) {
    remove.push(
      "X-Powered-By",
      "X-AspNet-Version",
      "X-AspNetMvc-Version",
      "X-Generator",
      "X-Runtime",
      "Server",
    );
  }
  return { set, remove };
}

function headerLines(items: { key: string; value: string }[]): string {
  return items.map((item) => `${item.key}: ${item.value}`).join("\n");
}

export type PlatformId = "nginx" | "apache" | "vercel" | "worker" | "next" | "express";

export type PlatformFix = {
  id: PlatformId;
  label: string;
  filename: string;
  code: string;
  note: string;
};

export function generateFixes(analysis: Analysis): PlatformFix[] {
  const { set, remove } = recommendedHeaders(analysis);
  const nginx = [
    "# Generated by Headlatch. Test CSP with Content-Security-Policy-Report-Only before enforcing.",
    ...set.map((item) => `add_header ${item.key} "${item.value}" always;`),
    remove.length > 0 ? "server_tokens off;" : "",
    remove.length > 0 ? `more_clear_headers ${remove.join(" ")};` : "",
  ]
    .filter(Boolean)
    .join("\n");
  const apache = [
    "# Generated by Headlatch. Test CSP as Report-Only before enforcing.",
    "<IfModule mod_headers.c>",
    ...set.map((item) => `  Header always set ${item.key} "${item.value}"`),
    ...remove.map((name) => `  Header always unset ${name}`),
    "</IfModule>",
    remove.includes("Server") ? "ServerTokens Prod" : "",
  ]
    .filter(Boolean)
    .join("\n");
  const vercel = {
    headers: [
      {
        source: "/(.*)",
        headers: set.map((item) => ({ key: item.key, value: item.value })),
      },
    ],
  };
  const worker = [
    "export default {",
    "  async fetch(request) {",
    "    const response = await fetch(request);",
    "    const headers = new Headers(response.headers);",
    ...set.map(
      (item) => `    headers.set(${JSON.stringify(item.key)}, ${JSON.stringify(item.value)});`,
    ),
    ...remove.map((name) => `    headers.delete(${JSON.stringify(name)});`),
    "    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });",
    "  }",
    "};",
  ].join("\n");
  const next = [
    "/** @type {import('next').NextConfig} */",
    "const securityHeaders = " +
      JSON.stringify(
        set.map((item) => ({ key: item.key, value: item.value })),
        null,
        2,
      ) +
      ";",
    "const nextConfig = {",
    "  poweredByHeader: false,",
    "  async headers() {",
    "    return [{ source: '/:path*', headers: securityHeaders }];",
    "  },",
    "};",
    "module.exports = nextConfig;",
  ].join("\n");
  const express = expressSnippet(set, remove);
  const caveat =
    "Test Content-Security-Policy as Report-Only before enforcing it. A strict policy can block real scripts, styles, and images until you add the hosts your site uses.";
  return [
    {
      id: "nginx",
      label: "Nginx",
      filename: "snippet.conf",
      code: nginx || "# No header changes suggested.",
      note: `${caveat} more_clear_headers needs headers-more. server_tokens off hides the nginx version.`,
    },
    {
      id: "apache",
      label: "Apache",
      filename: ".htaccess",
      code: apache,
      note: `${caveat} Requires mod_headers. ServerTokens belongs in the server config, not always in .htaccess.`,
    },
    {
      id: "vercel",
      label: "Vercel",
      filename: "vercel.json",
      code: JSON.stringify(vercel, null, 2),
      note: `${caveat} Vercel does not let you unset the platform Server header. Leave X-Powered-By unset in your framework.`,
    },
    {
      id: "worker",
      label: "Workers",
      filename: "worker.js",
      code: worker,
      note: `${caveat} This clones the response and sets headers on the way out.`,
    },
    {
      id: "next",
      label: "Next.js",
      filename: "next.config.js",
      code: next,
      note: `${caveat} poweredByHeader: false removes X-Powered-By.`,
    },
    {
      id: "express",
      label: "Express",
      filename: "app.js",
      code: express,
      note: `${caveat} helmet options are explicit. app.disable('x-powered-by') removes the framework banner.`,
    },
  ];
}

function expressSnippet(set: { key: string; value: string }[], remove: string[]): string {
  const hsts = set.find((item) => item.key === "Strict-Transport-Security");
  const csp = set.find((item) => item.key === "Content-Security-Policy");
  const lines = [
    'import helmet from "helmet";',
    "",
    'app.disable("x-powered-by");',
    "app.use(helmet({",
    hsts
      ? "  strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true, preload: true },"
      : "  strictTransportSecurity: false,",
    csp
      ? "  contentSecurityPolicy: { useDefaults: false, directives: {"
      : "  contentSecurityPolicy: false,",
  ];
  if (csp) {
    lines.push(
      "    defaultSrc: [\"'none'\"],",
      "    scriptSrc: [\"'nonce-headlatch'\", \"'strict-dynamic'\"],",
      "    styleSrc: [\"'self'\"],",
      "    imgSrc: [\"'self'\"],",
      "    fontSrc: [\"'self'\"],",
      "    connectSrc: [\"'self'\"],",
      "    objectSrc: [\"'none'\"],",
      "    baseUri: [\"'none'\"],",
      "    frameAncestors: [\"'none'\"],",
      "    formAction: [\"'self'\"],",
      "    upgradeInsecureRequests: [],",
      "  } },",
    );
  }
  lines.push(
    set.some((item) => item.key === "X-Content-Type-Options")
      ? "  xContentTypeOptions: true,"
      : "  xContentTypeOptions: false,",
    set.some((item) => item.key === "Referrer-Policy")
      ? '  referrerPolicy: { policy: "strict-origin-when-cross-origin" },'
      : "  referrerPolicy: false,",
    set.some((item) => item.key === "X-Frame-Options")
      ? '  frameguard: { action: "deny" },'
      : "  frameguard: false,",
    "  xPoweredBy: false,",
    "  xssFilter: false,",
    "}));",
  );
  if (remove.length > 0) {
    lines.push("// Also remove: " + remove.join(", "));
  }
  return lines.join("\n");
}

export function fixesPreviewText(analysis: Analysis): string {
  const { set, remove } = recommendedHeaders(analysis);
  return [headerLines(set), remove.length ? `remove: ${remove.join(", ")}` : ""]
    .filter(Boolean)
    .join("\n");
}
