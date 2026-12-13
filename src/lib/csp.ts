import type { CspDirectiveView, CspSourceBadge, CspView, Finding, Hop } from "@/lib/hl-types";
import { headerIndex } from "@/lib/headers-parse";

const CSP_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy";

const KNOWN = new Set([
  "default-src",
  "script-src",
  "script-src-elem",
  "script-src-attr",
  "style-src",
  "style-src-elem",
  "style-src-attr",
  "img-src",
  "font-src",
  "connect-src",
  "media-src",
  "object-src",
  "prefetch-src",
  "child-src",
  "frame-src",
  "worker-src",
  "frame-ancestors",
  "form-action",
  "base-uri",
  "manifest-src",
  "navigate-to",
  "report-uri",
  "report-to",
  "sandbox",
  "upgrade-insecure-requests",
  "require-trusted-types-for",
  "trusted-types",
  "plugin-types",
  "block-all-mixed-content",
  "webrtc",
]);

const FETCH_FALLBACK = new Set([
  "script-src",
  "style-src",
  "img-src",
  "font-src",
  "connect-src",
  "media-src",
  "object-src",
  "child-src",
  "frame-src",
  "worker-src",
  "manifest-src",
  "prefetch-src",
]);

const JSONP_HOSTS = [
  "ajax.googleapis.com",
  "www.google.com",
  "google.com",
  "accounts.google.com",
  "www.gstatic.com",
  "cdnjs.cloudflare.com",
  "cdn.jsdelivr.net",
];

export type ParsedPolicy = {
  directives: Map<string, string[]>;
  duplicates: string[];
  unknown: string[];
  raw: string;
};

export function tokenize(segment: string): string[] {
  const out: string[] = [];
  let index = 0;
  while (index < segment.length) {
    const ch = segment[index];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      index += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let end = index + 1;
      while (end < segment.length && segment[end] !== quote) end += 1;
      out.push(segment.slice(index, Math.min(end + 1, segment.length)));
      index = end + 1;
      continue;
    }
    let end = index;
    while (end < segment.length && !/\s/.test(segment[end] ?? "")) end += 1;
    out.push(segment.slice(index, end));
    index = end;
  }
  return out;
}

export function parsePolicy(raw: string): ParsedPolicy {
  const directives = new Map<string, string[]>();
  const duplicates: string[] = [];
  const unknown: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  const parts: string[] = [];
  for (const ch of raw) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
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
  for (const part of parts) {
    const tokens = tokenize(part.trim());
    const name = tokens[0]?.toLowerCase();
    if (!name) continue;
    if (!KNOWN.has(name)) unknown.push(name);
    if (directives.has(name)) {
      duplicates.push(name);
      continue;
    }
    directives.set(name, tokens.slice(1));
  }
  return { directives, duplicates, unknown, raw };
}

function intersectSources(left: string[], right: string[]): string[] {
  const leftStar = left.some((token) => token === "*");
  const rightStar = right.some((token) => token === "*");
  if (leftStar && rightStar) return ["*"];
  if (leftStar) return right;
  if (rightStar) return left;
  const rightSet = new Set(right.map((token) => token.toLowerCase()));
  return left.filter((token) => rightSet.has(token.toLowerCase()));
}

export type EffectiveCsp = {
  policies: ParsedPolicy[];
  reportOnly: string[];
  sources: (directive: string) => string[] | null;
  duplicates: string[];
  unknown: string[];
};

export function effectiveCsp(enforced: string[], reportOnly: string[]): EffectiveCsp {
  const policies = enforced.map((raw) => parsePolicy(raw));
  const duplicates = policies.flatMap((policy) => policy.duplicates);
  const unknown = policies.flatMap((policy) => policy.unknown);
  const sources = (directive: string): string[] | null => {
    if (policies.length === 0) return null;
    const lists: (string[] | null)[] = policies.map((policy) => {
      if (policy.directives.has(directive)) return policy.directives.get(directive) ?? [];
      if (FETCH_FALLBACK.has(directive) && policy.directives.has("default-src")) {
        return policy.directives.get("default-src") ?? [];
      }
      return null;
    });
    const constrained = lists.filter((list): list is string[] => list !== null);
    if (constrained.length === 0) return null;
    return constrained.reduce((acc, list) => intersectSources(acc, list));
  };
  return { policies, reportOnly, sources, duplicates, unknown };
}

function hasToken(sources: string[] | null, token: string): boolean {
  if (!sources) return false;
  const needle = token.toLowerCase();
  return sources.some((source) => source.toLowerCase() === needle);
}

function nonceOrHash(sources: string[] | null): boolean {
  if (!sources) return false;
  return sources.some((source) => /^'nonce-/i.test(source) || /^'sha(256|384|512)-/i.test(source));
}

function hostOfSource(source: string): string | null {
  const bare = source.replace(/^\*\./, "").split("/")[0] ?? source;
  if (bare.includes(":") && !bare.endsWith(":")) return null;
  if (bare.startsWith("'")) return null;
  if (bare.endsWith(":")) return null;
  return bare.toLowerCase();
}

function isBroadWildcard(source: string): boolean {
  if (source === "*") return true;
  if (!source.startsWith("*.")) return false;
  const rest = source.slice(2);
  return rest.length > 0 && !rest.includes(".");
}

function badScheme(source: string): boolean {
  const lower = source.toLowerCase();
  return lower === "data:" || lower === "blob:" || lower === "http:";
}

function badgeFor(directive: string, source: string, sources: string[]): CspSourceBadge {
  const lower = source.toLowerCase();
  if (lower === "'none'" || lower === "'self'" || lower === "'strict-dynamic'") return "ok";
  if (/^'nonce-/i.test(source) || /^'sha(256|384|512)-/i.test(source)) return "ok";
  if (lower === "'unsafe-inline'" && (directive === "script-src" || directive === "style-src")) {
    if (
      directive === "script-src" &&
      nonceOrHash(sources) &&
      hasToken(sources, "'strict-dynamic'")
    ) {
      return "warn";
    }
    return "bad";
  }
  if (lower === "'unsafe-eval'" || lower === "*") return "bad";
  if (badScheme(source) && (directive === "script-src" || directive === "object-src")) return "bad";
  if (isBroadWildcard(source)) return "bad";
  if (source.startsWith("*.")) return "warn";
  if (lower === "'wasm-unsafe-eval'") return "warn";
  return "neutral";
}

const VIEW_DIRECTIVES = [
  "default-src",
  "script-src",
  "style-src",
  "object-src",
  "base-uri",
  "frame-ancestors",
  "form-action",
  "img-src",
  "font-src",
  "connect-src",
  "upgrade-insecure-requests",
];

export function cspViewFromHeaders(enforced: string[], reportOnly: string[]): CspView | null {
  if (enforced.length === 0 && reportOnly.length === 0) return null;
  const effective = effectiveCsp(enforced, reportOnly);
  const directives: CspDirectiveView[] = [];
  for (const name of VIEW_DIRECTIVES) {
    const sources = effective.sources(name);
    if (!sources) continue;
    directives.push({
      name,
      sources: sources.map((value) => ({
        value,
        badge: badgeFor(name, value, sources),
      })),
      note: sources.length === 0 ? "No sources (nothing allowed)" : "",
    });
  }
  return {
    enforced,
    reportOnly,
    directives,
    duplicateDirectives: effective.duplicates,
    unknownDirectives: effective.unknown,
  };
}

function framingFrom(xfo: string, frameAncestors: string[] | null): Finding[] {
  const faSafe =
    frameAncestors !== null &&
    (hasToken(frameAncestors, "'none'") || hasToken(frameAncestors, "'self'")) &&
    !frameAncestors.some((source) => source === "*");
  if (faSafe) return [];
  if (xfo === "DENY" || xfo === "SAMEORIGIN") {
    return [
      finding({
        id: "csp-frame-ancestors",
        title: "frame-ancestors is missing",
        severity: "low",
        scoreDelta: -5,
        kind: "penalty",
        evidence: `X-Frame-Options: ${xfo}`,
        why: "X-Frame-Options still helps, but frame-ancestors is the CSP control and it covers more embedding cases.",
        fix: "Add frame-ancestors 'none' or 'self'.",
      }),
    ];
  }
  if (xfo.startsWith("ALLOW-FROM")) {
    return [
      finding({
        id: "csp-frame-ancestors",
        title: "Framing policy is obsolete",
        severity: "medium",
        scoreDelta: -10,
        kind: "penalty",
        evidence: `X-Frame-Options: ${xfo}`,
        why: "ALLOW-FROM is ignored by modern browsers, and frame-ancestors is not set.",
        fix: "Remove ALLOW-FROM and set frame-ancestors to the hosts that may embed you.",
      }),
    ];
  }
  return [
    finding({
      id: "csp-frame-ancestors",
      title: "No clickjacking protection",
      severity: "high",
      scoreDelta: -10,
      kind: "penalty",
      evidence: "(no frame-ancestors or X-Frame-Options)",
      why: "Any site can iframe this response and trick a user into clicking it.",
      fix: "Set frame-ancestors 'none' and X-Frame-Options: DENY.",
    }),
  ];
}

function framingFindings(hop: Hop): Finding[] {
  const xfo =
    (headerIndex(hop.headers).get("x-frame-options") ?? "").split(",")[0]?.trim().toUpperCase() ??
    "";
  return framingFrom(xfo, null);
}

function finding(
  partial: Omit<Finding, "reference" | "category"> & {
    reference?: string;
    category?: Finding["category"];
  },
): Finding {
  return {
    reference: partial.reference ?? CSP_REF,
    category: partial.category ?? "csp",
    ...partial,
  };
}

export function cspFindings(hop: Hop): { findings: Finding[]; view: CspView | null } {
  const index = headerIndex(hop.headers);
  const enforced = index.getAll("content-security-policy");
  const reportOnly = index.getAll("content-security-policy-report-only");
  const findings: Finding[] = [];
  const view = cspViewFromHeaders(enforced, reportOnly);
  if (reportOnly.length > 0) {
    findings.push(
      finding({
        id: "csp-report-only",
        title: "Content-Security-Policy-Report-Only is present",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: reportOnly.join(" || "),
        why: "Report-Only does not block anything. It is useful while testing, then it must be enforced.",
        fix: "Deploy the policy as Content-Security-Policy once reports look clean.",
      }),
    );
  }
  if (enforced.length === 0) {
    findings.push(
      finding({
        id: "csp-missing",
        title: "No enforcing Content-Security-Policy",
        severity: "high",
        scoreDelta: -25,
        kind: "penalty",
        evidence: "(not set)",
        why: "Without CSP, injected script runs with the page's full privileges.",
        fix: "Start with a strict policy in Report-Only, then enforce it.",
      }),
    );
    findings.push(...framingFindings(hop));
    return { findings, view };
  }

  const effective = effectiveCsp(enforced, reportOnly);
  if (effective.duplicates.length > 0) {
    findings.push(
      finding({
        id: "csp-duplicate",
        title: "Duplicate CSP directives (first one wins)",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: effective.duplicates.join(", "),
        why: "Browsers keep the first directive of a given name and ignore later copies in the same policy.",
        fix: "Keep a single directive and merge the sources you actually need.",
      }),
    );
  }
  if (effective.unknown.length > 0) {
    findings.push(
      finding({
        id: "csp-unknown",
        title: "Unknown CSP directive",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: effective.unknown.join(", "),
        why: "Unknown directives are ignored, so they do not add protection.",
        fix: "Remove typos or replace them with a current directive.",
      }),
    );
  }

  const script = effective.sources("script-src");
  const objectSrc = effective.sources("object-src");
  const baseUri = effective.sources("base-uri");
  const frameAncestors = effective.sources("frame-ancestors");
  const formAction = effective.sources("form-action");
  const style = effective.sources("style-src");

  if (script === null) {
    findings.push(
      finding({
        id: "csp-no-script-control",
        title: "CSP does not control scripts",
        severity: "high",
        scoreDelta: -20,
        kind: "penalty",
        evidence: enforced.join(" || "),
        why: "With neither default-src nor script-src, scripts are not restricted by this policy.",
        fix: "Set default-src or script-src. 'self' with a nonce and 'strict-dynamic' is a strong default.",
      }),
    );
  } else {
    const neutralized =
      hasToken(script, "'unsafe-inline'") &&
      nonceOrHash(script) &&
      hasToken(script, "'strict-dynamic'");
    if (hasToken(script, "'unsafe-inline'")) {
      if (neutralized) {
        findings.push(
          finding({
            id: "csp-unsafe-inline-neutralized",
            title: "script-src 'unsafe-inline' is neutralized",
            severity: "info",
            scoreDelta: 0,
            kind: "note",
            evidence: script.join(" "),
            why: "A nonce or hash together with 'strict-dynamic' makes CSP3 browsers ignore 'unsafe-inline'.",
            fix: "You can drop 'unsafe-inline' once old browsers are out of scope.",
          }),
        );
      } else {
        findings.push(
          finding({
            id: "csp-unsafe-inline-script",
            title: "script-src allows 'unsafe-inline'",
            severity: "high",
            scoreDelta: -20,
            kind: "penalty",
            evidence: script.join(" "),
            why: "Inline script is the usual XSS sink. 'unsafe-inline' lets injected markup run.",
            fix: "Use a nonce or hash with 'strict-dynamic' and remove 'unsafe-inline'.",
          }),
        );
      }
    }
    if (hasToken(script, "'unsafe-eval'")) {
      findings.push(
        finding({
          id: "csp-unsafe-eval",
          title: "script-src allows 'unsafe-eval'",
          severity: "medium",
          scoreDelta: -10,
          kind: "penalty",
          evidence: script.join(" "),
          why: "eval and similar APIs turn strings into code, which XSS payloads love.",
          fix: "Remove 'unsafe-eval'. If you only need WebAssembly, prefer 'wasm-unsafe-eval'.",
        }),
      );
    }
    if (hasToken(script, "'wasm-unsafe-eval'")) {
      findings.push(
        finding({
          id: "csp-wasm-eval",
          title: "script-src allows 'wasm-unsafe-eval'",
          severity: "info",
          scoreDelta: 0,
          kind: "note",
          evidence: script.join(" "),
          why: "This is narrower than 'unsafe-eval' and only covers WebAssembly compilation.",
          fix: "Keep it only if the page actually compiles WebAssembly.",
        }),
      );
    }
    const wild = script.filter((source) => source === "*" || isBroadWildcard(source));
    const schemes = script.filter((source) => badScheme(source));
    if (wild.length > 0) {
      findings.push(
        finding({
          id: "csp-wildcard-script",
          title: "script-src uses a broad wildcard",
          severity: "high",
          scoreDelta: -15,
          kind: "penalty",
          evidence: wild.join(" "),
          why: "A * or a wildcard over a public suffix lets an attacker-controlled host run as script.",
          fix: "List the specific hosts you trust instead of a wildcard.",
        }),
      );
    }
    if (schemes.length > 0) {
      findings.push(
        finding({
          id: "csp-bad-scheme-script",
          title: "script-src allows a risky scheme",
          severity: "high",
          scoreDelta: -10,
          kind: "penalty",
          evidence: schemes.join(" "),
          why: "data:, blob:, and http: sources can smuggle script or downgrade it to cleartext.",
          fix: "Drop data:, blob:, and http: from script-src.",
        }),
      );
    }
    const jsonp = script.filter((source) => {
      const host = hostOfSource(source.replace(/^\*\./, ""));
      if (!host) return false;
      return JSONP_HOSTS.some((item) => host === item || host.endsWith(`.${item}`));
    });
    if (jsonp.length > 0) {
      findings.push(
        finding({
          id: "csp-jsonp",
          title: "script-src includes a host that may be JSONP-bypassable",
          severity: "info",
          scoreDelta: 0,
          kind: "note",
          evidence: jsonp.join(" "),
          why: "Some CDNs and Google endpoints have historically hosted JSONP callbacks that bypass a host allow-list.",
          fix: "Avoid those hosts in script-src, or gate them behind a nonce and 'strict-dynamic'.",
        }),
      );
    }
  }

  if (objectSrc) {
    const wild = objectSrc.filter(
      (source) => source === "*" || isBroadWildcard(source) || badScheme(source),
    );
    const none = objectSrc.length === 1 && hasToken(objectSrc, "'none'");
    if (!none) {
      findings.push(
        finding({
          id: "csp-object-src",
          title: "object-src is not 'none'",
          severity: "medium",
          scoreDelta: -5,
          kind: "penalty",
          evidence: objectSrc.join(" ") || "(empty)",
          why: "Plugins and embeds are a classic CSP bypass. object-src 'none' closes that door.",
          fix: "Set object-src 'none'.",
        }),
      );
    }
    if (wild.length > 0 && !findings.some((item) => item.id === "csp-wildcard-script")) {
      findings.push(
        finding({
          id: "csp-wildcard-object",
          title: "object-src allows a risky source",
          severity: "high",
          scoreDelta: -10,
          kind: "penalty",
          evidence: wild.join(" "),
          why: "A wildcard, data:, blob:, or http: in object-src can load active content.",
          fix: "Set object-src 'none'.",
        }),
      );
    }
  } else if (!hasToken(effective.sources("default-src"), "'none'")) {
    findings.push(
      finding({
        id: "csp-object-src",
        title: "object-src is missing",
        severity: "medium",
        scoreDelta: -5,
        kind: "penalty",
        evidence: "(not set)",
        why: "object-src does not always inherit a tight default. Set it to 'none' explicitly.",
        fix: "Add object-src 'none'.",
      }),
    );
  }

  if (!baseUri || baseUri.length === 0 || hasToken(baseUri, "*")) {
    findings.push(
      finding({
        id: "csp-base-uri",
        title: hasToken(baseUri, "*") ? "base-uri allows any URL" : "base-uri is missing",
        severity: "medium",
        scoreDelta: -5,
        kind: "penalty",
        evidence: baseUri ? baseUri.join(" ") : "(not set)",
        why: "Without base-uri, an injected <base> tag can retarget every relative URL on the page.",
        fix: "Set base-uri 'none' or 'self'.",
      }),
    );
  }

  const xfo =
    (headerIndex(hop.headers).get("x-frame-options") ?? "").split(",")[0]?.trim().toUpperCase() ??
    "";
  findings.push(...framingFrom(xfo, frameAncestors));

  if (formAction === null) {
    findings.push(
      finding({
        id: "csp-form-action",
        title: "form-action is not set",
        severity: "info",
        scoreDelta: 0,
        kind: "note",
        evidence: "(not set)",
        why: "form-action limits where the page can post credentials. It is a good extra lock.",
        fix: "Add form-action 'self' if forms stay on this origin.",
      }),
    );
  }

  if (style && hasToken(style, "'unsafe-inline'")) {
    findings.push(
      finding({
        id: "csp-style-unsafe-inline",
        title: "style-src allows 'unsafe-inline'",
        severity: "low",
        scoreDelta: -5,
        kind: "penalty",
        evidence: style.join(" "),
        why: "Inline style is a weaker XSS vector than inline script. It is still worth removing when you can.",
        fix: "Move styles to files or use hashes. This is a lower priority than script-src.",
      }),
    );
  }

  const strict =
    script !== null &&
    nonceOrHash(script) &&
    hasToken(script, "'strict-dynamic'") &&
    !findings.some(
      (item) => item.id === "csp-unsafe-inline-script" || item.id === "csp-unsafe-eval",
    ) &&
    !script.some((source) => source === "*" || badScheme(source)) &&
    objectSrc !== null &&
    hasToken(objectSrc, "'none'") &&
    baseUri !== null &&
    !hasToken(baseUri, "*");
  if (strict) {
    findings.push(
      finding({
        id: "csp-strict-bonus",
        title: "Strict nonce CSP",
        severity: "pass",
        scoreDelta: 10,
        kind: "bonus",
        evidence: (script ?? []).join(" "),
        why: "A nonce or hash with 'strict-dynamic', object-src 'none', and a base-uri is a strong CSP3 posture.",
        fix: "Keep nonces unique per response.",
      }),
    );
  }

  return { findings, view };
}
