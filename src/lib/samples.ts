import { buildAnalysis } from "@/lib/fixes";
import type { Analysis } from "@/lib/hl-types";
import { parseRawHeaderDump } from "@/lib/headers-parse";

export type Sample = {
  id: string;
  name: string;
  blurb: string;
  expectedGrade: string;
  raw: string;
};

const HARDENED = `# url: https://pay.example.net/
HTTP/2 200
strict-transport-security: max-age=63072000; includeSubDomains; preload
content-security-policy: default-src 'none'; script-src 'nonce-n7Kq2' 'strict-dynamic'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests
x-content-type-options: nosniff
x-frame-options: DENY
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cross-origin-opener-policy: same-origin
cross-origin-embedder-policy: require-corp
cross-origin-resource-policy: same-origin
set-cookie: __Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/
content-type: text/html; charset=utf-8
`;

const LEGACY = `# url: https://app.example.net/
HTTP/1.1 200 OK
Server: Microsoft-IIS/10.0
X-Powered-By: ASP.NET
X-AspNet-Version: 4.0.30319
X-XSS-Protection: 1; mode=block
Strict-Transport-Security: max-age=86400
Set-Cookie: ASP.NET_SessionId=xyz; path=/
Content-Type: text/html; charset=utf-8
`;

const LEAKY = `# url: https://api.example.net/api/account
HTTP/1.1 200 OK
Server: Express/4.18.2
X-Powered-By: Express
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH
Cache-Control: public, max-age=3600
Set-Cookie: token=secret; Path=/
Content-Type: application/json
`;

const MIXED = `# url: http://shop.example.net/
HTTP/1.1 302 Found
Location: http://www.example.net/
Set-Cookie: session=abc; Path=/

HTTP/1.1 301 Moved Permanently
Location: https://www.example.net/

HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
X-Frame-Options: SAMEORIGIN
Content-Type: text/html; charset=utf-8
`;

const MARKETING = `# url: https://example.org/
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.net; style-src 'self' 'unsafe-inline'; img-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Content-Type: text/html; charset=utf-8
`;

export const SAMPLES: Sample[] = [
  {
    id: "hardened-fintech",
    name: "Hardened FinTech",
    blurb: "Nonce CSP, long HSTS, isolation headers, host-prefixed cookie.",
    expectedGrade: "A+",
    raw: HARDENED,
  },
  {
    id: "legacy-saas",
    name: "Legacy SaaS",
    blurb: "No CSP, short HSTS, version leaks, and an insecure session cookie.",
    expectedGrade: "F",
    raw: LEGACY,
  },
  {
    id: "leaky-api",
    name: "Leaky API",
    blurb: "Wildcard CORS with credentials, no nosniff, cacheable token cookie.",
    expectedGrade: "F",
    raw: LEAKY,
  },
  {
    id: "mixed-redirect",
    name: "Mixed redirect",
    blurb: "HTTP hop, cross-host redirect, HSTS only at the end.",
    expectedGrade: "D+",
    raw: MIXED,
  },
  {
    id: "marketing-site",
    name: "Marketing site",
    blurb: "Mostly tidy, but CSP still allows unsafe-inline and skips frame-ancestors.",
    expectedGrade: "B",
    raw: MARKETING,
  },
];

export function getSample(id: string): Sample | undefined {
  return SAMPLES.find((sample) => sample.id === id);
}

export function analyzeSample(sample: Sample): Analysis {
  const parsed = parseRawHeaderDump(sample.raw);
  if (parsed.error || parsed.hops.length === 0) {
    throw new Error(parsed.error ?? "sample did not parse");
  }
  return buildAnalysis(parsed.hops, { mode: "sample", label: sample.name });
}
