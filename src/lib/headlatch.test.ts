import http from "node:http";
import { describe, expect, it } from "vitest";
import { compareAnalyses } from "@/lib/compare";
import { parseSetCookie } from "@/lib/cookies";
import { effectiveCsp, parsePolicy } from "@/lib/csp";
import {
  applyFixIds,
  buildAnalysis,
  generateFixes,
  projectFixes,
  topFixSummary,
} from "@/lib/fixes";
import { clearHistory, pushHistory, readHistory, writeHistory } from "@/lib/history";
import { headerIndex, parseRawHeaderDump } from "@/lib/headers-parse";
import { consumeBody, createNodeTransport, runLiveScan, type Transport } from "@/lib/live-scan";
import { toJsonReport, toMarkdown, REPORT_SCHEMA } from "@/lib/report";
import { gradeFor, scoreFindings } from "@/lib/rubric";
import { analyzeSample, getSample, SAMPLES } from "@/lib/samples";
import {
  assessUrl,
  classifyIp,
  createRateLimiter,
  friendlyError,
  parseIPv4Loose,
  ScanError,
} from "@/lib/ssrf";
import type { Finding } from "@/lib/hl-types";

function memoryStorage() {
  const data = new Map<string, string>();
  return {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => {
      data.set(key, value);
    },
    removeItem: (key: string) => {
      data.delete(key);
    },
  };
}

const publicResolve = async () => ({ v4: ["93.184.216.34"], v6: [] as string[] });

function redirectTransport(locations: string[]): Transport {
  let index = 0;
  return async () => {
    const location = locations[Math.min(index, locations.length - 1)] ?? "https://example.com/";
    index += 1;
    return {
      status: 302,
      statusText: "Found",
      httpVersion: "HTTP/1.1",
      headers: [{ name: "Location", value: location }],
      tls: null,
      elapsedMs: 5,
      bodyAborted: false,
    };
  };
}

describe("grades", () => {
  it("maps every boundary and clamps", () => {
    expect(gradeFor(145)).toBe("A+");
    expect(gradeFor(100)).toBe("A+");
    expect(gradeFor(99)).toBe("A");
    expect(gradeFor(90)).toBe("A");
    expect(gradeFor(89)).toBe("A-");
    expect(gradeFor(85)).toBe("A-");
    expect(gradeFor(84)).toBe("B+");
    expect(gradeFor(80)).toBe("B+");
    expect(gradeFor(79)).toBe("B");
    expect(gradeFor(70)).toBe("B");
    expect(gradeFor(69)).toBe("B-");
    expect(gradeFor(65)).toBe("B-");
    expect(gradeFor(64)).toBe("C+");
    expect(gradeFor(60)).toBe("C+");
    expect(gradeFor(59)).toBe("C");
    expect(gradeFor(50)).toBe("C");
    expect(gradeFor(49)).toBe("C-");
    expect(gradeFor(45)).toBe("C-");
    expect(gradeFor(44)).toBe("D+");
    expect(gradeFor(40)).toBe("D+");
    expect(gradeFor(39)).toBe("D");
    expect(gradeFor(30)).toBe("D");
    expect(gradeFor(29)).toBe("D-");
    expect(gradeFor(25)).toBe("D-");
    expect(gradeFor(24)).toBe("F");
    expect(gradeFor(0)).toBe("F");
    expect(gradeFor(-10)).toBe("F");
    expect(gradeFor(400)).toBe("A+");
  });

  it("applies bonuses only after a 90 penalty score", () => {
    const penalty = (delta: number): Finding => ({
      id: `p${delta}`,
      title: "p",
      severity: "medium",
      scoreDelta: delta,
      kind: "penalty",
      evidence: "",
      why: "",
      fix: "",
      reference: "",
      category: "core",
    });
    const bonus: Finding = {
      id: "b",
      title: "b",
      severity: "pass",
      scoreDelta: 10,
      kind: "bonus",
      evidence: "",
      why: "",
      fix: "",
      reference: "",
      category: "core",
    };
    expect(scoreFindings([penalty(-5), bonus])).toMatchObject({ score: 105, bonusesApplied: true });
    expect(scoreFindings([penalty(-20), bonus])).toMatchObject({
      score: 80,
      bonusesApplied: false,
    });
    expect(scoreFindings([penalty(-200)])).toMatchObject({ score: 0, penaltyScore: 0 });
  });
});

describe("ssrf", () => {
  const blocked = [
    "127.0.0.1",
    "127.1",
    "2130706433",
    "0x7f000001",
    "0177.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.9",
    "169.254.169.254",
    "0.0.0.0",
    "100.64.0.1",
    "192.0.2.1",
    "198.51.100.4",
    "203.0.113.4",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "fc00::1",
    "fd12::1",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "64:ff9b::8.8.8.8",
    "2002:0808:0808::",
  ];

  it("blocks private ranges and odd encodings", () => {
    for (const sample of blocked) {
      expect(classifyIp(sample).blocked, sample).toBe(true);
    }
  });

  it("allows public addresses", () => {
    expect(classifyIp("93.184.216.34").blocked).toBe(false);
    expect(classifyIp("8.8.8.8").blocked).toBe(false);
    expect(classifyIp("172.15.5.5").blocked).toBe(false);
    expect(classifyIp("172.32.0.1").blocked).toBe(false);
    expect(classifyIp("2606:4700::1111").blocked).toBe(false);
    expect(classifyIp("::ffff:8.8.8.8").blocked).toBe(false);
    expect(parseIPv4Loose("127.1")).toBe("127.0.0.1");
    expect(parseIPv4Loose("2130706433")).toBe("127.0.0.1");
  });

  it("rejects schemes, credentials, ports, and names", () => {
    for (const input of [
      "file:///etc/passwd",
      "ftp://example.com/",
      "gopher://example.com/",
      "data:text/plain,hi",
      "javascript:alert(1)",
    ]) {
      const result = assessUrl(input);
      expect(result.ok, input).toBe(false);
    }
    expect(assessUrl("https://user:pass@example.com/").ok).toBe(false);
    expect(assessUrl("https://example.com:22/").ok).toBe(false);
    expect(assessUrl("https://example.com:8443/").ok).toBe(true);
    expect(assessUrl("http://127.0.0.1/").ok).toBe(false);
    expect(assessUrl("http://2130706433/").ok).toBe(false);
    expect(assessUrl("http://[::1]/").ok).toBe(false);
    expect(assessUrl("http://[::ffff:127.0.0.1]/").ok).toBe(false);
    expect(assessUrl("http://localhost/").ok).toBe(false);
    expect(assessUrl("http://foo.localhost/").ok).toBe(false);
    expect(assessUrl("http://printer.local/").ok).toBe(false);
    expect(assessUrl("http://db.internal/").ok).toBe(false);
    expect(assessUrl("http://nas.lan/").ok).toBe(false);
    expect(assessUrl("http://home.home.arpa/").ok).toBe(false);
    expect(assessUrl("http://intranet/").ok).toBe(false);
    expect(assessUrl("example.com").ok).toBe(true);
    expect(assessUrl("EXAMPLE.COM.").ok).toBe(true);
    const ssrf = assessUrl("http://169.254.169.254/");
    expect(ssrf.ok).toBe(false);
    if (!ssrf.ok) expect(ssrf.error.message.toLowerCase()).toContain("ssrf");
    expect(friendlyError("timeout").message).toBe("Timed out.");
    expect(friendlyError("dns").suggestion.toLowerCase()).toContain("paste");
  });

  it("rate limits", () => {
    const limiter = createRateLimiter(20, 10 * 60 * 1000);
    for (let i = 0; i < 20; i += 1) expect(limiter.allow("203.0.113.9", 1_000)).toBe(true);
    expect(limiter.allow("203.0.113.9", 1_000)).toBe(false);
    expect(limiter.allow("203.0.113.9", 1_000 + 10 * 60 * 1000)).toBe(true);
  });
});

describe("headers", () => {
  it("parses curl -IL, folds, duplicates, and prefixes", () => {
    const dump = [
      "< HTTP/1.1 301 Moved Permanently",
      "< Location: https://example.com/",
      "< Set-Cookie: a=1; Secure",
      "<",
      "HTTP/2 200",
      "content-security-policy: default-src 'self';",
      " script-src 'self'",
      "Set-Cookie: b=2; HttpOnly",
      "Set-Cookie: c=3; Secure",
      "X-Content-Type-Options: nosniff",
      "x-content-type-options: nosniff",
    ].join("\r\n");
    const parsed = parseRawHeaderDump(dump);
    expect(parsed.error).toBeUndefined();
    expect(parsed.hops).toHaveLength(2);
    expect(parsed.hops[0]?.status).toBe(301);
    expect(parsed.hops[1]?.protocol).toBe("HTTP/2");
    const csp = headerIndex(parsed.hops[1]?.headers ?? []).get("content-security-policy") ?? "";
    expect(csp).toContain("script-src");
    expect(headerIndex(parsed.hops[1]?.headers ?? []).getAll("set-cookie")).toHaveLength(2);
    expect(parseRawHeaderDump("hello there").error ?? "").toMatch(/couldn't find any headers/i);
    expect(parseRawHeaderDump("> GET / HTTP/1.1\n> Host: example.com\n").error).toBeTruthy();
  });
});

describe("csp cookies cors", () => {
  it("neutralizes unsafe-inline and intersects policies", () => {
    const strict = parsePolicy(
      "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';",
    );
    expect(strict.directives.get("script-src")).toContain("'strict-dynamic'");
    const dup = parsePolicy("script-src 'self'; script-src 'unsafe-inline'");
    expect(dup.duplicates).toContain("script-src");
    expect(dup.directives.get("script-src")).toEqual(["'self'"]);
    const multi = `# url: https://example.com/
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'self'
Content-Security-Policy: script-src 'self' 'unsafe-inline'
X-Content-Type-Options: nosniff
`;
    const analysis = buildAnalysis(parseRawHeaderDump(multi).hops, {
      mode: "paste",
      label: "multi",
    });
    expect(analysis.findings.some((finding) => finding.id === "csp-unsafe-inline-script")).toBe(
      false,
    );
    const neutralized = buildAnalysis(
      parseRawHeaderDump(`# url: https://example.com/
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'none'; script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
`).hops,
      { mode: "paste", label: "n" },
    );
    expect(
      neutralized.findings.some((finding) => finding.id === "csp-unsafe-inline-neutralized"),
    ).toBe(true);
    expect(neutralized.findings.some((finding) => finding.id === "csp-unsafe-inline-script")).toBe(
      false,
    );
    const reportOnly = buildAnalysis(
      parseRawHeaderDump(`# url: https://example.com/
HTTP/1.1 200 OK
Content-Security-Policy-Report-Only: default-src 'none'
`).hops,
      { mode: "paste", label: "ro" },
    );
    expect(reportOnly.findings.some((finding) => finding.id === "csp-missing")).toBe(true);
    expect(reportOnly.findings.some((finding) => finding.id === "csp-report-only")).toBe(true);
    const effective = effectiveCsp(["script-src 'self'", "script-src 'self' 'unsafe-inline'"], []);
    expect(effective.sources("script-src")).toEqual(["'self'"]);
  });

  it("parses cookie attributes and flags", () => {
    const cookie = parseSetCookie(
      "session=abc; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Secure; HttpOnly; SameSite=None; Domain=.example.net; Path=/",
      true,
    );
    expect(cookie.name).toBe("session");
    expect(cookie.secure).toBe(true);
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.sameSite).toBe("None");
    expect(cookie.expires).toContain("2015");
    expect(cookie.domain).toBe(".example.net");
    const host = parseSetCookie(
      "__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/",
      true,
    );
    expect(host.prefix).toBe("host");
    const bad = buildAnalysis(
      parseRawHeaderDump(`# url: https://example.com/
HTTP/1.1 200 OK
Set-Cookie: token=abc; SameSite=None
Set-Cookie: __Host-id=1; Path=/account
`).hops,
      { mode: "paste", label: "cookies" },
    );
    expect(bad.findings.some((finding) => finding.id === "cookie-samesite-none")).toBe(true);
    expect(bad.findings.some((finding) => finding.id === "cookie-prefix")).toBe(true);
    expect(bad.findings.some((finding) => finding.id === "cookie-session-insecure")).toBe(true);
  });

  it("flags credentialed wildcard CORS", () => {
    const analysis = buildAnalysis(
      parseRawHeaderDump(`# url: https://api.example.net/api/account
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
`).hops,
      { mode: "paste", label: "cors" },
    );
    expect(
      analysis.findings.some(
        (finding) => finding.id === "cors-wildcard-credentials" && finding.severity === "critical",
      ),
    ).toBe(true);
    const reflected = buildAnalysis(
      parseRawHeaderDump(`# url: https://api.example.net/
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://evil.example.net
Access-Control-Allow-Credentials: true
`).hops,
      { mode: "paste", label: "reflected" },
    );
    expect(reflected.findings.some((finding) => finding.id === "cors-reflected-credentials")).toBe(
      true,
    );
    const nul = buildAnalysis(
      parseRawHeaderDump(`# url: https://api.example.net/
HTTP/1.1 200 OK
Access-Control-Allow-Origin: null
`).hops,
      { mode: "paste", label: "null" },
    );
    expect(nul.findings.some((finding) => finding.id === "cors-null")).toBe(true);
  });
});

describe("samples, fixes, compare, reports, history", () => {
  it("grades every sample", () => {
    for (const sample of SAMPLES) {
      const analysis = analyzeSample(sample);
      expect(analysis.grade, `${sample.id} score ${analysis.score}`).toBe(sample.expectedGrade);
    }
    const leaky = analyzeSample(SAMPLES[2]!);
    expect(leaky.findings.some((finding) => finding.severity === "critical")).toBe(true);
    const mixed = analyzeSample(getSample("mixed-redirect")!);
    expect(mixed.hops).toHaveLength(3);
    expect(mixed.findings.some((finding) => finding.id === "transport-cross-host")).toBe(true);
    expect(mixed.findings.some((finding) => finding.id === "cookie-http-insecure")).toBe(true);
    expect(mixed.findings.some((finding) => finding.id === "transport-indirect-upgrade")).toBe(
      true,
    );
  });

  it("top fixes raise the legacy grade and configs are sane", () => {
    const legacy = analyzeSample(getSample("legacy-saas")!);
    expect(legacy.topFixes.length).toBeGreaterThan(0);
    expect(legacy.topFixes[0]?.delta).toBeGreaterThan(0);
    const projected = projectFixes(
      legacy.hops,
      legacy.topFixes.map((fix) => fix.id),
      { mode: "sample", label: legacy.label },
    );
    expect(projected.score).toBeGreaterThan(legacy.score);
    const fintech = analyzeSample(getSample("hardened-fintech")!);
    const hardenedLine = topFixSummary(fintech);
    expect(hardenedLine).toBe(
      "Already at the top grade; optional: Mark sensitive responses no-store.",
    );
    const leaky = analyzeSample(getSample("leaky-api")!);
    const leakyLine = topFixSummary(leaky);
    expect(leakyLine).not.toMatch(/→ F/);
    expect(leakyLine.startsWith("Already at the top grade")).toBe(false);
    expect(leakyLine).toBe("Top fix: Enforce a strict Content-Security-Policy (+5 points).");
    const combo = buildAnalysis(
      parseRawHeaderDump(`# url: http://app.example.net/
HTTP/1.1 200 OK
content-security-policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
x-frame-options: DENY
content-type: text/html; charset=utf-8
`).hops,
      { mode: "paste", label: "combo" },
    );
    expect(topFixSummary(combo)).toBe(
      "Next grade: Add X-Content-Type-Options: nosniff + Set a strict Referrer-Policy (+10 → B+).",
    );
    const fixes = generateFixes(legacy);
    expect(fixes).toHaveLength(6);
    const vercel = fixes.find((item) => item.id === "vercel");
    const parsed = JSON.parse(vercel?.code ?? "{}") as {
      headers: { headers: { key: string }[] }[];
    };
    expect(
      parsed.headers[0]?.headers.some((header) => header.key === "Content-Security-Policy"),
    ).toBe(true);
    expect(fixes.find((item) => item.id === "nginx")?.code).toContain("add_header");
    expect(fixes.find((item) => item.id === "apache")?.code).toContain("Header always set");
    expect(fixes.find((item) => item.id === "worker")?.code).toContain("headers.set");
    expect(fixes.find((item) => item.id === "next")?.code).toContain("poweredByHeader: false");
    expect(fixes.find((item) => item.id === "express")?.code).toContain("helmet(");
    const hardened = applyFixIds(legacy.hops, [
      "csp",
      "hsts",
      "nosniff",
      "referrer",
      "cookies",
      "disclosure",
      "xss",
    ]);
    const again = buildAnalysis(hardened, { mode: "sample", label: "fixed" });
    expect(again.score).toBeGreaterThan(legacy.score);
  });

  it("diffs before and after", () => {
    const before = analyzeSample(getSample("legacy-saas")!);
    const after = analyzeSample(getSample("hardened-fintech")!);
    const diff = compareAnalyses(before, after);
    expect(diff.scoreDelta).toBeGreaterThan(0);
    expect(diff.headers.some((line) => line.change === "added" || line.change === "changed")).toBe(
      true,
    );
    expect(diff.fixed.length + diff.unchanged.length + diff.introduced.length).toBeGreaterThan(0);
    const markdown = toMarkdown(before);
    expect(markdown).toContain(before.grade);
    const json = JSON.parse(toJsonReport(before)) as { schema: string; rubricVersion: string };
    expect(json.schema).toBe(REPORT_SCHEMA);
    expect(json.rubricVersion).toBe("1.0.0");
  });

  it("recovers history and handles quota", () => {
    const storage = memoryStorage();
    expect(readHistory(storage).entries).toEqual([]);
    storage.setItem("headlatch.history.v1", "{");
    expect(readHistory(storage).recovered).toBe(true);
    expect(readHistory(storage).entries).toEqual([]);
    storage.setItem("headlatch.history.v1", JSON.stringify({ v: 2, entries: [] }));
    expect(readHistory(storage).recovered).toBe(true);
    const analysis = analyzeSample(SAMPLES[0]!);
    const pushed = pushHistory(storage, {
      id: "1",
      createdAt: new Date().toISOString(),
      label: analysis.label,
      mode: "sample",
      grade: analysis.grade,
      score: analysis.score,
      finalUrl: analysis.finalUrl,
      analysis,
    });
    expect(pushed.saved).toBe(true);
    expect(readHistory(storage).entries).toHaveLength(1);
    const quota = {
      getItem: () => null,
      setItem: () => {
        const error = new Error("quota");
        error.name = "QuotaExceededError";
        throw error;
      },
      removeItem: () => undefined,
    };
    expect(writeHistory(quota, []).reason).toBe("quota");
    const broken = {
      getItem: () => {
        throw new Error("nope");
      },
      setItem: () => undefined,
      removeItem: () => undefined,
    };
    expect(readHistory(broken).available).toBe(false);
    clearHistory(storage);
    expect(readHistory(storage).entries).toEqual([]);
  });
});

describe("live scan", () => {
  it("blocks DNS that resolves private and redirect-to-private", async () => {
    let called = false;
    const result = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["10.1.2.3"], v6: [] }),
      transport: async () => {
        called = true;
        throw new Error("should not connect");
      },
    });
    expect(called).toBe(false);
    expect(result.ok).toBe(false);
    expect(result.error?.message.toLowerCase()).toContain("ssrf");

    const redirected = await runLiveScan("https://example.com/start", {
      resolve: publicResolve,
      transport: redirectTransport(["http://127.0.0.1/secret"]),
    });
    expect(redirected.ok).toBe(false);
    expect(redirected.error?.message.toLowerCase()).toContain("ssrf");
    expect(redirected.analysis?.hops.length).toBe(1);
  });

  it("blocks a private address that appears midway through a redirect chain", async () => {
    const urls: string[] = [];
    const result = await runLiveScan("https://example.com/start", {
      resolve: async (hostname: string) => {
        if (hostname === "inside.example") return { v4: ["10.2.3.4"], v6: [] };
        return { v4: ["93.184.216.34"], v6: [] };
      },
      transport: async (request) => {
        urls.push(request.url.toString());
        const location = request.url.pathname.endsWith("/start")
          ? "https://cdn.example/next"
          : "http://192.168.1.20/admin";
        return {
          status: 302,
          statusText: "Found",
          httpVersion: "HTTP/1.1",
          headers: [{ name: "Location", value: location }],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(urls).toEqual(["https://example.com/start", "https://cdn.example/next"]);
    expect(result.ok).toBe(false);
    expect(result.error?.code).toBe("ssrf");
    expect(result.analysis?.hops).toHaveLength(2);
    expect(urls.some((url) => url.includes("192.168.1.20"))).toBe(false);
    expect(urls.some((url) => url.includes("inside.example"))).toBe(false);

    const dnsUrls: string[] = [];
    const dns = await runLiveScan("https://example.com/start", {
      resolve: async (hostname: string) => {
        if (hostname === "inside.example") return { v4: ["10.2.3.4"], v6: [] };
        return { v4: ["93.184.216.34"], v6: [] };
      },
      transport: async (request) => {
        dnsUrls.push(request.url.toString());
        return {
          status: 302,
          statusText: "Found",
          httpVersion: "HTTP/1.1",
          headers: [
            {
              name: "Location",
              value: request.url.pathname.endsWith("/start")
                ? "https://example.com/next"
                : "https://inside.example/secret",
            },
          ],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(dnsUrls).toEqual(["https://example.com/start", "https://example.com/next"]);
    expect(dns.ok).toBe(false);
    expect(dns.error?.code).toBe("ssrf");
    expect(dns.analysis?.hops).toHaveLength(2);
  });

  it("stops after five hops and does not request a sixth", async () => {
    let calls = 0;
    const result = await runLiveScan("https://example.com/hop", {
      resolve: publicResolve,
      transport: async (request) => {
        calls += 1;
        const next = new URL(request.url);
        next.pathname = `/hop${calls}`;
        return {
          status: 302,
          statusText: "Found",
          httpVersion: "HTTP/1.1",
          headers: [{ name: "Location", value: next.toString() }],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(calls).toBe(5);
    expect(result.analysis?.hops).toHaveLength(5);
    expect(result.ok).toBe(false);
    expect(result.error?.code).toBe("redirects");
  });

  it("stops at five redirects, detects loops, and maps timeout", async () => {
    let n = 0;
    const many = await runLiveScan("https://example.com/", {
      resolve: publicResolve,
      transport: async (request) => {
        n += 1;
        const next = new URL(request.url);
        next.pathname = `/r${n}`;
        return {
          status: 302,
          statusText: "Found",
          httpVersion: "HTTP/1.1",
          headers: [{ name: "Location", value: next.toString() }],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(many.analysis?.hops).toHaveLength(5);
    expect(many.error?.message.toLowerCase()).toContain("too many redirects");

    const loop = await runLiveScan("https://example.com/a", {
      resolve: publicResolve,
      transport: async (request) => {
        const next = request.url.pathname.endsWith("/a")
          ? "https://example.com/b"
          : "https://example.com/a";
        return {
          status: 302,
          statusText: "Found",
          httpVersion: "HTTP/1.1",
          headers: [{ name: "Location", value: next }],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(loop.error?.message.toLowerCase()).toContain("loop");
    expect(loop.analysis?.hops).toHaveLength(2);

    const timed = await runLiveScan("https://example.com/", {
      resolve: publicResolve,
      transport: async () => {
        throw new ScanError("timeout");
      },
    });
    expect(timed.error?.code).toBe("timeout");
  });

  it("falls back from HEAD to GET and allows a public literal", async () => {
    const methods: string[] = [];
    const result = await runLiveScan("https://93.184.216.34/", {
      resolve: async () => {
        throw new Error("dns should be skipped");
      },
      transport: async (request) => {
        methods.push(request.method);
        if (request.method === "HEAD") {
          return {
            status: 405,
            statusText: "Method Not Allowed",
            httpVersion: "HTTP/1.1",
            headers: [],
            tls: {
              protocol: "TLSv1.3",
              subject: "example",
              issuer: "Example CA",
              daysRemaining: 30,
              bestEffort: true,
            },
            elapsedMs: 4,
            bodyAborted: false,
          };
        }
        return {
          status: 200,
          statusText: "OK",
          httpVersion: "HTTP/1.1",
          headers: [
            { name: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
            { name: "X-Content-Type-Options", value: "nosniff" },
          ],
          tls: {
            protocol: "TLSv1.3",
            subject: "example",
            issuer: "Example CA",
            daysRemaining: 30,
            bestEffort: true,
          },
          elapsedMs: 6,
          bodyAborted: false,
        };
      },
    });
    expect(methods).toEqual(["HEAD", "GET"]);
    expect(result.analysis?.hops[0]?.status).toBe(200);
    expect(JSON.stringify(result)).not.toContain("bodyAborted");
  });

  it("aborts an oversized body and serves a real hop locally", async () => {
    const chunks = [new Uint8Array(50_000), new Uint8Array(50_000)];
    let destroyed = false;
    const read = await consumeBody(
      (async function* () {
        yield* chunks;
      })(),
      64 * 1024,
      () => {
        destroyed = true;
      },
    );
    expect(read.aborted).toBe(true);
    expect(destroyed).toBe(true);

    const server = http.createServer((req, res) => {
      if (req.method === "HEAD") {
        res.writeHead(405);
        res.end();
        return;
      }
      res.writeHead(200, { "X-Test": "ok", "Content-Type": "text/plain" });
      res.end("x".repeat(70_000));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const transport = createNodeTransport();
    const response = await transport({
      method: "GET",
      url: new URL(`http://127.0.0.1:${port}/`),
      ip: "127.0.0.1",
      hostname: "127.0.0.1",
      port,
      timeoutMs: 2000,
    });
    expect(response.status).toBe(200);
    expect(response.bodyAborted).toBe(true);
    expect(response.headers.some((header) => header.name.toLowerCase() === "x-test")).toBe(true);
    server.close();
  });
});
