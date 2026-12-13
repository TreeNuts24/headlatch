import http from "node:http";
import dns from "node:dns/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { compareAnalyses, diffHeaders } from "@/lib/compare";
import { cookiesFromHops, parseSetCookie } from "@/lib/cookies";
import { cspFindings, cspViewFromHeaders, effectiveCsp, parsePolicy } from "@/lib/csp";
import {
  applicableFixes,
  applyFixIds,
  buildAnalysis,
  fixesPreviewText,
  generateFixes,
  recommendedHeaders,
} from "@/lib/fixes";
import {
  clearHistory,
  deleteHistoryItem,
  entryFromAnalysis,
  pushHistory,
  readHistory,
  writeHistory,
  type HistoryEntry,
  type KeyValueStorage,
} from "@/lib/history";
import { headerIndex, hostOf, parseRawHeaderDump, pathOf } from "@/lib/headers-parse";
import type { Hop } from "@/lib/hl-types";
import {
  consumeBody,
  createNodeTransport,
  defaultResolve,
  handleScanRequest,
  runLiveScan,
  tlsFromSocket,
  type Transport,
} from "@/lib/live-scan";
import { toMarkdown } from "@/lib/report";
import { categoryScores, collectFindings, scoreHops } from "@/lib/rubric";
import { analyzeSample, getSample, SAMPLES } from "@/lib/samples";
import {
  assessUrl,
  canonicalUrl,
  classifyIp,
  expandIPv6,
  friendlyError,
  hostnameBlocked,
  ipv4Blocked,
  parseIPv4Loose,
  ScanError,
} from "@/lib/ssrf";

function paste(body: string, url = "https://example.com/") {
  const raw = body.includes("HTTP/") ? body : `# url: ${url}\nHTTP/1.1 200 OK\n${body.trim()}\n`;
  const parsed = parseRawHeaderDump(raw);
  expect(parsed.error, raw).toBeUndefined();
  return buildAnalysis(parsed.hops, { mode: "paste", label: "case" });
}

function ids(body: string, url?: string) {
  return new Set(paste(body, url).findings.map((finding) => finding.id));
}

function fakeRequest(options: {
  method?: string;
  headers?: Record<string, string>;
  text?: string | (() => Promise<string>);
}): Request {
  const headers = new Headers(options.headers);
  const text = options.text ?? "";
  return {
    method: options.method ?? "POST",
    headers,
    text: typeof text === "function" ? text : async () => text,
  } as unknown as Request;
}

const publicTransport: Transport = async () => ({
  status: 200,
  statusText: "OK",
  httpVersion: "HTTP/1.1",
  headers: [{ name: "X-Content-Type-Options", value: "nosniff" }],
  tls: null,
  elapsedMs: 3,
  bodyAborted: false,
});

describe("ssrf edges", () => {
  it("parses loose IPv4 forms and rejects junk", () => {
    expect(parseIPv4Loose("")).toBeNull();
    expect(parseIPv4Loose("1:2")).toBeNull();
    expect(parseIPv4Loose("1.2.3.4.5")).toBeNull();
    expect(parseIPv4Loose("9999999999")).toBeNull();
    expect(parseIPv4Loose("1.16777216")).toBeNull();
    expect(parseIPv4Loose("1.2.65536")).toBeNull();
    expect(parseIPv4Loose("1.2.3.256")).toBeNull();
    expect(parseIPv4Loose("nope")).toBeNull();
    expect(parseIPv4Loose("0x10.1")).toBe("16.0.0.1");
    expect(parseIPv4Loose("0177.0.0.1")).toBe("127.0.0.1");
    expect(parseIPv4Loose("1.2.3")).toBe("1.2.0.3");
    expect(parseIPv4Loose("8.8.8.8")).toBe("8.8.8.8");
    expect(ipv4Blocked("198.18.1.1")).toBe("benchmark");
    expect(ipv4Blocked("192.0.0.10")).toBe("ietf");
    expect(ipv4Blocked("1.1.1.1")).toBeNull();
  });

  it("classifies IPv6 shapes", () => {
    expect(expandIPv6("[::1")).toBeNull();
    expect(expandIPv6("")).toBeNull();
    expect(expandIPv6("::1::2")).toBeNull();
    expect(expandIPv6("1:2:3")).toBeNull();
    expect(expandIPv6("gggg::1")).toBeNull();
    expect(expandIPv6("::ffff:8.8.8.8")?.length).toBe(16);
    expect(expandIPv6("::ffff:999.1.1.1")).toBeNull();
    expect(classifyIp("not-an-ip").kind).toBe("none");
    expect(classifyIp("gggg::").reason).toBe("invalid-ipv6");
    expect(classifyIp("::8.8.8.8").blocked).toBe(false);
    expect(classifyIp("::127.0.0.1").blocked).toBe(true);
    expect(classifyIp("[2606:4700::1111]").blocked).toBe(false);
    expect(hostnameBlocked("")).toBe("empty-host");
    expect(hostnameBlocked("localhost.")).toBe("localhost");
    expect(hostnameBlocked("Example.COM.")).toBeNull();
  });

  it("assesses URLs and maps every friendly error", () => {
    expect(assessUrl("").ok).toBe(false);
    expect(assessUrl("http://").ok).toBe(false);
    expect(assessUrl("https://example.com:8080/").ok).toBe(true);
    expect(assessUrl("http://8.8.8.8/").ok).toBe(true);
    const v6 = assessUrl("https://[2606:4700::1111]/");
    expect(v6.ok).toBe(true);
    if (v6.ok) expect(v6.ipLiteral).toContain("2606");
    expect(assessUrl("http://[::ffff:8.8.8.8]/").ok).toBe(true);
    expect(canonicalUrl("HTTPS://Example.COM./a#frag")).toBe("https://example.com/a");
    for (const code of ["ssrf", "blocked", "tls", "redirects", "loop", "rate", "nope"]) {
      expect(friendlyError(code).suggestion.length).toBeGreaterThan(0);
    }
    expect(friendlyError("invalid").message).toBe("Invalid URL.");
    expect(friendlyError("invalid", "bad").message).toContain("bad");
    const error = new ScanError("dns", "lookup");
    expect(error.detail).toBe("lookup");
    expect(error.name).toBe("ScanError");
  });
});

describe("header parser edges", () => {
  it("folds, resolves relative locations, and reads host/path", () => {
    const dump = [
      "# url: http://start.example.net/login",
      "HTTP/1.0 302 Found",
      "Location: /next",
      "",
      "HTTP/1.1 200 OK",
      "X-Test: hello",
      " world",
    ].join("\n");
    const parsed = parseRawHeaderDump(dump);
    expect(parsed.hops[0]?.url).toContain("start.example.net");
    expect(parsed.hops[1]?.url).toContain("/next");
    expect(headerIndex(parsed.hops[1]?.headers ?? []).get("x-test")).toContain("world");
    expect(hostOf("not a url")).toBe("");
    expect(pathOf("https://example.com/account/login")).toBe("/account/login");
    expect(pathOf(":::").length).toBeGreaterThanOrEqual(0);
    expect(parseRawHeaderDump("").error).toMatch(/couldn't find/i);
    expect(parseRawHeaderDump("\uFEFFHTTP/1.1 204\nX-Empty: \n").hops[0]?.status).toBe(204);
  });
});

describe("rubric branches", () => {
  it("covers HSTS, transport, core, isolation, and disclosure", () => {
    expect(ids("Strict-Transport-Security: max-age=nope", "https://example.com/")).toContain(
      "hsts-invalid",
    );
    expect(ids("Strict-Transport-Security: max-age=0")).toContain("hsts-zero");
    expect(ids("Strict-Transport-Security: max-age=100")).toContain("hsts-short");
    expect(ids("Strict-Transport-Security: max-age=20000000")).toContain("hsts-no-subdomains");
    const year = ids("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
    expect(year.has("hsts-bonus-year")).toBe(true);
    expect(year.has("hsts-bonus-preload")).toBe(true);

    const httpHsts = paste(
      `# url: http://example.com/\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n`,
    );
    expect(httpHsts.findings.some((finding) => finding.id === "hsts-http-ignored")).toBe(true);
    expect(httpHsts.findings.some((finding) => finding.id === "transport-no-https")).toBe(true);

    const upgrade = paste(
      `# url: http://example.com/\nHTTP/1.1 301 Moved\nLocation: https://example.com/\n\n# url: https://example.com/\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000; includeSubDomains\n`,
    );
    expect(upgrade.findings.some((finding) => finding.id === "transport-upgrade-ok")).toBe(true);

    const down = paste(
      `# url: https://example.com/\nHTTP/1.1 302 Found\nLocation: http://example.com/insecure\n\n# url: http://example.com/insecure\nHTTP/1.1 200 OK\n`,
    );
    expect(down.findings.some((finding) => finding.id === "transport-downgrade")).toBe(true);

    const oldTls = scoreHops(
      [
        {
          url: "https://example.com/",
          status: 200,
          statusText: "OK",
          location: null,
          protocol: "HTTP/1.1",
          headers: [],
          elapsedMs: 1,
          secure: true,
          tls: {
            protocol: "TLSv1.0",
            subject: null,
            issuer: null,
            daysRemaining: null,
            bestEffort: true,
          },
        },
      ],
      { mode: "live", label: "tls" },
    );
    expect(oldTls.findings.some((finding) => finding.id === "transport-tls-old")).toBe(true);

    const core = ids(
      [
        "Referrer-Policy: unsafe-url",
        "Feature-Policy: camera 'none'",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "X-XSS-Protection: 0",
        "Public-Key-Pins: pin-sha256=abc",
        "Expect-CT: max-age=0",
        "Cache-Control: no-store",
        "Set-Cookie: theme=light; Secure; SameSite=Lax",
      ].join("\n"),
      "https://example.com/account",
    );
    expect(core.has("referrer-weak")).toBe(true);
    expect(core.has("feature-policy")).toBe(true);
    expect(core.has("permissions-bonus")).toBe(true);
    expect(core.has("xss-protection-off")).toBe(true);
    expect(core.has("hpkp")).toBe(true);
    expect(core.has("expect-ct")).toBe(true);
    expect(core.has("cache-sensitive")).toBe(false);

    const cached = ids("Set-Cookie: theme=light\nPragma: public", "https://example.com/api/x");
    expect(cached.has("cache-sensitive")).toBe(true);
    expect(ids("X-XSS-Protection: 1; mode=block").has("xss-protection-on")).toBe(true);
    expect(ids("Referrer-Policy: origin").has("referrer-ok")).toBe(true);
    expect(ids("Referrer-Policy: no-referrer-when-downgrade").has("referrer-weak")).toBe(true);

    const weakIso = ids(
      [
        "Cross-Origin-Opener-Policy: unsafe-none",
        "Cross-Origin-Embedder-Policy: credentialless",
        "Cross-Origin-Resource-Policy: cross-origin",
      ].join("\n"),
    );
    expect(weakIso.has("coop-weak")).toBe(true);
    expect(weakIso.has("coep-other")).toBe(true);
    expect(weakIso.has("corp-open")).toBe(true);

    const strongIso = ids(
      [
        "Cross-Origin-Opener-Policy: same-origin",
        "Cross-Origin-Embedder-Policy: require-corp",
        "Cross-Origin-Resource-Policy: same-site",
      ].join("\n"),
    );
    expect(strongIso.has("coop-bonus")).toBe(true);
    expect(strongIso.has("coep-bonus")).toBe(true);
    expect(strongIso.has("corp-bonus")).toBe(true);

    const leaks = ids(
      [
        "Server: cloudflare",
        "X-Powered-By: PHP/8",
        "X-AspNet-Version: 4",
        "X-AspNetMvc-Version: 5",
        "X-Generator: Fancy",
        "X-Runtime: 0.01",
        "X-Drupal-Cache: HIT",
        "X-Backend-Server: app-1",
        "Via: 1.1 edge",
      ].join("\n"),
    );
    expect(leaks.has("server-benign")).toBe(true);
    expect(leaks.has("leak-x-powered-by")).toBe(true);
    expect(leaks.has("leak-drupal")).toBe(true);
    expect(leaks.has("leak-backend")).toBe(true);
    expect(leaks.has("leak-via")).toBe(true);
    expect(ids("Server: nginx/1.24").has("server-version")).toBe(true);
    expect(ids("Server: CustomStack").has("server-token")).toBe(true);
    expect(collectFindings([])).toEqual([]);
    expect(categoryScores([]).every((category) => category.score === 100)).toBe(true);
  });
});

describe("csp cookies cors edges", () => {
  it("flags the remaining CSP cases", () => {
    const messy = ids(
      [
        "Content-Security-Policy: style-src 'self'; script-src 'self' 'unsafe-eval' 'wasm-unsafe-eval' data: *.com ajax.googleapis.com; object-src *; base-uri *; made-up-src 'self'; script-src 'unsafe-inline'",
        "Content-Security-Policy: script-src *",
        "X-Frame-Options: ALLOW-FROM https://other.example",
      ].join("\n"),
    );
    expect(messy.has("csp-duplicate")).toBe(true);
    expect(messy.has("csp-unknown")).toBe(true);
    expect(messy.has("csp-unsafe-eval")).toBe(true);
    expect(messy.has("csp-wasm-eval")).toBe(true);
    expect(messy.has("csp-wildcard-script") || messy.has("csp-bad-scheme-script")).toBe(true);
    expect(messy.has("csp-jsonp")).toBe(true);
    expect(messy.has("csp-object-src") || messy.has("csp-wildcard-object")).toBe(true);
    expect(messy.has("csp-base-uri")).toBe(true);
    expect(messy.has("csp-form-action")).toBe(true);
    expect(messy.has("csp-frame-ancestors")).toBe(true);

    expect(
      ids("Content-Security-Policy: img-src 'self'\nX-Frame-Options: DENY").has(
        "csp-no-script-control",
      ),
    ).toBe(true);
    expect(
      ids("Content-Security-Policy: default-src 'self'; script-src 'self'").has("csp-object-src"),
    ).toBe(true);
    const parsed = parsePolicy("default-src 'self'; ; upgrade-insecure-requests");
    expect(parsed.directives.has("upgrade-insecure-requests")).toBe(true);
    const both = effectiveCsp(["script-src *", "script-src 'self' https://cdn.example.net"], []);
    expect(both.sources("script-src")).toEqual(["'self'", "https://cdn.example.net"]);
    const stars = effectiveCsp(["script-src *", "script-src *"], []);
    expect(stars.sources("script-src")).toEqual(["*"]);
    const view = cspViewFromHeaders(
      ["script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https://*.example.net"],
      ["default-src 'none'"],
    );
    expect(view?.directives.some((directive) => directive.sources.length > 0)).toBe(true);
    const hop: Hop = {
      url: "https://example.com/",
      status: 200,
      statusText: "OK",
      location: null,
      protocol: "HTTP/1.1",
      headers: [{ name: "Content-Security-Policy-Report-Only", value: "default-src 'none'" }],
      elapsedMs: 0,
      secure: true,
      tls: null,
    };
    expect(cspFindings(hop).view?.reportOnly.length).toBe(1);
  });

  it("covers cookie attributes and CORS method notes", () => {
    const quoted = parseSetCookie(`sid="a;b"; Secure; HttpOnly; SameSite=Lax; Max-Age=not`, true);
    expect(quoted.value).toContain("a;b");
    expect(quoted.maxAge).toBeNull();
    const securePrefix = parseSetCookie("__Secure-token=1; Path=/", true);
    expect(securePrefix.prefix).toBe("secure");
    const analysis = paste(
      [
        "Set-Cookie: __Secure-token=1; Path=/",
        "Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax; Domain=com; Max-Age=40000000",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET, PUT, DELETE, PATCH, OPTIONS",
        "Access-Control-Allow-Headers: Authorization, *",
      ].join("\n"),
    );
    const found = new Set(analysis.findings.map((finding) => finding.id));
    expect(found.has("cookie-prefix")).toBe(true);
    expect(found.has("cookie-broad-domain")).toBe(true);
    expect(found.has("cookie-long-lived")).toBe(true);
    expect(found.has("cors-wildcard")).toBe(true);
    expect(found.has("cors-methods")).toBe(true);
    expect(found.has("cors-headers")).toBe(true);
    const locked = paste(
      [
        "Set-Cookie: __Host-sid=1; Secure; HttpOnly; SameSite=Strict; Path=/",
        "Access-Control-Allow-Origin: https://app.example.net",
        "Vary: Origin",
      ].join("\n"),
    );
    expect(locked.findings.some((finding) => finding.id === "cookie-ok")).toBe(true);
    expect(locked.findings.some((finding) => finding.id === "cors-vary")).toBe(false);
    expect(cookiesFromHops(locked.hops)).toHaveLength(1);
  });
});

describe("fixes, compare, reports, history", () => {
  it("applies every fix id and writes configs", () => {
    const legacy = analyzeSample(getSample("legacy-saas")!);
    const leaky = analyzeSample(getSample("leaky-api")!);
    const all = applicableFixes(legacy).map((fix) => fix.id);
    const fixed = applyFixIds(legacy.hops, [
      ...all,
      "cors",
      "cache",
      "framing",
      "permissions",
      "isolation",
    ]);
    const again = buildAnalysis(fixed, { mode: "sample", label: "fixed" });
    expect(again.score).toBeGreaterThanOrEqual(legacy.score);
    const preview = fixesPreviewText(leaky);
    expect(preview.length).toBeGreaterThan(0);
    expect(recommendedHeaders(leaky).set.length).toBeGreaterThan(0);
    const generated = generateFixes(leaky);
    expect(generated.find((item) => item.id === "express")?.code).toContain("helmet");
    const empty = toMarkdown(scoreHops([], { mode: "paste", label: "empty" }));
    expect(empty).toContain("No hops.");
    expect(empty).toContain("None.");
    const bonus = toMarkdown(analyzeSample(SAMPLES[0]!));
    expect(bonus).toMatch(/\+\d+/);
    const removed = diffHeaders(
      [{ name: "Server", value: "nginx/1" }],
      [{ name: "X-Test", value: "1" }],
    );
    expect(removed.map((line) => line.change).sort()).toEqual(["added", "removed"]);
    const same = compareAnalyses(legacy, legacy);
    expect(same.headers.some((line) => line.change === "same")).toBe(true);
  });

  it("recovers corrupt history, quota names, and a full list", () => {
    expect(readHistory(null).available).toBe(false);
    expect(writeHistory(null, []).reason).toBe("unavailable");
    expect(pushHistory(null, entryFromAnalysis(analyzeSample(SAMPLES[0]!))).saved).toBe(false);
    expect(deleteHistoryItem(null, "x")).toEqual([]);
    clearHistory(null);

    const badRemove: KeyValueStorage = {
      getItem: () => "{",
      setItem: () => undefined,
      removeItem: () => {
        throw new Error("locked");
      },
    };
    expect(readHistory(badRemove).available).toBe(false);

    const schema: KeyValueStorage = memory();
    schema.setItem("headlatch.history.v1", JSON.stringify({ v: 1, entries: { no: true } }));
    expect(readHistory(schema).recovered).toBe(true);
    schema.setItem(
      "headlatch.history.v1",
      JSON.stringify({ v: 1, entries: [{ id: "x", analysis: null }] }),
    );
    expect(readHistory(schema).recovered).toBe(true);

    const ns: KeyValueStorage = {
      getItem: () => null,
      setItem: () => {
        const error = new Error("ns");
        error.name = "NS_ERROR_DOM_QUOTA_REACHED";
        throw error;
      },
      removeItem: () => undefined,
    };
    expect(writeHistory(ns, []).reason).toBe("quota");
    const dom: KeyValueStorage = {
      getItem: () => null,
      setItem: () => {
        throw new DOMException("full", "QuotaExceededError");
      },
      removeItem: () => undefined,
    };
    expect(writeHistory(dom, []).reason).toBe("quota");
    const stringy: KeyValueStorage = {
      getItem: () => null,
      setItem: () => {
        throw "nope";
      },
      removeItem: () => undefined,
    };
    expect(writeHistory(stringy, []).reason).toBe("unavailable");

    const storage = memory();
    const analysis = analyzeSample(SAMPLES[4]!);
    let last: HistoryEntry[] = [];
    for (let index = 0; index < 26; index += 1) {
      const entry = entryFromAnalysis(analysis);
      entry.id = `id-${index}`;
      last = pushHistory(storage, entry).entries;
    }
    expect(last).toHaveLength(25);
    expect(deleteHistoryItem(storage, "id-25")).toHaveLength(24);
    const throwing: KeyValueStorage = {
      getItem: () => null,
      setItem: () => undefined,
      removeItem: () => {
        throw new Error("private");
      },
    };
    clearHistory(throwing);
    const sampled = entryFromAnalysis(analysis, "marketing-site");
    expect(sampled.id).toBe("sample:marketing-site");
  });
});

function memory(): KeyValueStorage {
  const data = new Map<string, string>();
  return {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
    removeItem: (key) => {
      data.delete(key);
    },
  };
}

describe("live scan edges", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("maps request errors, timeouts, blocks, and empty DNS", async () => {
    let ticks = 0;
    const clock = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] }),
      now: () => {
        ticks += 1;
        return ticks === 1 ? 0 : 20_000;
      },
      transport: publicTransport,
    });
    expect(clock.error?.code).toBe("timeout");
    expect(clock.analysis).toBeNull();

    const emptyDns = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: [], v6: [] }),
      transport: publicTransport,
    });
    expect(emptyDns.error?.code).toBe("dns");

    const thrown = await runLiveScan("https://example.com/", {
      resolve: async () => {
        throw new ScanError("dns");
      },
      transport: publicTransport,
    });
    expect(thrown.error?.code).toBe("dns");

    const generic = await runLiveScan("https://example.com/", {
      resolve: async () => {
        throw new Error("boom");
      },
      transport: publicTransport,
    });
    expect(generic.error?.code).toBe("dns");

    const network = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] }),
      transport: async () => {
        throw new Error("reset");
      },
    });
    expect(network.error?.code).toBe("network");

    const blocked = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] }),
      transport: async () => ({
        status: 403,
        statusText: "Forbidden",
        httpVersion: "HTTP/1.1",
        headers: [],
        tls: null,
        elapsedMs: 2,
        bodyAborted: false,
      }),
    });
    expect(blocked.error?.code).toBe("blocked");
    expect(blocked.analysis?.partial).toBe(true);

    const badLocation = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] }),
      transport: async () => ({
        status: 302,
        statusText: "Found",
        httpVersion: "HTTP/1.1",
        headers: [{ name: "Location", value: "http://[" }],
        tls: null,
        elapsedMs: 2,
        bodyAborted: false,
      }),
    });
    expect(badLocation.error?.code).toBe("invalid");

    const methods: string[] = [];
    const fallback = await runLiveScan("https://example.com/", {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] }),
      transport: async (request) => {
        methods.push(request.method);
        return {
          status: request.method === "HEAD" ? 501 : 200,
          statusText: "OK",
          httpVersion: "",
          headers: [],
          tls: null,
          elapsedMs: 1,
          bodyAborted: false,
        };
      },
    });
    expect(methods).toEqual(["HEAD", "GET"]);
    expect(fallback.analysis?.hops[0]?.protocol).toBe("");

    const small = await consumeBody(
      (async function* () {
        yield new Uint8Array(8);
      })(),
      100,
      () => undefined,
    );
    expect(small.aborted).toBe(false);
  });

  it("resolves DNS and reads TLS metadata", async () => {
    vi.spyOn(dns, "resolve4").mockRejectedValue(
      Object.assign(new Error("no"), { code: "ENOTFOUND" }),
    );
    vi.spyOn(dns, "resolve6").mockResolvedValue(["2606:4700::1111"]);
    await expect(defaultResolve("example.com")).resolves.toEqual({
      v4: [],
      v6: ["2606:4700::1111"],
    });
    vi.spyOn(dns, "resolve4").mockRejectedValue(
      Object.assign(new Error("no"), { code: "ENODATA" }),
    );
    vi.spyOn(dns, "resolve6").mockRejectedValue(
      Object.assign(new Error("x"), { code: "ESERVFAIL" }),
    );
    await expect(defaultResolve("example.com")).resolves.toEqual({ v4: [], v6: [] });
    vi.spyOn(dns, "resolve4").mockRejectedValue(
      Object.assign(new Error("again"), { code: "EAI_AGAIN" }),
    );
    vi.spyOn(dns, "resolve6").mockRejectedValue(new Error("fatal"));
    await expect(defaultResolve("example.com")).rejects.toBeInstanceOf(ScanError);
    vi.spyOn(dns, "resolve4").mockRejectedValue(new Error("fatal4"));
    vi.spyOn(dns, "resolve6").mockResolvedValue([]);
    await expect(defaultResolve("example.com")).rejects.toBeInstanceOf(ScanError);

    expect(tlsFromSocket(null)).toBeNull();
    const future = new Date(Date.now() + 10 * 86_400_000).toUTCString();
    const info = tlsFromSocket({
      getProtocol: () => "TLSv1.3",
      getPeerCertificate: () => ({
        subject: { CN: "example.com" },
        issuer: { O: "Example" },
        valid_to: future,
      }),
    } as unknown as import("node:tls").TLSSocket);
    expect(info?.protocol).toBe("TLSv1.3");
    expect(info?.subject).toBe("example.com");
    expect(info?.daysRemaining).toBeGreaterThan(0);
    const issuerCn = tlsFromSocket({
      getProtocol: () => null,
      getPeerCertificate: () => ({ subject: {}, issuer: { CN: "Only CN" }, valid_to: "nope" }),
    } as unknown as import("node:tls").TLSSocket);
    expect(issuerCn?.issuer).toBe("Only CN");
    expect(issuerCn?.daysRemaining).toBeNull();
    expect(
      tlsFromSocket({ getPeerCertificate: () => null } as unknown as import("node:tls").TLSSocket),
    ).toBeNull();
  });

  it("talks to a local server and classifies API errors", async () => {
    const server = http.createServer((req, res) => {
      if (req.url === "/hang") return;
      if (req.url === "/reset") {
        req.socket.destroy();
        return;
      }
      if (req.method === "HEAD") {
        res.writeHead(200, { "X-Head": "yes" });
        res.end();
        return;
      }
      res.writeHead(200, { "X-Get": "yes" });
      res.end("ok");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const transport = createNodeTransport();
    const head = await transport({
      method: "HEAD",
      url: new URL(`http://127.0.0.1:${port}/`),
      ip: "127.0.0.1",
      hostname: "127.0.0.1",
      port,
      timeoutMs: 2000,
    });
    expect(head.status).toBe(200);
    expect(head.bodyAborted).toBe(false);
    const get = await transport({
      method: "GET",
      url: new URL(`http://127.0.0.1:${port}/file`),
      ip: "127.0.0.1",
      hostname: "app.example",
      port,
      timeoutMs: 2000,
    });
    expect(get.status).toBe(200);
    await expect(
      transport({
        method: "GET",
        url: new URL(`http://127.0.0.1:${port}/hang`),
        ip: "127.0.0.1",
        hostname: "127.0.0.1",
        port,
        timeoutMs: 40,
      }),
    ).rejects.toMatchObject({ code: "timeout" });
    await expect(
      transport({
        method: "GET",
        url: new URL(`http://127.0.0.1:${port}/reset`),
        ip: "127.0.0.1",
        hostname: "127.0.0.1",
        port,
        timeoutMs: 1000,
      }),
    ).rejects.toBeInstanceOf(ScanError);
    await expect(
      transport({
        method: "GET",
        url: new URL(`https://127.0.0.1:${port}/`),
        ip: "127.0.0.1",
        hostname: "127.0.0.1",
        port,
        timeoutMs: 1000,
      }),
    ).rejects.toBeInstanceOf(ScanError);
    server.close();

    const deps = {
      resolve: async () => ({ v4: ["93.184.216.34"], v6: [] as string[] }),
      transport: publicTransport,
    };
    const denied = await handleScanRequest(fakeRequest({ method: "GET" }));
    expect(denied.status).toBe(405);
    expect(denied.headers.get("allow")).toBe("POST");
    const body = (await denied.json()) as { ok: boolean };
    expect(body.ok).toBe(false);
    expect(
      (await handleScanRequest(fakeRequest({ headers: { "content-length": "9000" }, text: "{}" })))
        .status,
    ).toBe(413);
    expect(
      (await handleScanRequest(fakeRequest({ text: async () => Promise.reject(new Error("x")) })))
        .status,
    ).toBe(400);
    expect((await handleScanRequest(fakeRequest({ text: "x".repeat(9000) }))).status).toBe(413);
    expect((await handleScanRequest(fakeRequest({ text: "not-json" }))).status).toBe(400);
    expect((await handleScanRequest(fakeRequest({ text: "null" }))).status).toBe(400);
    expect((await handleScanRequest(fakeRequest({ text: '{"url":1}' }))).status).toBe(400);
    expect((await handleScanRequest(fakeRequest({ text: '{"url":"  "}' }))).status).toBe(400);
    const blockedApi = await handleScanRequest(
      fakeRequest({
        headers: { "x-forwarded-for": "198.51.100.8, 1.1.1.1" },
        text: JSON.stringify({ url: "http://127.0.0.1/" }),
      }),
    );
    expect(blockedApi.status).toBe(400);
    const ok = await handleScanRequest(
      fakeRequest({
        headers: { "x-forwarded-for": "198.51.100.9" },
        text: JSON.stringify({ url: "https://example.com/" }),
      }),
      deps,
    );
    expect(ok.status).toBe(200);
    const down = await handleScanRequest(
      fakeRequest({
        headers: { "x-forwarded-for": "198.51.100.10" },
        text: JSON.stringify({ url: "https://example.com/" }),
      }),
      {
        resolve: async () => ({ v4: [], v6: [] }),
        transport: publicTransport,
      },
    );
    expect(down.status).toBe(502);
    let limited = 200;
    for (let index = 0; index < 21; index += 1) {
      const response = await handleScanRequest(
        fakeRequest({
          headers: { "x-forwarded-for": "198.51.100.50" },
          text: JSON.stringify({ url: "http://127.0.0.1" }),
        }),
      );
      limited = response.status;
    }
    expect(limited).toBe(429);
  });
});
