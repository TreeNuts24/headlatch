import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { buildAnalysis } from "@/lib/fixes";
import type { Analysis, FriendlyError, Hop, RawHeader, TlsInfo } from "@/lib/hl-types";
import {
  assessUrl,
  canonicalUrl,
  classifyIp,
  friendlyError,
  scanRateLimiter,
  ScanError,
  type AssessedUrl,
} from "@/lib/ssrf";

export const SCAN_UA = "Headlatch/1.0 (+header inspector; educational)";
export const MAX_BODY = 64 * 1024;
export const MAX_REQUEST = 8 * 1024;
export const MAX_HOPS = 5;
export const TOTAL_TIMEOUT_MS = 10_000;
export const HOP_TIMEOUT_MS = 5_000;

export type ResolveFn = (hostname: string) => Promise<{ v4: string[]; v6: string[] }>;

export type TransportRequest = {
  method: "HEAD" | "GET";
  url: URL;
  ip: string;
  hostname: string;
  port: number;
  timeoutMs: number;
};

export type TransportResponse = {
  status: number;
  statusText: string;
  httpVersion: string;
  headers: RawHeader[];
  tls: TlsInfo | null;
  elapsedMs: number;
  bodyAborted: boolean;
};

export type Transport = (request: TransportRequest) => Promise<TransportResponse>;

export type LiveDeps = {
  resolve?: ResolveFn;
  transport?: Transport;
  now?: () => number;
};

export type LiveResult = {
  ok: boolean;
  error: FriendlyError | null;
  analysis: Analysis | null;
};

export async function consumeBody(
  stream: AsyncIterable<Uint8Array>,
  maxBytes: number,
  destroy: () => void,
): Promise<{ aborted: boolean; bytes: number }> {
  let bytes = 0;
  for await (const chunk of stream) {
    bytes += chunk.byteLength;
    if (bytes > maxBytes) {
      destroy();
      return { aborted: true, bytes: maxBytes };
    }
  }
  return { aborted: false, bytes };
}

export async function defaultResolve(hostname: string): Promise<{ v4: string[]; v6: string[] }> {
  const ignore = (error: unknown) => {
    const code = (error as { code?: string }).code;
    if (
      code === "ENODATA" ||
      code === "ENOTFOUND" ||
      code === "ESERVFAIL" ||
      code === "EAI_AGAIN"
    ) {
      return [] as string[];
    }
    throw error;
  };
  try {
    const [v4, v6] = await Promise.all([
      dns.resolve4(hostname).catch(ignore),
      dns.resolve6(hostname).catch(ignore),
    ]);
    return { v4, v6 };
  } catch {
    throw new ScanError("dns");
  }
}

export function tlsFromSocket(socket: tls.TLSSocket | null): TlsInfo | null {
  if (!socket || typeof socket.getProtocol !== "function") return null;
  const protocol = socket.getProtocol();
  const cert = socket.getPeerCertificate?.();
  const subject =
    cert && typeof cert === "object" && "subject" in cert
      ? String((cert.subject as { CN?: string }).CN ?? "")
      : "";
  const issuer =
    cert && typeof cert === "object" && "issuer" in cert
      ? String((cert.issuer as { O?: string }).O ?? (cert.issuer as { CN?: string }).CN ?? "")
      : "";
  let days: number | null = null;
  const validTo = cert && "valid_to" in cert ? String(cert.valid_to ?? "") : "";
  if (validTo) {
    const expiry = Date.parse(validTo);
    if (!Number.isNaN(expiry)) days = Math.floor((expiry - Date.now()) / 86_400_000);
  }
  return {
    protocol: protocol ?? null,
    subject: subject || null,
    issuer: issuer || null,
    daysRemaining: days,
    bestEffort: true,
  };
}

export function createNodeTransport(): Transport {
  return async (request) => {
    const started = Date.now();
    const lib = request.url.protocol === "https:" ? https : http;
    const path = `${request.url.pathname}${request.url.search}`;
    const hostHeader =
      request.port === 80 || request.port === 443
        ? request.hostname
        : `${request.hostname}:${request.port}`;
    return await new Promise<TransportResponse>((resolve, reject) => {
      let settled = false;
      const finish = (value: TransportResponse) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const fail = (error: unknown) => {
        if (settled) return;
        settled = true;
        reject(error);
      };
      const req = lib.request(
        {
          host: request.ip,
          port: request.port,
          method: request.method,
          path: path || "/",
          headers: {
            Host: hostHeader,
            "User-Agent": SCAN_UA,
            Accept: "*/*",
            Connection: "close",
          },
          servername: request.url.protocol === "https:" ? request.hostname : undefined,
          rejectUnauthorized: true,
          timeout: request.timeoutMs,
          setHost: false,
        },
        (res) => {
          const headers: RawHeader[] = [];
          const raw = res.rawHeaders;
          for (let index = 0; index < raw.length; index += 2) {
            headers.push({ name: raw[index] ?? "", value: raw[index + 1] ?? "" });
          }
          const socket = res.socket instanceof tls.TLSSocket ? res.socket : null;
          const tlsInfo = tlsFromSocket(socket);
          if (request.method === "HEAD") {
            res.resume();
            finish({
              status: res.statusCode ?? 0,
              statusText: res.statusMessage ?? "",
              httpVersion: res.httpVersion ? `HTTP/${res.httpVersion}` : "HTTP/1.1",
              headers,
              tls: tlsInfo,
              elapsedMs: Date.now() - started,
              bodyAborted: false,
            });
            return;
          }
          void consumeBody(res, MAX_BODY, () => {
            res.destroy();
          }).then((body) => {
            finish({
              status: res.statusCode ?? 0,
              statusText: res.statusMessage ?? "",
              httpVersion: res.httpVersion ? `HTTP/${res.httpVersion}` : "HTTP/1.1",
              headers,
              tls: tlsInfo,
              elapsedMs: Date.now() - started,
              bodyAborted: body.aborted,
            });
          });
        },
      );
      req.on("timeout", () => {
        req.destroy();
        fail(new ScanError("timeout"));
      });
      req.on("error", (error: NodeJS.ErrnoException) => {
        const code = error.code ?? "";
        if (code === "ETIMEDOUT" || (code === "ECONNRESET" && req.destroyed)) {
          fail(new ScanError("timeout"));
          return;
        }
        if (
          code.includes("CERT") ||
          code.includes("TLS") ||
          code.startsWith("ERR_SSL") ||
          code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
          code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
          code === "CERT_HAS_EXPIRED"
        ) {
          fail(new ScanError("tls"));
          return;
        }
        fail(new ScanError("network", error.message));
      });
      req.end();
    });
  };
}

async function resolvePinned(
  hostname: string,
  ipLiteral: string | null,
  resolve: ResolveFn,
): Promise<string> {
  if (ipLiteral) return ipLiteral;
  let looked: { v4: string[]; v6: string[] };
  try {
    looked = await resolve(hostname);
  } catch (error) {
    if (error instanceof ScanError) throw error;
    throw new ScanError("dns");
  }
  const all = [...looked.v4, ...looked.v6];
  if (all.length === 0) throw new ScanError("dns");
  for (const ip of all) {
    if (classifyIp(ip).blocked) throw new ScanError("ssrf");
  }
  return looked.v4[0] ?? looked.v6[0] ?? "";
}

function mapError(error: unknown): FriendlyError {
  if (error instanceof ScanError) return friendlyError(error.code, error.detail);
  return friendlyError("network");
}

export async function runLiveScan(input: string, deps: LiveDeps = {}): Promise<LiveResult> {
  const resolve = deps.resolve ?? defaultResolve;
  const transport = deps.transport ?? createNodeTransport();
  const now = deps.now ?? Date.now;
  const started = now();
  const assessed = assessUrl(input);
  if (!assessed.ok) return { ok: false, error: assessed.error, analysis: null };

  const hops: Hop[] = [];
  const seen = new Set<string>();
  let current: AssessedUrl = assessed;
  let failure: FriendlyError | null = null;

  for (let hopIndex = 0; hopIndex < MAX_HOPS; hopIndex += 1) {
    if (now() - started >= TOTAL_TIMEOUT_MS) {
      failure = friendlyError("timeout");
      break;
    }
    const key = canonicalUrl(current.url.toString());
    if (seen.has(key)) {
      failure = friendlyError("loop");
      break;
    }
    seen.add(key);
    let ip = "";
    try {
      ip = await resolvePinned(current.hostname, current.ipLiteral, resolve);
    } catch (error) {
      failure = mapError(error);
      break;
    }
    if (!ip) {
      failure = friendlyError("dns");
      break;
    }
    const remaining = TOTAL_TIMEOUT_MS - (now() - started);
    const timeoutMs = Math.max(1, Math.min(HOP_TIMEOUT_MS, remaining));
    let method: "HEAD" | "GET" = "HEAD";
    let response: TransportResponse;
    try {
      response = await transport({
        method,
        url: current.url,
        ip,
        hostname: current.hostname,
        port: current.port,
        timeoutMs,
      });
      if (response.status === 405 || response.status === 501) {
        method = "GET";
        response = await transport({
          method,
          url: current.url,
          ip,
          hostname: current.hostname,
          port: current.port,
          timeoutMs,
        });
      }
    } catch (error) {
      failure = mapError(error);
      break;
    }
    const location =
      response.headers.find((header) => header.name.toLowerCase() === "location")?.value ?? null;
    hops.push({
      url: current.url.toString(),
      status: response.status,
      statusText: response.statusText,
      location,
      protocol: response.httpVersion,
      headers: response.headers,
      elapsedMs: response.elapsedMs,
      secure: current.secure,
      tls: response.tls,
    });
    const redirect = response.status >= 300 && response.status < 400 && location;
    if (!redirect) {
      if (response.status === 403 || response.status === 429) {
        failure = friendlyError("blocked");
      }
      break;
    }
    if (hopIndex === MAX_HOPS - 1) {
      failure = friendlyError("redirects");
      break;
    }
    let nextUrl: URL;
    try {
      nextUrl = new URL(location, current.url);
    } catch {
      failure = friendlyError("invalid", "Redirect Location is not a URL.");
      break;
    }
    const next = assessUrl(nextUrl.toString());
    if (!next.ok) {
      failure = next.error;
      break;
    }
    current = next;
  }

  if (hops.length === 0) {
    return { ok: false, error: failure ?? friendlyError("network"), analysis: null };
  }
  const analysis = buildAnalysis(hops, {
    mode: "live",
    label: hops[hops.length - 1]?.url ?? input,
    partial: failure !== null,
  });
  return { ok: failure === null, error: failure, analysis };
}

export function methodNotAllowed(): Response {
  return Response.json(
    { ok: false, error: friendlyError("invalid", "Use POST.") },
    { status: 405, headers: { Allow: "POST" } },
  );
}

export async function handleScanRequest(request: Request, deps: LiveDeps = {}): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed();
  const length = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(length) && length > MAX_REQUEST) {
    return Response.json(
      { ok: false, error: friendlyError("invalid", "Request is too large.") },
      { status: 413 },
    );
  }
  const ipHeader = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  if (!scanRateLimiter.allow(ipHeader)) {
    return Response.json({ ok: false, error: friendlyError("rate") }, { status: 429 });
  }
  let text = "";
  try {
    text = await request.text();
  } catch {
    return Response.json({ ok: false, error: friendlyError("invalid") }, { status: 400 });
  }
  if (text.length > MAX_REQUEST) {
    return Response.json(
      { ok: false, error: friendlyError("invalid", "Request is too large.") },
      { status: 413 },
    );
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return Response.json({ ok: false, error: friendlyError("invalid") }, { status: 400 });
  }
  const url =
    body && typeof body === "object" && "url" in body ? (body as { url?: unknown }).url : undefined;
  if (typeof url !== "string" || !url.trim()) {
    return Response.json(
      { ok: false, error: friendlyError("invalid", "Provide a url string.") },
      { status: 400 },
    );
  }
  const result = await runLiveScan(url, deps);
  const status = result.ok
    ? 200
    : result.error?.code === "ssrf" || result.error?.code === "invalid"
      ? 400
      : 502;
  return Response.json(result, { status });
}
