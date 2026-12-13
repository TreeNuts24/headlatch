import type { Finding, Hop } from "@/lib/hl-types";
import { headerIndex } from "@/lib/headers-parse";

const CORS_REF =
  "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin";

export function corsFindings(hop: Hop): Finding[] {
  const index = headerIndex(hop.headers);
  const origin = index.get("access-control-allow-origin");
  if (!origin) return [];
  const credentials =
    (index.get("access-control-allow-credentials") ?? "").toLowerCase() === "true";
  const methods = index.get("access-control-allow-methods") ?? "";
  const allowHeaders = index.get("access-control-allow-headers") ?? "";
  const vary = (index.get("vary") ?? "").toLowerCase();
  const findings: Finding[] = [];
  const trimmed = origin.trim();

  if (trimmed === "*" && credentials) {
    findings.push({
      id: "cors-wildcard-credentials",
      title: "CORS wildcard combined with credentials",
      severity: "critical",
      scoreDelta: -25,
      kind: "penalty",
      evidence: `Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true`,
      why: "Browsers reject this pair, but it signals a broken CORS config that often reflects the caller origin in other responses.",
      fix: "Never combine * with credentials. Echo a specific allow-listed origin, or drop credentials.",
      reference: CORS_REF,
      category: "cors",
    });
  } else if (trimmed === "*") {
    findings.push({
      id: "cors-wildcard",
      title: "CORS allows any origin",
      severity: "medium",
      scoreDelta: -10,
      kind: "penalty",
      evidence: "Access-Control-Allow-Origin: *",
      why: "Any website can read this response from a visitor's browser. That is fine for truly public data and risky for anything else.",
      fix: "Allow specific origins if the response is not public.",
      reference: CORS_REF,
      category: "cors",
    });
  } else if (trimmed.toLowerCase() === "null") {
    findings.push({
      id: "cors-null",
      title: "CORS allows the null origin",
      severity: "high",
      scoreDelta: -15,
      kind: "penalty",
      evidence: "Access-Control-Allow-Origin: null",
      why: "Sandboxed iframes and file origins send Origin: null. Allowing it is close to allowing anyone.",
      fix: "Remove the null origin from the allow-list.",
      reference: CORS_REF,
      category: "cors",
    });
  } else if (credentials) {
    findings.push({
      id: "cors-reflected-credentials",
      title: "Credentialed CORS uses a specific origin",
      severity: "high",
      scoreDelta: -15,
      kind: "penalty",
      evidence: `Access-Control-Allow-Origin: ${trimmed}`,
      why: "If this origin is reflected from the request rather than a fixed allow-list, any site can make authenticated calls.",
      fix: "Compare the request origin to a server-side allow-list. Always send Vary: Origin.",
      reference: CORS_REF,
      category: "cors",
    });
  }

  const methodList = methods
    .split(",")
    .map((item) => item.trim().toUpperCase())
    .filter(Boolean);
  const permissive =
    methodList.includes("*") ||
    methodList.includes("DELETE") ||
    methodList.includes("PUT") ||
    methodList.includes("PATCH") ||
    methodList.length > 4;
  if (permissive) {
    findings.push({
      id: "cors-methods",
      title: "CORS methods are very open",
      severity: "low",
      scoreDelta: -5,
      kind: "penalty",
      evidence: `Access-Control-Allow-Methods: ${methods}`,
      why: "Allowing every method, including writes, from the browser expands what a hostile page can attempt.",
      fix: "Allow only the methods this endpoint actually serves.",
      reference: CORS_REF,
      category: "cors",
    });
  }

  if (allowHeaders.trim() === "*" || allowHeaders.toLowerCase().includes("authorization")) {
    findings.push({
      id: "cors-headers",
      title: "CORS request headers are broad",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: `Access-Control-Allow-Headers: ${allowHeaders || "*"}`,
      why: "A wide Allow-Headers list, especially Authorization, is worth a second look next to Allow-Credentials.",
      fix: "Allow only the request headers the client sends.",
      reference: CORS_REF,
      category: "cors",
    });
  }

  if (trimmed !== "*" && !vary.includes("origin")) {
    findings.push({
      id: "cors-vary",
      title: "Dynamic CORS origin is missing Vary: Origin",
      severity: "info",
      scoreDelta: 0,
      kind: "note",
      evidence: `Access-Control-Allow-Origin: ${trimmed}`,
      why: "Caches can store one origin's CORS response and replay it to another origin without Vary: Origin.",
      fix: "Add Origin to Vary whenever Access-Control-Allow-Origin is not a fixed star.",
      reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary",
      category: "cors",
    });
  }

  return findings;
}
