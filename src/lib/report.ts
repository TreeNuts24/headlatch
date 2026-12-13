import { RUBRIC_VERSION, type Analysis, type Finding } from "@/lib/hl-types";

export const REPORT_SCHEMA = "headlatch.report.v1";

export function toJsonReport(analysis: Analysis): string {
  return JSON.stringify(
    {
      schema: REPORT_SCHEMA,
      rubricVersion: RUBRIC_VERSION,
      grade: analysis.grade,
      score: analysis.score,
      penaltyScore: analysis.penaltyScore,
      bonusesApplied: analysis.bonusesApplied,
      label: analysis.label,
      finalUrl: analysis.finalUrl,
      mode: analysis.mode,
      partial: analysis.partial,
      limitations: analysis.limitations,
      categories: analysis.categories,
      topFixes: analysis.topFixes,
      findings: analysis.findings,
      hops: analysis.hops.map((hop) => ({
        url: hop.url,
        status: hop.status,
        statusText: hop.statusText,
        location: hop.location,
        protocol: hop.protocol,
        secure: hop.secure,
        elapsedMs: hop.elapsedMs,
        tls: hop.tls,
        headers: hop.headers,
      })),
      cookies: analysis.cookies.map((cookie) => ({
        name: cookie.name,
        secure: cookie.secure,
        httpOnly: cookie.httpOnly,
        sameSite: cookie.sameSite,
        domain: cookie.domain,
        path: cookie.path,
        prefix: cookie.prefix,
      })),
    },
    null,
    2,
  );
}

function line(finding: Finding): string {
  const delta =
    finding.kind === "bonus"
      ? `+${finding.scoreDelta}`
      : finding.scoreDelta === 0
        ? "0"
        : String(finding.scoreDelta);
  return `- **${finding.severity}** ${finding.title} (${delta}). ${finding.why} Evidence: \`${finding.evidence}\`. Fix: ${finding.fix}`;
}

export function toMarkdown(analysis: Analysis): string {
  const categories = analysis.categories
    .map((category) => `${category.label} ${category.score}`)
    .join(" · ");
  const hops = analysis.hops
    .map(
      (hop, index) =>
        `${index + 1}. ${hop.status || "—"} ${hop.url}${hop.location ? ` → ${hop.location}` : ""}`,
    )
    .join("\n");
  return [
    `# Headlatch report`,
    ``,
    `Grade **${analysis.grade}** (${analysis.score}). Rubric ${analysis.rubricVersion}.`,
    ``,
    `Target: ${analysis.finalUrl || analysis.label}`,
    ``,
    categories,
    ``,
    analysis.limitations,
    ``,
    `## Redirects`,
    ``,
    hops || "No hops.",
    ``,
    `## Findings`,
    ``,
    analysis.findings.map((finding) => line(finding)).join("\n"),
    ``,
    `## Top fixes`,
    ``,
    analysis.topFixes.length
      ? analysis.topFixes
          .map(
            (fix) =>
              `- ${fix.title}: ${fix.projectedGrade} (${fix.delta >= 0 ? "+" : ""}${fix.delta})`,
          )
          .join("\n")
      : "None.",
    ``,
  ].join("\n");
}
