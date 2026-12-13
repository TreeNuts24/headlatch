import { Link } from "@tanstack/react-router";
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Download,
  Info,
  Minus,
  Plus,
  Printer,
  ShieldCheck,
} from "lucide-react";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import {
  applicableFixes,
  generateFixes,
  projectFixes,
  topFixSummary,
  type PlatformId,
} from "@/lib/fixes";
import type { Analysis, Finding, Severity } from "@/lib/hl-types";
import { toJsonReport, toMarkdown } from "@/lib/report";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info", "pass"];

const TONE: Record<Severity, string> = {
  critical: "bg-critical-bg text-critical",
  high: "bg-high-bg text-high",
  medium: "bg-medium-bg text-medium",
  low: "bg-low-bg text-low",
  info: "bg-info-bg text-info",
  pass: "bg-pass-bg text-pass",
};

function Icon({ severity }: { severity: Severity }) {
  const className = "size-4 shrink-0";
  if (severity === "critical") return <AlertOctagon className={className} aria-hidden="true" />;
  if (severity === "high" || severity === "medium")
    return <AlertTriangle className={className} aria-hidden="true" />;
  if (severity === "pass") return <ShieldCheck className={className} aria-hidden="true" />;
  return <Info className={className} aria-hidden="true" />;
}

async function copyText(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    try {
      const area = document.createElement("textarea");
      area.value = value;
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand("copy");
      area.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

function download(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function GradeCard({ analysis }: { analysis: Analysis }) {
  const critical = analysis.findings.filter((finding) => finding.severity === "critical").length;
  const high = analysis.findings.filter((finding) => finding.severity === "high").length;
  const medium = analysis.findings.filter((finding) => finding.severity === "medium").length;
  const summary = useMemo(() => topFixSummary(analysis), [analysis]);
  return (
    <section
      aria-label={`Grade ${analysis.grade}`}
      className="min-w-0 max-w-full rounded-xl border border-border bg-surface p-4"
    >
      <div className="flex items-start gap-4">
        <Link
          to="/rubric"
          className="grid h-16 w-16 shrink-0 place-items-center rounded-lg bg-accent text-2xl font-semibold text-accent-fg"
          aria-label={`${analysis.grade}: grade, see how scoring works`}
        >
          {analysis.grade}
        </Link>
        <div className="min-w-0">
          <p className="font-semibold wrap">{analysis.label}</p>
          <p className="text-sm text-muted">
            Score {analysis.score}
            {analysis.bonusesApplied ? " with bonuses" : ""}. {analysis.hops.length} hop
            {analysis.hops.length === 1 ? "" : "s"}.
          </p>
          <p className="text-sm text-muted">
            {critical} critical, {high} high, {medium} medium.
          </p>
          <p className="text-sm">{summary}</p>
        </div>
      </div>
      <div
        className="mt-3 flex min-w-0 max-w-full flex-wrap gap-2"
        role="list"
        aria-label="Category scores"
      >
        {analysis.categories.map((category) => (
          <p
            key={category.id}
            role="listitem"
            className="rounded-full border border-border bg-chip px-3 py-1 text-sm"
          >
            {category.label} {category.score}
          </p>
        ))}
      </div>
      <p className="mt-2 text-sm text-muted">{analysis.limitations}</p>
    </section>
  );
}

export function EmptyGrade() {
  return (
    <section
      aria-label="Grade"
      className="rounded-xl border border-dashed border-border bg-surface p-4"
    >
      <div className="flex items-center gap-4">
        <p className="grid h-16 w-16 shrink-0 place-items-center rounded-lg border border-border text-2xl font-semibold">
          —
        </p>
        <div>
          <p className="font-semibold">No scan yet</p>
          <p className="text-sm text-muted">
            Pick a sample or scan a URL you are allowed to test. The grade and summary land here.
          </p>
        </div>
      </div>
    </section>
  );
}

function FindingItem({ finding, bonusesApplied }: { finding: Finding; bonusesApplied: boolean }) {
  const open = finding.severity === "critical" || finding.severity === "high";
  const delta =
    finding.kind === "bonus" && !bonusesApplied
      ? `+${finding.scoreDelta} not applied`
      : finding.scoreDelta > 0
        ? `+${finding.scoreDelta}`
        : String(finding.scoreDelta);
  return (
    <details className="border-b border-border py-2" open={open}>
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2">
        <ChevronDown className="size-4 shrink-0" aria-hidden="true" />
        <Icon severity={finding.severity} />
        <span
          className={`rounded px-2 py-0.5 text-xs font-semibold uppercase ${TONE[finding.severity]}`}
        >
          {finding.severity}
        </span>
        <span className="min-w-0 flex-1 wrap text-sm font-medium">{finding.title}</span>
        <span className="text-xs text-muted">{delta}</span>
      </summary>
      <div className="space-y-2 pb-2 pl-6 text-sm">
        <p>{finding.why}</p>
        <p>
          <span className="font-medium">Evidence. </span>
          <code className="mono wrap">{finding.evidence}</code>
        </p>
        <p>
          <span className="font-medium">Fix. </span>
          {finding.fix}
        </p>
        <p>
          <a
            className="inline-flex min-h-11 items-center text-link underline"
            href={finding.reference}
          >
            Reference
          </a>
        </p>
      </div>
    </details>
  );
}

type TabItem = { id: string; label: string };

function TabStrip({
  label,
  tabs,
  active,
  onSelect,
  idPrefix,
}: {
  label: string;
  tabs: readonly TabItem[];
  active: string;
  onSelect: (id: string) => void;
  idPrefix: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ left: false, right: false });
  const tabKey = tabs.map((tab) => tab.id).join("|");

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const next = {
        left: el.scrollLeft > 2,
        right: el.scrollLeft + el.clientWidth < el.scrollWidth - 2,
      };
      setEdges((current) =>
        current.left === next.left && current.right === next.right ? current : next,
      );
    };
    update();
    const selected = el.querySelector<HTMLElement>('[aria-selected="true"]');
    selected?.scrollIntoView({ block: "nearest", inline: "nearest" });
    const observer = new ResizeObserver(update);
    observer.observe(el);
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      observer.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, [active, tabKey]);

  function onKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    const index = tabs.findIndex((tab) => tab.id === active);
    if (index < 0) return;
    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault();
    const id = tabs[next]?.id;
    if (!id) return;
    onSelect(id);
    const buttons = ref.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    buttons?.[next]?.focus();
  }

  return (
    <div className="relative min-w-0 max-w-full">
      <div
        ref={ref}
        role="tablist"
        aria-label={label}
        className="no-print flex min-w-0 max-w-full gap-2 overflow-x-auto max-[420px]:flex-wrap max-[420px]:overflow-x-visible"
        onKeyDown={onKeyDown}
      >
        {tabs.map((tab) => {
          const selected = tab.id === active;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              id={`${idPrefix}-tab-${tab.id}`}
              aria-selected={selected}
              aria-controls={selected ? `${idPrefix}-panel-${tab.id}` : undefined}
              tabIndex={selected ? 0 : -1}
              className={`min-h-11 shrink-0 rounded-full border px-3 text-sm ${selected ? "border-accent bg-accent text-accent-fg" : "border-border bg-surface"}`}
              onClick={() => onSelect(tab.id)}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      {edges.left ? (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 left-0 w-6 bg-gradient-to-r from-bg to-transparent max-[420px]:hidden"
        />
      ) : null}
      {edges.right ? (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 right-0 w-6 bg-gradient-to-l from-bg to-transparent max-[420px]:hidden"
        />
      ) : null}
    </div>
  );
}

export function ReportView({ analysis }: { analysis: Analysis }) {
  const [picked, setPicked] = useState<string[]>([]);
  const [tab, setTab] = useState<PlatformId>("nginx");
  const [copied, setCopied] = useState<string | null>(null);
  const [panel, setPanel] = useState<
    "findings" | "headers" | "cookies" | "csp" | "redirects" | "fixes"
  >("findings");
  const projected = useMemo(
    () =>
      picked.length
        ? projectFixes(analysis.hops, picked, { mode: analysis.mode, label: analysis.label })
        : null,
    [analysis, picked],
  );
  const fixes = useMemo(() => generateFixes(analysis), [analysis]);
  const active = fixes.find((item) => item.id === tab) ?? fixes[0];
  const sorted = [...analysis.findings].sort(
    (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity),
  );

  async function onCopy(id: string, value: string) {
    const ok = await copyText(value);
    setCopied(ok ? id : null);
  }

  const panels = [
    ["findings", "Findings"],
    ["headers", "Headers"],
    ["cookies", "Cookies"],
    ["csp", "CSP"],
    ["redirects", "Redirects"],
    ["fixes", "Fixes"],
  ] as const;

  return (
    <div className="min-w-0 space-y-4">
      <GradeCard analysis={analysis} />
      {projected ? (
        <p className="rounded-lg border border-border bg-surface px-3 py-2 text-sm" role="status">
          Projected grade {projected.grade} ({projected.score}), was {analysis.grade} (
          {analysis.score}).
        </p>
      ) : null}
      <TabStrip
        label="Report sections"
        idPrefix="report"
        active={panel}
        onSelect={(id) => setPanel(id as typeof panel)}
        tabs={panels.map(([id, label]) => ({ id, label }))}
      />
      {panel === "findings" ? (
        <section
          role="tabpanel"
          id="report-panel-findings"
          aria-labelledby="report-tab-findings"
          className="rounded-xl border border-border bg-surface px-3"
        >
          {sorted.map((finding) => (
            <FindingItem
              key={finding.id}
              finding={finding}
              bonusesApplied={analysis.bonusesApplied}
            />
          ))}
        </section>
      ) : null}
      {panel === "headers" ? (
        <section
          role="tabpanel"
          id="report-panel-headers"
          aria-labelledby="report-tab-headers"
          className="max-w-full overflow-x-auto rounded-xl border border-border bg-surface"
          tabIndex={0}
        >
          <table className="w-full text-left text-sm">
            <caption className="px-3 py-2 text-left font-medium">Final response headers</caption>
            <thead>
              <tr className="border-b border-border">
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Value</th>
              </tr>
            </thead>
            <tbody>
              {(analysis.hops[analysis.hops.length - 1]?.headers ?? []).map((header, index) => (
                <tr key={`${header.name}-${index}`} className="border-b border-border align-top">
                  <th className="px-3 py-2 font-medium whitespace-nowrap">{header.name}</th>
                  <td className="mono wrap px-3 py-2">{header.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}
      {panel === "cookies" ? (
        <section
          role="tabpanel"
          id="report-panel-cookies"
          aria-labelledby="report-tab-cookies"
          className="space-y-3"
        >
          {analysis.cookies.length === 0 ? (
            <p className="text-sm text-muted">No Set-Cookie headers.</p>
          ) : null}
          {analysis.cookies.map((cookie) => (
            <article key={cookie.raw} className="rounded-xl border border-border bg-surface p-3">
              <h3 className="font-medium wrap">{cookie.name}</h3>
              <div className="mt-2 flex flex-wrap gap-2">
                {cookie.chips.map((chip) => (
                  <span
                    key={chip.label}
                    className={`inline-flex min-h-11 items-center gap-1 rounded-full px-3 text-sm ${chip.ok ? "bg-pass-bg text-pass" : "bg-high-bg text-high"}`}
                  >
                    {chip.ok ? (
                      <Check className="size-4" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="size-4" aria-hidden="true" />
                    )}
                    {chip.label}: {chip.ok ? "ok" : "check"}
                    <span className="sr-only">{chip.detail}</span>
                  </span>
                ))}
              </div>
            </article>
          ))}
        </section>
      ) : null}
      {panel === "csp" ? (
        <section
          role="tabpanel"
          id="report-panel-csp"
          aria-labelledby="report-tab-csp"
          className="rounded-xl border border-border bg-surface p-3"
        >
          {!analysis.csp ? (
            <p className="text-sm text-muted">No Content-Security-Policy header.</p>
          ) : null}
          {analysis.csp?.directives.map((directive) => (
            <div key={directive.name} className="border-b border-border py-2">
              <p className="font-medium">{directive.name}</p>
              <div className="mt-1 flex flex-wrap gap-2">
                {directive.sources.map((source) => (
                  <span
                    key={source.value}
                    className="mono inline-flex min-h-11 items-center rounded-full bg-chip px-3 text-xs"
                  >
                    {source.value} ({source.badge})
                  </span>
                ))}
              </div>
            </div>
          ))}
        </section>
      ) : null}
      {panel === "redirects" ? (
        <div role="tabpanel" id="report-panel-redirects" aria-labelledby="report-tab-redirects">
          <ol aria-label="Redirect timeline" className="space-y-2">
            {analysis.hops.map((hop, index) => (
              <li
                key={`${hop.url}-${index}`}
                className="rounded-xl border border-border bg-surface p-3 text-sm"
              >
                <p className="font-medium">
                  Hop {index + 1}: {hop.status || "—"} {hop.statusText}
                </p>
                <p className="mono wrap">{hop.url}</p>
                {hop.location ? <p className="wrap">Location: {hop.location}</p> : null}
                <p className="text-muted">
                  {hop.protocol} · {hop.secure ? "HTTPS" : "HTTP"} · {hop.elapsedMs} ms
                  {hop.tls?.protocol ? ` · ${hop.tls.protocol} (best effort)` : ""}
                </p>
              </li>
            ))}
          </ol>
        </div>
      ) : null}
      {panel === "fixes" ? (
        <section
          role="tabpanel"
          id="report-panel-fixes"
          aria-labelledby="report-tab-fixes"
          className="space-y-3"
        >
          <fieldset className="rounded-xl border border-border bg-surface p-3">
            <legend className="px-1 text-sm font-medium">Apply fixes and re-score</legend>
            <div className="mt-2 grid gap-2">
              {applicableFixes(analysis).map((choice) => (
                <label key={choice.id} className="flex min-h-11 items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="size-4"
                    checked={picked.includes(choice.id)}
                    onChange={() =>
                      setPicked((current) =>
                        current.includes(choice.id)
                          ? current.filter((id) => id !== choice.id)
                          : [...current, choice.id],
                      )
                    }
                  />
                  {choice.title}
                </label>
              ))}
            </div>
          </fieldset>
          <TabStrip
            label="Fix format"
            idPrefix="fix"
            active={tab}
            onSelect={(id) => setTab(id as PlatformId)}
            tabs={fixes.map((item) => ({ id: item.id, label: item.label }))}
          />
          {active ? (
            <div
              role="tabpanel"
              id={`fix-panel-${active.id}`}
              aria-labelledby={`fix-tab-${active.id}`}
              className="rounded-xl border border-border bg-surface p-3"
            >
              <div className="flex items-center justify-between gap-2">
                <p className="text-sm font-medium">{active.filename}</p>
                <button
                  type="button"
                  className="inline-flex min-h-11 items-center gap-2 rounded-md border border-border px-3"
                  onClick={() => onCopy(active.id, active.code)}
                >
                  <Copy className="size-4" aria-hidden="true" />
                  {copied === active.id ? "Copied" : "Copy"}
                </button>
              </div>
              <pre
                className="mono mt-2 max-h-80 overflow-auto rounded-lg bg-chip p-3 text-xs wrap"
                tabIndex={0}
              >
                {active.code}
              </pre>
              <p className="mt-2 text-sm text-muted">{active.note}</p>
            </div>
          ) : null}
        </section>
      ) : null}
      <div className="no-print flex flex-wrap gap-2">
        <button
          type="button"
          className="inline-flex min-h-11 items-center gap-2 rounded-md border border-border px-3"
          onClick={() => download("headlatch-report.md", toMarkdown(analysis), "text/markdown")}
        >
          <Download className="size-4" aria-hidden="true" /> Markdown
        </button>
        <button
          type="button"
          className="inline-flex min-h-11 items-center gap-2 rounded-md border border-border px-3"
          onClick={() =>
            download("headlatch-report.json", toJsonReport(analysis), "application/json")
          }
        >
          <Download className="size-4" aria-hidden="true" /> JSON
        </button>
        <button
          type="button"
          className="inline-flex min-h-11 items-center gap-2 rounded-md border border-border px-3"
          onClick={() => window.print()}
        >
          <Printer className="size-4" aria-hidden="true" /> Save as PDF
        </button>
      </div>
    </div>
  );
}

export function DiffList({
  lines,
}: {
  lines: { name: string; before: string | null; after: string | null; change: string }[];
}) {
  const interesting = lines.filter((line) => line.change !== "same");
  return (
    <div className="space-y-2">
      {interesting.length === 0 ? <p className="text-sm text-muted">No header changes.</p> : null}
      {interesting.map((line) => (
        <div key={line.name} className="rounded-lg border border-border bg-surface p-3 text-sm">
          <p className="flex items-center gap-2 font-medium">
            {line.change === "added" ? <Plus className="size-4" aria-hidden="true" /> : null}
            {line.change === "removed" ? <Minus className="size-4" aria-hidden="true" /> : null}
            {line.change === "changed" ? (
              <AlertTriangle className="size-4" aria-hidden="true" />
            ) : null}
            <span className="uppercase text-xs">{line.change}</span>
            {line.name}
          </p>
          {line.before ? <p className="mono wrap text-muted">− {line.before}</p> : null}
          {line.after ? <p className="mono wrap">+ {line.after}</p> : null}
        </div>
      ))}
    </div>
  );
}
