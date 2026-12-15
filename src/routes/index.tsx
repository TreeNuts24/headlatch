import { createFileRoute, useNavigate } from "@tanstack/react-router";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import { EmptyGrade, ReportView } from "@/components/report-view";
import { buildAnalysis } from "@/lib/fixes";
import type { Analysis, FriendlyError } from "@/lib/hl-types";
import { entryFromAnalysis, pushHistory } from "@/lib/history";
import { parseRawHeaderDump } from "@/lib/headers-parse";
import { analyzeSample, getSample, SAMPLES } from "@/lib/samples";
import { browserStorage } from "@/lib/storage";

export const Route = createFileRoute("/")({
  head: () => ({
    links: [{ rel: "canonical", href: "https://headlatch.zighresume.com/" }],
  }),
  validateSearch: (search: Record<string, unknown>): { sample?: string; url?: string } => ({
    ...(typeof search.sample === "string" ? { sample: search.sample } : {}),
    ...(typeof search.url === "string" ? { url: search.url } : {}),
  }),
  component: ScanPage,
});

function displayHost(analysis: Analysis): string {
  const raw = analysis.finalUrl || analysis.label;
  try {
    return new URL(raw.includes("://") ? raw : `https://${raw}`).hostname;
  } catch {
    return raw;
  }
}

function ScanPage() {
  const search = Route.useSearch();
  const navigate = useNavigate();
  const sample = search.sample ? getSample(search.sample) : undefined;
  const sampleAnalysis = useMemo(() => (sample ? analyzeSample(sample) : null), [sample]);
  const [mode, setMode] = useState<"live" | "paste">(search.sample ? "live" : "live");
  const [url, setUrl] = useState(search.url ?? "");
  const [paste, setPaste] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<FriendlyError | null>(null);
  const [result, setResult] = useState<Analysis | null>(null);
  const [staleOf, setStaleOf] = useState<string | null>(null);
  const [status, setStatus] = useState("Ready");
  const [hintCopied, setHintCopied] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const scannedUrl = useRef<string | null>(null);
  const lastGood = useRef<Analysis | null>(null);
  const shown = sampleAnalysis ?? result;
  if (!staleOf) {
    const current = sampleAnalysis ?? result;
    if (current) lastGood.current = current;
  }

  const keepPrevious = useCallback(() => {
    const previous = lastGood.current;
    if (!previous) {
      setResult(null);
      setStaleOf(null);
      return;
    }
    setStaleOf(displayHost(previous));
    setResult((current) => current ?? previous);
  }, []);

  const scan = useCallback(
    async (target: string) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setRunning(true);
      setError(null);
      setStatus("Scanning");
      try {
        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ url: target }),
          signal: controller.signal,
        });
        const payload = (await response.json()) as {
          ok: boolean;
          error: FriendlyError | null;
          analysis: Analysis | null;
        };
        if (payload.analysis) {
          setResult(payload.analysis);
          setStaleOf(null);
        } else {
          keepPrevious();
        }
        setError(payload.error);
        setStatus(payload.error ? payload.error.message : `Grade ${payload.analysis?.grade ?? ""}`);
      } catch {
        if (controller.signal.aborted) {
          setStatus("Scan cancelled");
          return;
        }
        setError({
          code: "network",
          message: "Could not connect to the target.",
          suggestion: "Run curl -I yourself and paste it in Paste mode.",
        });
        keepPrevious();
        setStatus("Scan failed");
      } finally {
        setRunning(false);
      }
    },
    [keepPrevious],
  );

  useEffect(() => {
    if (staleOf) return;
    const current = sampleAnalysis ?? result;
    if (!current) return;
    pushHistory(browserStorage(), entryFromAnalysis(current, sample?.id));
  }, [result, sample?.id, sampleAnalysis, staleOf]);

  useEffect(() => {
    if (!search.url || search.sample) return;
    if (scannedUrl.current === search.url) return;
    scannedUrl.current = search.url;
    void scan(search.url);
  }, [scan, search.sample, search.url]);

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    if (mode === "paste") {
      const parsed = parseRawHeaderDump(paste);
      if (parsed.error || parsed.hops.length === 0) {
        setError({
          code: "invalid",
          message: parsed.error ?? "Couldn't find any headers.",
          suggestion: "Try: curl -sIL https://example.com",
        });
        setResult(null);
        setStaleOf(null);
        setStatus("Could not parse headers");
        navigate({ to: "/", search: {} });
        return;
      }
      const analysis = buildAnalysis(parsed.hops, {
        mode: "paste",
        label: parsed.hops.at(-1)?.url ?? "Pasted headers",
      });
      setResult(analysis);
      setStaleOf(null);
      setError(null);
      setStatus(`Grade ${analysis.grade}`);
      navigate({ to: "/", search: {} });
      return;
    }
    const target = url.trim();
    if (!target) return;
    scannedUrl.current = target;
    void navigate({ to: "/", search: { url: target } });
    void scan(target);
  }

  function pickSample(id: string) {
    setError(null);
    setResult(null);
    setStaleOf(null);
    setStatus(`Sample ${id}`);
    void navigate({ to: "/", search: { sample: id } });
  }

  function onModeKey(event: KeyboardEvent) {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    setMode((current) => (current === "live" ? "paste" : "live"));
  }

  return (
    <div className="space-y-3">
      <h1 className="text-base font-medium">Latch down your HTTP headers.</h1>
      <p className="sr-only" aria-live="polite">
        {status}
      </p>
      <form className="scroll-mt-20 space-y-2" onSubmit={onSubmit}>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div role="radiogroup" aria-label="Scan mode" className="flex" onKeyDown={onModeKey}>
            <button
              type="button"
              role="radio"
              aria-checked={mode === "live"}
              className={`min-h-11 min-w-11 rounded-l-md border px-3 ${mode === "live" ? "border-accent bg-accent text-accent-fg" : "border-border bg-surface"}`}
              onClick={() => setMode("live")}
            >
              Live
            </button>
            <button
              type="button"
              role="radio"
              aria-checked={mode === "paste"}
              className={`min-h-11 min-w-11 rounded-r-md border border-l-0 px-3 ${mode === "paste" ? "border-accent bg-accent text-accent-fg" : "border-border bg-surface"}`}
              onClick={() => setMode("paste")}
            >
              Paste
            </button>
          </div>
          {mode === "live" ? (
            <>
              <label className="sr-only" htmlFor="scan-url">
                URL to scan
              </label>
              <input
                id="scan-url"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="example.com"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                className="h-11 min-h-11 w-full min-w-0 rounded-md border border-border bg-surface px-3 sm:flex-1"
              />
              <button
                type="submit"
                className="h-11 min-w-11 rounded-md bg-accent px-4 text-accent-fg"
                disabled={running}
              >
                {running ? "Scanning…" : "Scan"}
              </button>
              {running ? (
                <button
                  type="button"
                  className="h-11 min-w-11 rounded-md border border-border px-3"
                  onClick={() => abortRef.current?.abort()}
                >
                  Cancel
                </button>
              ) : null}
            </>
          ) : null}
        </div>
        {mode === "paste" ? (
          <div className="space-y-2">
            <label htmlFor="paste-headers" className="text-sm font-medium">
              Response headers
            </label>
            <textarea
              id="paste-headers"
              value={paste}
              onChange={(event) => setPaste(event.target.value)}
              rows={4}
              className="mono w-full rounded-md border border-border bg-surface p-3 text-sm"
              placeholder={"HTTP/1.1 200 OK\nstrict-transport-security: max-age=31536000"}
            />
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <button type="submit" className="h-11 rounded-md bg-accent px-4 text-accent-fg">
                Analyze paste
              </button>
              <code className="mono">curl -sIL https://example.com</code>
              <button
                type="button"
                className="h-11 rounded-md border border-border px-3"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText("curl -sIL https://example.com");
                    setHintCopied(true);
                  } catch {
                    setHintCopied(false);
                  }
                }}
              >
                {hintCopied ? "Copied" : "Copy hint"}
              </button>
            </div>
          </div>
        ) : null}
        <p className="text-sm text-muted">Scan only sites you own or have permission to test.</p>
      </form>
      <div>
        <p className="text-sm" role={search.sample && !sample ? "status" : undefined}>
          {search.sample && !sample
            ? "That sample doesn't exist. Try one of these:"
            : "Try a sample:"}
        </p>
        <div className="mt-1 flex flex-wrap gap-2">
          {SAMPLES.map((item) => (
            <button
              key={item.id}
              type="button"
              className="inline-flex min-h-11 items-center rounded-full border border-border bg-surface px-3 text-sm"
              onClick={() => pickSample(item.id)}
            >
              {item.name}
            </button>
          ))}
        </div>
      </div>
      {running ? (
        <div className="rounded-xl border border-border bg-surface p-4" aria-hidden="true">
          <div className="h-16 w-16 rounded-lg bg-border motion-safe:animate-pulse" />
        </div>
      ) : null}
      {error ? (
        <div
          role="alert"
          className="rounded-lg border border-border bg-high-bg p-3 text-sm text-high"
        >
          <p className="font-medium">{error.message}</p>
          <p>{error.suggestion}</p>
        </div>
      ) : null}
      {!running && staleOf && shown ? (
        <p role="status" className="text-sm">
          Showing your last successful scan of {staleOf}
        </p>
      ) : null}
      {!running && shown ? <ReportView analysis={shown} /> : null}
      {!running && !shown ? <EmptyGrade /> : null}
      <section className="space-y-2 border-t border-border pt-4" aria-labelledby="about-headlatch">
        <h2 id="about-headlatch" className="text-base font-semibold">
          About Headlatch
        </h2>
        <p className="max-w-3xl text-sm text-muted">
          HTTP security headers are instructions a site sends with every response, telling the
          browser how to handle scripts, frames, cookies, and connections. The letter grade
          summarizes those instructions against Headlatch's published rubric, from A+ down to F, and
          is a teaching score rather than a certificate. You get the findings, the evidence, and
          copy-ready fixes for the servers you actually run.
        </p>
      </section>
      <section className="space-y-2" aria-labelledby="how-safe">
        <h2 id="how-safe" className="text-base font-semibold">
          How Headlatch stays safe
        </h2>
        <ul className="max-w-3xl list-disc space-y-1 pl-5 text-sm text-muted">
          <li>Scans run only when you ask, one URL at a time.</li>
          <li>Private and internal addresses are blocked before a request is sent.</li>
          <li>
            Every redirect hop is checked again, including addresses that appear later in the chain.
          </li>
          <li>Nothing from a scan is stored on the server.</li>
          <li>History stays in this browser.</li>
          <li>Headlatch does not use tracking cookies or analytics.</li>
        </ul>
      </section>
    </div>
  );
}
