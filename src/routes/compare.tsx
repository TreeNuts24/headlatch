import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { DiffList, GradeCard } from "@/components/report-view";
import { compareAnalyses } from "@/lib/compare";
import { buildAnalysis } from "@/lib/fixes";
import type { Analysis } from "@/lib/hl-types";
import { readHistory, type HistoryEntry } from "@/lib/history";
import { parseRawHeaderDump } from "@/lib/headers-parse";
import { analyzeSample, SAMPLES } from "@/lib/samples";
import { browserStorage } from "@/lib/storage";

export const Route = createFileRoute("/compare")({
  head: () => ({
    links: [{ rel: "canonical", href: "https://headlatch.zighresume.com/compare" }],
  }),
  component: ComparePage,
});

type Choice = { id: string; label: string; analysis: Analysis };

function ComparePage() {
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [beforeId, setBeforeId] = useState("sample:legacy-saas");
  const [afterId, setAfterId] = useState("sample:hardened-fintech");
  const [beforePaste, setBeforePaste] = useState("");
  const [afterPaste, setAfterPaste] = useState("");
  const [pasteError, setPasteError] = useState<string | null>(null);

  useEffect(() => {
    setHistory(readHistory(browserStorage()).entries);
  }, []);

  const choices = useMemo<Choice[]>(() => {
    const samples = SAMPLES.map((sample) => ({
      id: `sample:${sample.id}`,
      label: sample.name,
      analysis: analyzeSample(sample),
    }));
    const saved = history.map((entry) => ({
      id: `history:${entry.id}`,
      label: `${entry.label} (${entry.grade})`,
      analysis: entry.analysis,
    }));
    return [...samples, ...saved];
  }, [history]);

  const before = choices.find((choice) => choice.id === beforeId)?.analysis ?? null;
  const after = choices.find((choice) => choice.id === afterId)?.analysis ?? null;
  const diff = before && after ? compareAnalyses(before, after) : null;

  function applyPaste(which: "before" | "after") {
    const raw = which === "before" ? beforePaste : afterPaste;
    const parsed = parseRawHeaderDump(raw);
    if (parsed.error || parsed.hops.length === 0) {
      setPasteError(parsed.error ?? "Couldn't find any headers.");
      return;
    }
    const analysis = buildAnalysis(parsed.hops, {
      mode: "paste",
      label: which === "before" ? "Before paste" : "After paste",
    });
    const id = `paste:${which}`;
    setPasteError(null);
    setHistory((current) => [
      {
        id,
        createdAt: new Date().toISOString(),
        label: analysis.label,
        mode: "paste",
        grade: analysis.grade,
        score: analysis.score,
        finalUrl: analysis.finalUrl,
        analysis,
      },
      ...current.filter((entry) => entry.id !== id),
    ]);
    if (which === "before") setBeforeId(`history:${id}`);
    else setAfterId(`history:${id}`);
  }

  return (
    <div className="min-w-0 space-y-4">
      <h1 className="text-xl font-semibold">Compare</h1>
      <p className="text-sm text-muted">
        Before and after, with the grade delta and the headers that changed.
      </p>
      <div className="grid min-w-0 gap-3 md:grid-cols-2">
        <label className="text-sm">
          Before
          <select
            className="mt-1 h-11 w-full rounded-md border border-border bg-surface px-2"
            value={beforeId}
            onChange={(event) => setBeforeId(event.target.value)}
          >
            {choices.map((choice) => (
              <option key={choice.id} value={choice.id}>
                {choice.label}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm">
          After
          <select
            className="mt-1 h-11 w-full rounded-md border border-border bg-surface px-2"
            value={afterId}
            onChange={(event) => setAfterId(event.target.value)}
          >
            {choices.map((choice) => (
              <option key={`after-${choice.id}`} value={choice.id}>
                {choice.label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="grid min-w-0 gap-3 md:grid-cols-2">
        <div>
          <label htmlFor="before-paste" className="text-sm">
            Or paste before
          </label>
          <textarea
            id="before-paste"
            className="mono mt-1 w-full rounded-md border border-border bg-surface p-2 text-sm"
            rows={3}
            value={beforePaste}
            onChange={(event) => setBeforePaste(event.target.value)}
          />
          <button
            type="button"
            className="mt-2 h-11 rounded-md border border-border px-3"
            onClick={() => applyPaste("before")}
          >
            Use before paste
          </button>
        </div>
        <div>
          <label htmlFor="after-paste" className="text-sm">
            Or paste after
          </label>
          <textarea
            id="after-paste"
            className="mono mt-1 w-full rounded-md border border-border bg-surface p-2 text-sm"
            rows={3}
            value={afterPaste}
            onChange={(event) => setAfterPaste(event.target.value)}
          />
          <button
            type="button"
            className="mt-2 h-11 rounded-md border border-border px-3"
            onClick={() => applyPaste("after")}
          >
            Use after paste
          </button>
        </div>
      </div>
      {pasteError ? <p role="alert">{pasteError}</p> : null}
      {diff && before && after ? (
        <div className="space-y-3">
          <p className="text-lg font-semibold">
            {diff.gradeBefore} → {diff.gradeAfter} ({diff.scoreDelta >= 0 ? "+" : ""}
            {diff.scoreDelta})
          </p>
          <h2 id="category-deltas" className="text-base font-semibold">
            Category deltas
          </h2>
          <div
            role="region"
            aria-labelledby="category-deltas"
            className="flex min-w-0 max-w-full flex-wrap gap-2"
          >
            {diff.categories.map((category) => (
              <p key={category.id} className="rounded-full border border-border px-3 py-1 text-sm">
                {category.label} {category.delta >= 0 ? "+" : ""}
                {category.delta}
              </p>
            ))}
          </div>
          <div className="grid min-w-0 gap-3 md:grid-cols-2">
            <GradeCard analysis={before} />
            <GradeCard analysis={after} />
          </div>
          <h2 className="font-semibold">Header diff</h2>
          <DiffList lines={diff.headers} />
          <h2 className="font-semibold">Findings</h2>
          <p className="text-sm">
            Fixed: {diff.fixed.length}. Introduced: {diff.introduced.length}. Unchanged:{" "}
            {diff.unchanged.length}.
          </p>
          <ul className="space-y-1 text-sm">
            {diff.fixed.map((finding) => (
              <li key={`fixed-${finding.id}`}>Fixed: {finding.title}</li>
            ))}
            {diff.introduced.map((finding) => (
              <li key={`new-${finding.id}`}>Introduced: {finding.title}</li>
            ))}
          </ul>
        </div>
      ) : (
        <p>Pick two scans to compare.</p>
      )}
    </div>
  );
}
