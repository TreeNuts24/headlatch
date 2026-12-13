import type { Analysis } from "@/lib/hl-types";

export const HISTORY_KEY = "headlatch.history.v1";
export const THEME_KEY = "headlatch.theme";
export const HISTORY_LIMIT = 25;

export type HistoryEntry = {
  id: string;
  createdAt: string;
  label: string;
  mode: Analysis["mode"];
  grade: string;
  score: number;
  finalUrl: string;
  sampleId?: string;
  analysis: Analysis;
};

export type KeyValueStorage = {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
  removeItem: (key: string) => void;
};

export type HistoryRead = {
  entries: HistoryEntry[];
  recovered: boolean;
  available: boolean;
};

function isEntry(value: unknown): value is HistoryEntry {
  if (!value || typeof value !== "object") return false;
  const entry = value as Partial<HistoryEntry>;
  return (
    typeof entry.id === "string" &&
    typeof entry.createdAt === "string" &&
    typeof entry.label === "string" &&
    typeof entry.grade === "string" &&
    typeof entry.score === "number" &&
    entry.analysis !== null &&
    typeof entry.analysis === "object"
  );
}

export function readHistory(storage: KeyValueStorage | null): HistoryRead {
  if (!storage) return { entries: [], recovered: false, available: false };
  let raw: string | null;
  try {
    raw = storage.getItem(HISTORY_KEY);
  } catch {
    return { entries: [], recovered: false, available: false };
  }
  if (!raw) return { entries: [], recovered: false, available: true };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || (parsed as { v?: unknown }).v !== 1) {
      storage.removeItem(HISTORY_KEY);
      return { entries: [], recovered: true, available: true };
    }
    const entries = (parsed as { entries?: unknown }).entries;
    if (!Array.isArray(entries) || !entries.every(isEntry)) {
      storage.removeItem(HISTORY_KEY);
      return { entries: [], recovered: true, available: true };
    }
    return { entries, recovered: false, available: true };
  } catch {
    try {
      storage.removeItem(HISTORY_KEY);
    } catch {
      return { entries: [], recovered: true, available: false };
    }
    return { entries: [], recovered: true, available: true };
  }
}

export function writeHistory(
  storage: KeyValueStorage | null,
  entries: HistoryEntry[],
): { ok: boolean; reason?: "quota" | "unavailable" } {
  if (!storage) return { ok: false, reason: "unavailable" };
  try {
    storage.setItem(
      HISTORY_KEY,
      JSON.stringify({ v: 1, entries: entries.slice(0, HISTORY_LIMIT) }),
    );
    return { ok: true };
  } catch (error) {
    const name =
      error instanceof DOMException ? error.name : error instanceof Error ? error.name : "";
    if (name === "QuotaExceededError" || name === "NS_ERROR_DOM_QUOTA_REACHED") {
      return { ok: false, reason: "quota" };
    }
    return { ok: false, reason: "unavailable" };
  }
}

export function pushHistory(
  storage: KeyValueStorage | null,
  entry: HistoryEntry,
): {
  entries: HistoryEntry[];
  recovered: boolean;
  available: boolean;
  saved: boolean;
  reason?: string;
} {
  const current = readHistory(storage);
  if (!current.available) return { ...current, saved: false, reason: "unavailable" };
  const next = [entry, ...current.entries.filter((item) => item.id !== entry.id)].slice(
    0,
    HISTORY_LIMIT,
  );
  const wrote = writeHistory(storage, next);
  return {
    entries: wrote.ok ? next : current.entries,
    recovered: current.recovered,
    available: true,
    saved: wrote.ok,
    reason: wrote.reason,
  };
}

export function deleteHistoryItem(storage: KeyValueStorage | null, id: string): HistoryEntry[] {
  const current = readHistory(storage);
  const next = current.entries.filter((entry) => entry.id !== id);
  writeHistory(storage, next);
  return next;
}

export function clearHistory(storage: KeyValueStorage | null): void {
  if (!storage) return;
  try {
    storage.removeItem(HISTORY_KEY);
  } catch {
    /* private mode */
  }
}

export function entryFromAnalysis(analysis: Analysis, sampleId?: string): HistoryEntry {
  return {
    id: sampleId
      ? `sample:${sampleId}`
      : `${analysis.mode}:${analysis.finalUrl}:${analysis.grade}:${Date.now()}`,
    createdAt: new Date().toISOString(),
    label: analysis.label,
    mode: analysis.mode,
    grade: analysis.grade,
    score: analysis.score,
    finalUrl: analysis.finalUrl,
    sampleId,
    analysis,
  };
}
