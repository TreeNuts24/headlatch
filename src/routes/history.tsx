import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { clearHistory, deleteHistoryItem, readHistory, type HistoryEntry } from "@/lib/history";
import { browserStorage } from "@/lib/storage";

export const Route = createFileRoute("/history")({
  head: () => ({
    links: [{ rel: "canonical", href: "https://headlatch.zighresume.com/history" }],
  }),
  component: HistoryPage,
});

function HistoryPage() {
  const [entries, setEntries] = useState<HistoryEntry[]>([]);
  const [available, setAvailable] = useState(true);
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    const read = readHistory(browserStorage());
    setEntries(read.entries);
    setAvailable(read.available);
  }, []);

  if (!available) {
    return (
      <div>
        <h1 className="text-xl font-semibold">History</h1>
        <p className="mt-2 text-sm">
          History is unavailable in this browser. Scans still work on the Scan page.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">History</h1>
        {confirming ? (
          <div role="group" aria-label="Confirm clear history" className="flex gap-2">
            <button
              type="button"
              className="h-11 rounded-md bg-accent px-3 text-accent-fg"
              onClick={() => {
                clearHistory(browserStorage());
                setEntries([]);
                setConfirming(false);
              }}
            >
              Delete all
            </button>
            <button
              type="button"
              className="h-11 rounded-md border border-border px-3"
              onClick={() => setConfirming(false)}
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="h-11 rounded-md border border-border px-3"
            onClick={() => setConfirming(true)}
          >
            Clear history
          </button>
        )}
      </div>
      {entries.length === 0 ? (
        <p className="text-sm text-muted">No saved scans yet. Run a sample from the Scan page.</p>
      ) : null}
      <ul className="space-y-2">
        {entries.map((entry) => (
          <li
            key={entry.id}
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-surface p-3"
          >
            <div>
              <p className="font-medium wrap">
                {entry.grade} · {entry.label}
              </p>
              <p className="text-sm text-muted">{new Date(entry.createdAt).toLocaleString()}</p>
            </div>
            <div className="flex gap-2">
              {entry.sampleId ? (
                <Link
                  to="/"
                  search={{ sample: entry.sampleId }}
                  className="inline-flex min-h-11 items-center rounded-md border border-border px-3"
                >
                  Open
                </Link>
              ) : null}
              <button
                type="button"
                className="h-11 rounded-md border border-border px-3"
                onClick={() => setEntries(deleteHistoryItem(browserStorage(), entry.id))}
              >
                Delete
              </button>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
