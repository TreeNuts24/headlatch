import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { cspFindings } from "@/lib/csp";
import type { Hop } from "@/lib/hl-types";

export const Route = createFileRoute("/builder")({
  head: () => ({
    links: [{ rel: "canonical", href: "https://headlatch.zighresume.com/builder" }],
  }),
  component: BuilderPage,
});

type Directives = Record<string, string[]>;

const PRESETS: { id: string; label: string; directives: Directives }[] = [
  {
    id: "strict",
    label: "Strict nonce",
    directives: {
      "default-src": ["'none'"],
      "script-src": ["'nonce-headlatch'", "'strict-dynamic'"],
      "style-src": ["'self'"],
      "img-src": ["'self'"],
      "object-src": ["'none'"],
      "base-uri": ["'none'"],
      "frame-ancestors": ["'none'"],
      "form-action": ["'self'"],
    },
  },
  {
    id: "spa",
    label: "SPA / React",
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "'nonce-headlatch'", "'strict-dynamic'"],
      "style-src": ["'self'"],
      "img-src": ["'self'", "data:"],
      "connect-src": ["'self'"],
      "object-src": ["'none'"],
      "base-uri": ["'self'"],
      "frame-ancestors": ["'none'"],
    },
  },
  {
    id: "marketing",
    label: "Marketing site",
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "https://cdn.example.net"],
      "style-src": ["'self'", "https://fonts.example.net"],
      "font-src": ["'self'", "https://fonts.example.net"],
      "img-src": ["'self'"],
      "object-src": ["'none'"],
      "base-uri": ["'self'"],
      "frame-ancestors": ["'self'"],
    },
  },
];

function policyFrom(directives: Directives): string {
  return Object.entries(directives)
    .filter(([, sources]) => sources.length > 0)
    .map(([name, sources]) => `${name} ${sources.join(" ")}`)
    .join("; ");
}

function BuilderPage() {
  const [directives, setDirectives] = useState<Directives>(PRESETS[0]?.directives ?? {});
  const [host, setHost] = useState("");
  const [kind, setKind] = useState("script-src");
  const [copied, setCopied] = useState(false);
  const policy = policyFrom(directives);
  const view = useMemo(() => {
    const hop: Hop = {
      url: "https://example.com/",
      status: 200,
      statusText: "OK",
      location: null,
      protocol: "HTTP/1.1",
      headers: [{ name: "Content-Security-Policy", value: policy }],
      elapsedMs: 0,
      secure: true,
      tls: null,
    };
    return cspFindings(hop);
  }, [policy]);

  function mergeHosts() {
    const hosts = host
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean)
      .map((item) => (item.includes("://") || item.startsWith("'") ? item : `https://${item}`));
    if (hosts.length === 0) return;
    setDirectives((current) => ({
      ...current,
      [kind]: [...new Set([...(current[kind] ?? []), ...hosts])],
    }));
    setHost("");
  }

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">CSP builder</h1>
      <p className="text-sm text-muted">
        Edit a policy and see the same analyzer Headlatch uses on scans. Ship it as Report-Only
        before you enforce it.
      </p>
      <div className="flex flex-wrap gap-2">
        {PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className="min-h-11 rounded-full border border-border px-3 text-sm"
            onClick={() => setDirectives(preset.directives)}
          >
            {preset.label}
          </button>
        ))}
      </div>
      <div className="space-y-3">
        {Object.entries(directives).map(([name, sources]) => (
          <div key={name}>
            <p className="text-sm font-medium">{name}</p>
            <div className="mt-1 flex flex-wrap gap-2">
              {sources.map((source) => (
                <button
                  key={source}
                  type="button"
                  className="mono inline-flex min-h-11 items-center rounded-full bg-chip px-3 text-xs"
                  onClick={() =>
                    setDirectives((current) => ({
                      ...current,
                      [name]: (current[name] ?? []).filter((item) => item !== source),
                    }))
                  }
                >
                  {source} remove
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      <div className="rounded-xl border border-border bg-surface p-3">
        <p className="text-sm font-medium">Will this break my site?</p>
        <p className="text-sm text-muted">
          List hosts the page needs. They are merged into the directive you pick.
        </p>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row">
          <label className="sr-only" htmlFor="needed-hosts">
            Hosts the site needs
          </label>
          <input
            id="needed-hosts"
            value={host}
            onChange={(event) => setHost(event.target.value)}
            placeholder="fonts.googleapis.com, cdn.example.net"
            className="h-11 min-h-11 w-full min-w-0 rounded-md border border-border bg-bg px-3 sm:flex-1"
          />
          <label className="sr-only" htmlFor="needed-kind">
            Directive
          </label>
          <select
            id="needed-kind"
            className="h-11 rounded-md border border-border bg-bg px-2"
            value={kind}
            onChange={(event) => setKind(event.target.value)}
          >
            {["script-src", "style-src", "font-src", "img-src", "connect-src"].map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
          <button
            type="button"
            className="h-11 rounded-md bg-accent px-3 text-accent-fg"
            onClick={mergeHosts}
          >
            Merge
          </button>
        </div>
      </div>
      <div>
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-semibold">Policy</h2>
          <button
            type="button"
            className="h-11 rounded-md border border-border px-3"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(policy);
                setCopied(true);
              } catch {
                setCopied(false);
              }
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="mono mt-2 overflow-auto rounded-lg bg-chip p-3 text-sm wrap" tabIndex={0}>
          {policy}
        </pre>
      </div>
      <section aria-label="Live CSP evaluation" className="space-y-2">
        <h2 className="font-semibold">Live evaluation</h2>
        {view.findings.map((finding) => (
          <p key={finding.id} className="rounded-lg border border-border bg-surface p-3 text-sm">
            <span className="font-medium uppercase">{finding.severity}</span> {finding.title}
          </p>
        ))}
      </section>
    </div>
  );
}
