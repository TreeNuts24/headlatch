import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const script = join(dirname(fileURLToPath(import.meta.url)), "check-no-grok.mjs");

function run(dir) {
  return spawnSync(process.execPath, [script, dir], { encoding: "utf8" });
}

function tempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

test("passes a clean output even when the checkout path contains grok", () => {
  const base = tempDir("grok-checkout-");
  const out = join(base, ".vercel", "output");
  mkdirSync(join(out, "functions"), { recursive: true });
  // Bundled manifest embeds the absolute build path, which contains "grok".
  writeFileSync(
    join(out, "functions", "manifest.mjs"),
    `export const filePath = ${JSON.stringify(join(out, "functions", "manifest.mjs"))};\n`,
  );
  writeFileSync(join(out, "index.html"), "<html><body>Sirenlog</body></html>");
  const res = run(out);
  rmSync(base, { recursive: true, force: true });
  assert.equal(res.status, 0, res.stderr + res.stdout);
  assert.match(res.stdout, /0 files mention grok/);
});

test("fails when a directory is named __grok even if its files are clean", () => {
  const base = tempDir("nogrok-");
  const out = join(base, "output");
  mkdirSync(join(out, "__grok"), { recursive: true });
  writeFileSync(join(out, "__grok", "manifest.webmanifest"), '{"name":"Sirenlog"}');
  const res = run(out);
  rmSync(base, { recursive: true, force: true });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /__grok/);
});

test("fails when built content mentions grok", () => {
  const base = tempDir("nogrok-");
  const out = join(base, "output");
  mkdirSync(out, { recursive: true });
  writeFileSync(
    join(out, "index.html"),
    '<script src="https://grok.com/grok-app-builder/extensions.js"></script>',
  );
  const res = run(out);
  rmSync(base, { recursive: true, force: true });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /index\.html/);
});

test("fails closed when the output folder is missing", () => {
  const missing = join(tmpdir(), "check-no-grok-missing-" + Date.now());
  const res = run(missing);
  assert.equal(res.status, 1);
  assert.match(res.stderr, /output folder not found/);
  assert.doesNotMatch(res.stderr, /ENOENT/);
});
