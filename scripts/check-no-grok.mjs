#!/usr/bin/env node
// Fails the build if any built file or directory mentions "grok" (case-insensitive).
// Guards against the Grok platform script, manifest or preview bridge returning.
// Paths are matched relative to the output folder, so a checkout path that
// contains "grok" does not cause a false failure. Fails closed if the output
// folder is missing.
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const root = resolve(process.argv[2] ?? ".vercel/output");

if (!existsSync(root) || !statSync(root).isDirectory()) {
  console.error(`check-no-grok: output folder not found: ${root}`);
  process.exit(1);
}

// Source maps and bundled manifests can embed absolute paths from the build
// machine (for example a filePath entry). Those paths are not shipped content,
// so strip the absolute output path and the working directory before matching.
const stripPrefixes = [root, resolve(process.cwd())]
  .filter((p) => p && p !== sep)
  .sort((a, b) => b.length - a.length);

function stripBuildPaths(text) {
  let out = text;
  for (const prefix of stripPrefixes) out = out.split(prefix).join("");
  return out;
}

const hits = [];
function rel(p) {
  return relative(root, p).split(sep).join("/") || ".";
}

function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    const relativeName = rel(p);
    if (/grok/i.test(relativeName)) hits.push(relativeName);
    if (st.isDirectory()) {
      walk(p);
    } else if (st.isFile()) {
      const text = stripBuildPaths(readFileSync(p).toString("latin1"));
      if (/grok/i.test(text) && !hits.includes(relativeName)) hits.push(relativeName);
    }
  }
}

try {
  walk(root);
} catch (err) {
  console.error(
    `check-no-grok: could not read ${root}: ${err instanceof Error ? err.message : err}`,
  );
  process.exit(1);
}

if (hits.length) {
  console.error(`check-no-grok: ${hits.length} path(s) mention grok:`);
  for (const h of hits) console.error("  " + h);
  process.exit(1);
}
console.log(`check-no-grok: 0 files mention grok in ${root}`);
