import { execSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

const root = process.cwd();
const denylistPath = path.join(root, ".privacy-denylist");
const phone = /(?:\+?\d{1,2}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/;

const roots = ["src", "public", "index.html", "README.md", "docs", "e2e", "tests", "fixtures", ".output", "dist"];

function walk(target, out) {
  if (!existsSync(target)) return;
  const stat = statSync(target);
  if (stat.isDirectory()) {
    if (target.includes("node_modules") || target.endsWith(`${path.sep}__grok`)) return;
    for (const entry of readdirSync(target)) walk(path.join(target, entry), out);
    return;
  }
  if (stat.size > 2_000_000) return;
  out.push(target);
}

const files = [];
for (const entry of roots) walk(path.join(root, entry), files);

let patterns = [];
if (existsSync(denylistPath)) {
  patterns = readFileSync(denylistPath, "utf8")
    .split("\n")
    .map((line) => line.replace(/\r$/, ""))
    .filter((line) => line.trim() && !line.trim().startsWith("#"));
} else {
  console.warn("warning: .privacy-denylist missing; running generic checks only");
}

const hits = [];
function scanText(label, text) {
  for (const pattern of patterns) {
    if (pattern && text.includes(pattern)) hits.push(`${label}: denylist ${pattern}`);
  }
  if (phone.test(text)) hits.push(`${label}: phone-like number`);
}

for (const file of files) {
  if (file.endsWith(".png") || file.endsWith(".jpg") || file.endsWith(".webp")) continue;
  scanText(path.relative(root, file), readFileSync(file, "utf8"));
}

try {
  const history = execSync("git log -p --all -- .", {
    encoding: "utf8",
    maxBuffer: 50_000_000,
    cwd: root,
  });
  scanText("git-history", history);
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  if (!message.includes("not a git repository")) {
    console.warn(`warning: git history check skipped (${message.split("\n")[0]})`);
  } else {
    console.warn("warning: git history check skipped (not a git repository)");
  }
}

if (hits.length > 0) {
  console.error(hits.join("\n"));
  process.exit(1);
}
console.log(`privacy scan ok (${files.length} files)`);
