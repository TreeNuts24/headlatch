import type { Analysis, CategoryScore, Finding, RawHeader } from "@/lib/hl-types";

export type DiffChange = "added" | "removed" | "changed" | "same";

export type HeaderDiff = {
  name: string;
  before: string | null;
  after: string | null;
  change: DiffChange;
};

export type CompareResult = {
  gradeBefore: string;
  gradeAfter: string;
  scoreBefore: number;
  scoreAfter: number;
  scoreDelta: number;
  categories: { id: string; label: string; before: number; after: number; delta: number }[];
  headers: HeaderDiff[];
  fixed: Finding[];
  introduced: Finding[];
  unchanged: Finding[];
};

function group(headers: RawHeader[]): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const header of headers) {
    const key = header.name.toLowerCase();
    const list = map.get(key);
    if (list) list.push(header.value);
    else map.set(key, [header.value]);
  }
  return map;
}

export function diffHeaders(before: RawHeader[], after: RawHeader[]): HeaderDiff[] {
  const left = group(before);
  const right = group(after);
  const names = [...new Set([...left.keys(), ...right.keys()])].sort();
  return names.map((name) => {
    const a = left.get(name) ?? null;
    const b = right.get(name) ?? null;
    const av = a ? a.join(" | ") : null;
    const bv = b ? b.join(" | ") : null;
    let change: DiffChange = "same";
    if (av === null && bv !== null) change = "added";
    else if (av !== null && bv === null) change = "removed";
    else if (av !== bv) change = "changed";
    return { name, before: av, after: bv, change };
  });
}

export function compareAnalyses(before: Analysis, after: Analysis): CompareResult {
  const beforeIds = new Map(before.findings.map((finding) => [finding.id, finding]));
  const afterIds = new Map(after.findings.map((finding) => [finding.id, finding]));
  const fixed: Finding[] = [];
  const introduced: Finding[] = [];
  const unchanged: Finding[] = [];
  for (const [id, finding] of beforeIds) {
    if (!afterIds.has(id)) fixed.push(finding);
    else unchanged.push(finding);
  }
  for (const [id, finding] of afterIds) {
    if (!beforeIds.has(id)) introduced.push(finding);
  }
  const categories = before.categories.map((category: CategoryScore) => {
    const next = after.categories.find((item) => item.id === category.id);
    const afterScore = next?.score ?? 0;
    return {
      id: category.id,
      label: category.label,
      before: category.score,
      after: afterScore,
      delta: afterScore - category.score,
    };
  });
  const finalBefore = before.hops[before.hops.length - 1]?.headers ?? [];
  const finalAfter = after.hops[after.hops.length - 1]?.headers ?? [];
  return {
    gradeBefore: before.grade,
    gradeAfter: after.grade,
    scoreBefore: before.score,
    scoreAfter: after.score,
    scoreDelta: after.score - before.score,
    categories,
    headers: diffHeaders(finalBefore, finalAfter),
    fixed,
    introduced,
    unchanged,
  };
}
