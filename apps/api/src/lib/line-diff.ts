/**
 * Line diff → unified diff text, for SCMs that expose file versions but no
 * patch (Azure DevOps). The analysis pipeline only reads the `+++ b/` file
 * headers, hunk headers and +/-/context lines (analysis/diff.ts), so this
 * produces exactly that shape.
 *
 * Algorithm: strip the common prefix and suffix (most PR edits are local),
 * then a longest-common-subsequence table on the middle. The table is capped;
 * past the cap the middle is reported as replaced, which over-reports added
 * lines (more analysis, never less) instead of hiding any.
 */

type Op = { kind: " " | "-" | "+"; text: string };

const MAX_LCS_CELLS = 4_000_000;
const CONTEXT = 3;

function splitLines(text: string): string[] {
  if (text === "") return [];
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function diffOps(a: string[], b: string[]): Op[] {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const head: Op[] = a.slice(0, start).map((text) => ({ kind: " ", text }));
  const tail: Op[] = a.slice(endA).map((text) => ({ kind: " ", text }));
  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);

  let middle: Op[];
  const n = midA.length;
  const m = midB.length;
  if (n === 0 || m === 0 || (n + 1) * (m + 1) > MAX_LCS_CELLS) {
    middle = [...midA.map((text) => ({ kind: "-" as const, text })), ...midB.map((text) => ({ kind: "+" as const, text }))];
  } else {
    // lcs[i][j] = LCS length of midA[i..] and midB[j..], flattened.
    const w = m + 1;
    const lcs = new Uint32Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        lcs[i * w + j] =
          midA[i] === midB[j] ? lcs[(i + 1) * w + j + 1]! + 1 : Math.max(lcs[(i + 1) * w + j]!, lcs[i * w + j + 1]!);
      }
    }
    middle = [];
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (midA[i] === midB[j]) {
        middle.push({ kind: " ", text: midA[i]! });
        i++;
        j++;
      } else if (lcs[(i + 1) * w + j]! >= lcs[i * w + j + 1]!) {
        middle.push({ kind: "-", text: midA[i++]! });
      } else {
        middle.push({ kind: "+", text: midB[j++]! });
      }
    }
    while (i < n) middle.push({ kind: "-", text: midA[i++]! });
    while (j < m) middle.push({ kind: "+", text: midB[j++]! });
  }
  return [...head, ...middle, ...tail];
}

/** Hunks of a unified diff between two file versions (no file headers). */
export function unifiedHunks(oldText: string, newText: string): string {
  const ops = diffOps(splitLines(oldText), splitLines(newText));
  const changed = ops.map((o, idx) => (o.kind !== " " ? idx : -1)).filter((idx) => idx >= 0);
  if (changed.length === 0) return "";

  // Group changes whose context windows touch into one hunk.
  const groups: [number, number][] = [];
  for (const idx of changed) {
    const last = groups[groups.length - 1];
    if (last && idx - last[1] <= 2 * CONTEXT) last[1] = idx;
    else groups.push([idx, idx]);
  }

  // Old/new line number before each op.
  const oldNo: number[] = [];
  const newNo: number[] = [];
  let o = 1;
  let nw = 1;
  for (const op of ops) {
    oldNo.push(o);
    newNo.push(nw);
    if (op.kind !== "+") o++;
    if (op.kind !== "-") nw++;
  }

  const out: string[] = [];
  for (const [first, lastIdx] of groups) {
    const from = Math.max(0, first - CONTEXT);
    const to = Math.min(ops.length - 1, lastIdx + CONTEXT);
    const slice = ops.slice(from, to + 1);
    const oldLen = slice.filter((x) => x.kind !== "+").length;
    const newLen = slice.filter((x) => x.kind !== "-").length;
    // Unified diff convention: an empty side starts at the line before.
    const oldStart = oldLen === 0 ? oldNo[from]! - 1 : oldNo[from]!;
    const newStart = newLen === 0 ? newNo[from]! - 1 : newNo[from]!;
    out.push(`@@ -${oldStart},${oldLen} +${newStart},${newLen} @@`);
    for (const x of slice) out.push(x.kind + x.text);
  }
  return out.join("\n") + "\n";
}

/** One file's section of a git-style unified diff. */
export function fileDiff(oldPath: string | null, newPath: string | null, oldText: string, newText: string): string {
  const hunks = unifiedHunks(oldText, newText);
  const a = oldPath ?? newPath ?? "";
  const b = newPath ?? oldPath ?? "";
  return (
    `diff --git a/${a} b/${b}\n` +
    `--- ${oldPath ? `a/${oldPath}` : "/dev/null"}\n` +
    `+++ ${newPath ? `b/${newPath}` : "/dev/null"}\n` +
    hunks
  );
}
