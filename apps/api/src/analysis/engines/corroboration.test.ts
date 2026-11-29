import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeSemgrepFindings } from "./registry.js";
import type { FindingResult } from "../types.js";

const f = (over: Partial<FindingResult>): FindingResult => ({ type: "sast", severity: "high", title: "t", description: "d", filePath: "a.ts", line: 4, ...over });

test("semgrep: a known issue is corroborated, a new one appended, nothing doubled", () => {
  const existing = [f({ ruleId: "SQL_STRING_CONCAT", cwe: "CWE-89" })];
  const merged = mergeSemgrepFindings(existing, [f({ ruleId: "semgrep.sqli", cwe: "CWE-89" }), f({ ruleId: "semgrep.xss", cwe: "CWE-79", line: 9 })]);
  assert.equal(merged.length, 2);
  assert.deepEqual(merged[0]!.corroboratedBy, ["semgrep"]);
  assert.equal(merged[1]!.ruleId, "semgrep.xss");
  assert.equal(existing[0]!.corroboratedBy, undefined, "input left untouched");
});
