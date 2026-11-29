import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeIac } from "./iac.js";
import { IacToolFormatError, mergeIacToolFindings, parseCheckov, parseKics, relativePath } from "./iac-tools.js";

/**
 * Recorded outputs: Checkov 3.2.470 and KICS 2.1.13, run in the scanner
 * sandbox (no network, read-only source) on fixtures/iac-tools/src.
 */
const dir = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "iac-tools");
const read = (name: string) => readFileSync(join(dir, name), "utf8");
const lines = readdirSync(join(dir, "src")).flatMap((file) => read(join("src", file)).split("\n").map((content, i) => ({ file, line: i + 1, content })));
const inHouse = analyzeIac(lines);

test("iac fixture: the in-house rules see the six planted issues", () => {
  assert.deepEqual(inHouse.map((f) => `${f.ruleId} ${f.filePath}:${f.line}`).sort(), [
    "IAC_OPEN_ADMIN_PORT main.tf:8",
    "IAC_PUBLIC_BUCKET main.tf:18",
    "IAC_PUBLIC_DATABASE main.tf:26",
    "IAC_UNENCRYPTED_STORAGE main.tf:27",
    "K8S_PRIVILEGED_CONTAINER deploy.yaml:18",
    "K8S_UNPINNED_IMAGE deploy.yaml:16",
  ]);
});

test("checkov: recorded report normalised, repository-relative, with in-house equivalents", () => {
  const found = parseCheckov(read("checkov-report.json"));
  assert.equal(found.length, 42);
  const ssh = found.find((f) => f.toolCheckId === "CKV_AWS_24")!;
  assert.equal(ssh.filePath, "main.tf");
  assert.deepEqual(ssh.lines, [1, 10]);
  assert.equal(ssh.sameAs, "IAC_OPEN_ADMIN_PORT");
  assert.equal(ssh.severity, "critical", "open-source Checkov has no severity: the in-house rule's is used");
  assert.equal(ssh.ruleId, "checkov/CKV_AWS_24");
  assert.equal(found.find((f) => f.toolCheckId === "CKV_K8S_16")?.filePath, "deploy.yaml");
  // An unmapped best-practice check is low, not an emergency.
  assert.equal(found.find((f) => f.toolCheckId === "CKV_AWS_18")?.severity, "low");
  assert.ok(found.every((f) => f.type === "config" && f.filePath && f.line! >= 1));
});

test("kics: recorded report normalised, paths fixed, info dropped", () => {
  const found = parseKics(read("kics-report.json"));
  assert.equal(found.length, 32);
  assert.ok(found.every((f) => f.filePath === "main.tf" || f.filePath === "deploy.yaml"), "../src/ prefix removed");
  const db = found.find((f) => f.title.startsWith("RDS DB Instance Publicly Accessible"))!;
  assert.equal(db.sameAs, "IAC_PUBLIC_DATABASE");
  assert.equal(db.severity, "critical");
  assert.equal(db.line, 26);
  assert.ok(found.every((f) => f.severity !== "info"));
  const info = JSON.stringify({ queries: [{ query_id: "q1", query_name: "Note", severity: "INFO", files: [{ file_name: "a.tf", line: 1 }] }] });
  assert.equal(parseKics(info).length, 0);
});

test("merge: every in-house finding corroborated by each tool, never reported twice", () => {
  for (const [tool, found] of [["checkov", parseCheckov(read("checkov-report.json"))], ["kics", parseKics(read("kics-report.json"))]] as const) {
    const m = mergeIacToolFindings(inHouse, found);
    assert.equal(m.corroborated, 6, tool);
    assert.ok(m.inHouse.every((f) => f.corroboratedBy?.includes(tool)), tool);
    // No added finding is the same issue as an in-house one.
    const mapped = new Set(found.filter((f) => f.sameAs).map((f) => f.ruleId));
    for (const a of m.added) {
      const same = found.find((f) => f.ruleId === a.ruleId && f.line === a.line)?.sameAs;
      assert.ok(!same || !inHouse.some((i) => i.ruleId === same && i.filePath === a.filePath), `${tool} ${a.ruleId} duplicates an in-house finding`);
    }
    assert.ok(mapped.size > 0);
    // The input is not mutated.
    assert.ok(inHouse.every((f) => !f.corroboratedBy));
  }
});

test("merge: open ingress and admin port are one issue; a tool-only issue is added once", () => {
  const ingress = { type: "config" as const, severity: "high" as const, title: "x", description: "x", filePath: "a.tf", line: 5, ruleId: "kics/q", tool: "kics" as const, toolCheckId: "q", sameAs: "IAC_OPEN_INGRESS", lines: [5, 5] as [number, number] };
  const m = mergeIacToolFindings([{ type: "config", severity: "critical", title: "SSH", description: "", filePath: "a.tf", line: 7, ruleId: "IAC_OPEN_ADMIN_PORT" }], [ingress, { ...ingress, sameAs: null, ruleId: "kics/other" }, { ...ingress, sameAs: null, ruleId: "kics/other" }]);
  assert.equal(m.corroborated, 1);
  assert.equal(m.added.length, 1);
  assert.equal("tool" in m.added[0]!, false, "tool internals are not part of the finding");
});

test("iac tools: paths and malformed reports", () => {
  assert.equal(relativePath("/main.tf"), "main.tf");
  assert.equal(relativePath("/src/infra/main.tf"), "infra/main.tf");
  assert.equal(relativePath("../src/k8s/deploy.yaml"), "k8s/deploy.yaml");
  assert.throws(() => parseCheckov("nope"), IacToolFormatError);
  assert.throws(() => parseCheckov(JSON.stringify({ foo: 1 })), IacToolFormatError);
  assert.throws(() => parseKics(JSON.stringify({ results: [] })), IacToolFormatError);
  // Checkov on a directory with nothing to scan prints a bare summary.
  assert.deepEqual(parseCheckov(JSON.stringify({ passed: 0, failed: 0, skipped: 0, parsing_errors: 0, resource_count: 0, checkov_version: "3.2.470" })), []);
});
