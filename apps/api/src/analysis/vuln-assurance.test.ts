import { test } from "node:test";
import assert from "node:assert/strict";
import { humanConfirmed, needsReview, validationLabel, vulnConfidence } from "./vuln-assurance.js";
import { fromBackup, fromCodeAnalysis, fromInfra } from "./vuln-sources.js";
import { webProof, webVulnItems } from "../lib/web-scan.js";
import type { WebFinding } from "./web.js";

test("confidence: an observation with its evidence is verified, in the verified band", () => {
  const c = vulnConfidence({ severity: "high", proof: "observed", evidence: "sshd -T : permitrootlogin yes", location: "ssh", reproducible: true });
  assert.equal(c.assurance, "verified");
  assert.ok(c.confidence >= 75 && c.confidence <= 99);
  assert.deepEqual(c.factors.map((f) => f.factor), ["base", "evidence", "location", "reproducible"]);
});

test("confidence: an observation whose proof was not kept is only likely", () => {
  const c = vulnConfidence({ severity: "high", proof: "observed", evidence: null });
  assert.equal(c.assurance, "likely");
  assert.ok(c.factors.some((f) => f.factor === "no_evidence"));
});

test("confidence: a declared version is never a proof", () => {
  const c = vulnConfidence({ severity: "critical", proof: "observed", evidence: "Server: Apache/2.4.41", versionOnly: true });
  assert.equal(c.assurance, "likely");
  assert.ok(c.factors.some((f) => f.factor === "version_only" && f.points < 0));
});

test("confidence: an indirect sign is likely, a weak signal uncertain, info is information", () => {
  assert.equal(vulnConfidence({ severity: "high", proof: "indicated", evidence: "x" }).assurance, "likely");
  assert.equal(vulnConfidence({ severity: "high", proof: "inferred", evidence: "x" }).assurance, "uncertain");
  assert.equal(vulnConfidence({ severity: "info", proof: "observed", evidence: "x" }).assurance, "information");
});

test("confidence: the engine's own assurance wins (code findings)", () => {
  assert.equal(vulnConfidence({ severity: "high", assurance: "uncertain", evidence: "ligne 3" }).assurance, "uncertain");
  assert.equal(vulnConfidence({ severity: "high", assurance: "verified", evidence: null }).assurance, "verified");
});

test("confidence: score stays within its level's band", () => {
  const low = vulnConfidence({ severity: "medium", proof: "inferred" });
  assert.ok(low.confidence >= 10 && low.confidence <= 44);
  const high = vulnConfidence({ severity: "medium", proof: "reproduced", evidence: "e", location: "l", reproducible: true, corroborated: true });
  assert.equal(high.confidence, 99);
});

test("human confirmation: verified, 100", () => {
  assert.deepEqual(humanConfirmed().confidence, 100);
  assert.equal(humanConfirmed().assurance, "verified");
});

test("needs review: high/critical without a verified proof only", () => {
  assert.equal(needsReview({ severity: "critical", assurance: "likely" }), true);
  assert.equal(needsReview({ severity: "high", assurance: "uncertain" }), true);
  assert.equal(needsReview({ severity: "critical", assurance: "verified" }), false);
  assert.equal(needsReview({ severity: "medium", assurance: "uncertain" }), false);
});

test("validation label follows the user-facing statuses", () => {
  assert.equal(validationLabel("verified"), "confirmed");
  assert.equal(validationLabel("likely"), "likely");
  assert.equal(validationLabel("uncertain"), "needs_review");
});

// ─── Per-source proof ────────────────────────────────────────────────────

test("code: each finding carries its engine's assurance", () => {
  const items = fromCodeAnalysis(
    {
      findings: [
        { type: "sast", severity: "high", title: "SQL", description: "", filePath: "a.ts", line: 3, confidence: "high", ruleId: "SQL_STRING_CONCAT" },
        { type: "sast", severity: "high", title: "Maybe", description: "", filePath: "b.ts", line: 1, confidence: "low", ruleId: "X" },
      ],
      secrets: [],
      dependencies: [],
    } as never,
    {},
  );
  assert.deepEqual(items.map((i) => i.assurance), ["verified", "uncertain"]);
});

test("infra: observed with evidence, reproducible with a verify command", () => {
  const [item] = fromInfra(
    [{ category: "ssh", checkId: "ssh.root", severity: "high", title: "Root SSH", detail: "d", recommendation: "r", evidence: "permitrootlogin yes", verifyCommand: "sudo sshd -T" }] as never,
    new Set(),
    { serverId: "s" },
  );
  assert.equal(item!.proof, "observed");
  assert.equal(item!.reproducible, true);
});

test("backup: a failed check is an observation", () => {
  const [item] = fromBackup([{ id: "age", ok: false, severity: "high", label: "Old", detail: "3 j", recommendation: "r" }] as never, {});
  assert.equal(item!.proof, "observed");
});

test("web: headers observed, exposed file reproduced, reflection indicated, ZAP keeps its confidence", () => {
  const f = (checkId: string, category: WebFinding["category"]): WebFinding => ({ checkId, category, severity: "high", title: checkId, detail: "", recommendation: "" });
  assert.equal(webProof(f("web.hsts_missing", "headers")), "observed");
  assert.equal(webProof(f("web.sensitive_file", "exposure")), "reproduced");
  assert.equal(webProof(f("DAST_OPEN_REDIRECT", "dast")), "reproduced");
  assert.equal(webProof(f("DAST_REFLECTED_XSS", "dast")), "indicated");
  assert.equal(webProof(f("api.unauthenticated_write", "api")), "indicated");
  assert.equal(webProof({ ...f("ZAP_1", "dast"), confidence: "low" }), "inferred");
  assert.equal(webProof({ ...f("ZAP_1", "dast"), confidence: "confirmed" }), "reproduced");
  const [item] = webVulnItems([f("web.hsts_missing", "headers")], "t", "s");
  assert.equal(item!.reproducible, true);
});

// ─── Second engine ───────────────────────────────────────────────────────

test("corroboration: two engines on a located line confirm a likely finding", () => {
  const c = vulnConfidence({ severity: "high", assurance: "likely", evidence: "ligne 12", location: "src/db.ts", corroborated: true });
  assert.equal(c.assurance, "verified");
  assert.ok(c.factors.some((f) => f.factor === "corroborated"));
  // Never an uncertain one, and never without a location.
  assert.equal(vulnConfidence({ severity: "high", assurance: "uncertain", evidence: "e", location: "a", corroborated: true }).assurance, "uncertain");
  assert.equal(vulnConfidence({ severity: "high", assurance: "likely", evidence: "e", location: null, corroborated: true }).assurance, "likely");
});

test("corroboration reaches the hub item from the code finding", () => {
  const [item] = fromCodeAnalysis(
    {
      findings: [{ type: "sast", severity: "high", title: "SQL", description: "", filePath: "a.ts", line: 3, confidence: "medium", ruleId: "SQL_STRING_CONCAT", corroboratedBy: ["semgrep"] }],
      secrets: [],
      dependencies: [],
    } as never,
    {},
  );
  assert.equal(item!.corroborated, true);
  assert.deepEqual(item!.sourceRef.corroboratedBy, ["semgrep"]);
});
