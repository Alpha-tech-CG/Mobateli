import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePoint, replayPlan, sameFinding } from "./replay.js";
import { vulnConfidence } from "./vuln-assurance.js";
import type { WebFinding } from "./web.js";

const web = (ruleId: string, location: string | null, scopeKey = "t1") => ({ source: "web", scopeKey, ruleId, location });

test("replay plan: passive checks re-read the site, one sensitive path at most", () => {
  assert.deepEqual(replayPlan(web("web.hsts_missing", "strict-transport-security")), { kind: "passive", paths: [] });
  assert.deepEqual(replayPlan(web("tls.legacy_protocol", "protocol")), { kind: "passive", paths: [] });
  assert.deepEqual(replayPlan(web("web.sensitive_file", "/.env")), { kind: "passive", paths: ["/.env"] });
});

test("replay plan: an active finding replays its single probe", () => {
  assert.deepEqual(replayPlan(web("DAST_REFLECTED_XSS", "/search?q=", "dast:t1")), {
    kind: "dast",
    probe: "xss",
    point: { path: "/search", param: "q", from: "common" },
  });
  assert.equal((replayPlan(web("DAST_SQL_ERROR", "/item?id=", "dast:t1")) as { probe: string }).probe, "sqli");
  assert.deepEqual(replayPlan(web("DAST_OPEN_REDIRECT", "nonsense", "dast:t1")), { error: "not_replayable" });
});

test("replay plan: OpenAPI, ZAP and non-web entries", () => {
  assert.deepEqual(replayPlan(web("api.unauthenticated_write", "POST /users")), { kind: "openapi" });
  assert.deepEqual(replayPlan(web("ZAP_10021", "x", "zap:t1")), { error: "zap_not_replayable" });
  assert.deepEqual(replayPlan({ source: "infra", scopeKey: "s", ruleId: "ssh.root", location: "x" }), { error: "not_replayable" });
});

test("parse point: path and parameter only", () => {
  assert.deepEqual(parsePoint("/a/b?next="), { path: "/a/b", param: "next", from: "common" });
  assert.equal(parsePoint("https://evil/?q="), null);
  assert.equal(parsePoint("/a?q=1"), null);
});

test("same finding: same check and same subject", () => {
  const f = (checkId: string, subject?: string): WebFinding => ({ checkId, category: "headers", severity: "low", title: `${checkId} title`, detail: "", recommendation: "", ...(subject ? { subject } : {}) });
  const fresh = [f("web.version_disclosure", "server"), f("web.version_disclosure", "x-powered-by")];
  assert.equal(sameFinding(fresh, { ruleId: "web.version_disclosure", location: "x-powered-by" }), fresh[1]);
  assert.equal(sameFinding(fresh, { ruleId: "web.hsts_missing", location: "strict-transport-security" }), null);
});

test("confidence: a reproduced replay adds points, a failed one drops to uncertain", () => {
  const ok = vulnConfidence({ severity: "high", proof: "observed", evidence: "e", reproducible: true, replay: "reproduced" });
  assert.equal(ok.assurance, "verified");
  assert.ok(ok.factors.some((f) => f.factor === "replayed"));
  const gone = vulnConfidence({ severity: "high", proof: "observed", evidence: "e", reproducible: true, replay: "not_reproduced" });
  assert.equal(gone.assurance, "uncertain");
  assert.ok(gone.confidence <= 44);
});
