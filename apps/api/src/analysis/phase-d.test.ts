import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateProbe, injectionPoints, markerFor, probesFor, REDIRECT_PROBE_HOST, sqlErrorIn, type InjectionPoint, type ProbeAnswer } from "./dast.js";
import { parseZap, plain, ZapFormatError } from "./zap.js";
import { bumpPackageJson, compareSemver, fixBranchName, fixVersionFor } from "./remediation.js";
import { BUILTIN_RULES, evaluateRule, type DetectionEvent, type DetectionRuleSpec } from "./detection.js";
import { ADMISSION_RULES, admissionPolicies } from "./kyverno.js";
import { ruleDefinitionSchema } from "@codegate/shared";

// ─── Active DAST (light) ──────────────────────────────────────────────────

const doc = {
  openapi: "3.0.0",
  paths: {
    "/search": { get: { parameters: [{ in: "query", name: "q", schema: { type: "string" } }, { in: "query", name: "page", schema: { type: "integer" } }] } },
    "/items/{id}": { get: { parameters: [{ in: "query", name: "x", schema: { type: "string" } }] } },
    "/login": { get: { parameters: [{ in: "query", name: "next", schema: { type: "string" } }, { in: "query", name: "mode", schema: { type: "string", enum: ["a", "b"] } }] } },
    "/write": { post: { parameters: [{ in: "query", name: "y", schema: { type: "string" } }] } },
  },
};

test("dast: injection points are GET string query parameters without path templates, plus common ones", () => {
  const points = injectionPoints(doc);
  const keys = points.map((p) => `${p.path}?${p.param}`);
  assert.ok(keys.includes("/search?q"));
  assert.ok(keys.includes("/login?next"));
  assert.ok(!keys.includes("/search?page"), "integers do not echo text");
  assert.ok(!keys.includes("/login?mode"), "enums do not echo text");
  assert.ok(!keys.some((k) => k.startsWith("/items/")), "path templates are skipped");
  assert.ok(!keys.includes("/write?y"), "only GET operations");
  assert.ok(keys.includes("/?q") && keys.includes("/?next"));
  assert.ok(injectionPoints(null).length > 0);
  assert.ok(points.length <= 15);
});

test("dast: redirect probes only on redirect-looking parameter names", () => {
  assert.deepEqual(probesFor({ path: "/", param: "next", from: "common" }), ["redirect", "xss"]);
  assert.deepEqual(probesFor({ path: "/", param: "q", from: "common" }), ["xss", "sqli"]);
  assert.match(markerFor("redirect", "abc"), new RegExp(REDIRECT_PROBE_HOST));
});

const point: InjectionPoint = { path: "/search", param: "q", from: "openapi" };
const html = (body: string, status = 200): ProbeAnswer => ({ status, contentType: "text/html; charset=utf-8", location: null, body });

test("dast: reflected XSS needs the marker unescaped in an HTML answer", () => {
  const t = "a1b2c3";
  assert.equal(evaluateProbe("xss", point, html(`<p>Résultats pour cg${t}"'<cgx${t}></p>`), t, "https://x.test")?.checkId, "DAST_REFLECTED_XSS");
  assert.equal(evaluateProbe("xss", point, html(`<p>cg${t}&quot;&#39;&lt;cgx${t}&gt;</p>`), t, "https://x.test"), null, "escaped output is safe");
  assert.equal(evaluateProbe("xss", point, { ...html(`<cgx${t}>`), contentType: "application/json" }, t, "https://x.test"), null, "JSON is not rendered as HTML");
});

test("dast: SQL error must be caused by the quote (absent from the benign answer)", () => {
  const t = "ff";
  const err = html("Warning: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version", 500);
  assert.equal(sqlErrorIn(err.body), "MySQL / MariaDB");
  const f = evaluateProbe("sqli", point, err, t, "https://x.test", html("ok"));
  assert.equal(f?.checkId, "DAST_SQL_ERROR");
  assert.equal(f?.cwe, "CWE-89");
  assert.equal(evaluateProbe("sqli", point, err, t, "https://x.test", err), null, "error already there without the quote");
  assert.equal(evaluateProbe("sqli", point, html("no results"), t, "https://x.test", html("ok")), null);
  assert.equal(sqlErrorIn('ERROR: unterminated quoted string at or near "\'"'), "PostgreSQL");
});

test("dast: open redirect only when Location points to the probe host", () => {
  const p: InjectionPoint = { path: "/login", param: "next", from: "openapi" };
  const r = (location: string, status = 302): ProbeAnswer => ({ status, contentType: "", location, body: "" });
  assert.equal(evaluateProbe("redirect", p, r(`https://${REDIRECT_PROBE_HOST}/abc`), "abc", "https://x.test")?.checkId, "DAST_OPEN_REDIRECT");
  assert.equal(evaluateProbe("redirect", p, r("/dashboard"), "abc", "https://x.test"), null);
  assert.equal(evaluateProbe("redirect", p, r(`https://x.test/?u=${REDIRECT_PROBE_HOST}`), "abc", "https://x.test"), null);
  assert.equal(evaluateProbe("redirect", p, r(`https://${REDIRECT_PROBE_HOST}/abc`, 200), "abc", "https://x.test"), null);
});

// ─── ZAP import ───────────────────────────────────────────────────────────

const zap = (site: string, alerts: unknown[]) => JSON.stringify({ "@version": "2.15.0", site: [{ "@name": site, alerts }] });
const alert = (over: Record<string, unknown> = {}) => ({
  pluginid: "40012",
  alert: "Cross Site Scripting (Reflected)",
  riskcode: "3",
  confidence: "2",
  desc: "<p>XSS &amp; co</p>",
  solution: "<p>Encode output</p>",
  cweid: "79",
  count: "1",
  instances: [{ uri: "https://app.test/search?q=x", method: "GET", param: "q" }],
  ...over,
});

test("zap: alerts of the target origin only, info and false positives ignored", () => {
  const r = parseZap(
    JSON.stringify({
      site: [
        { "@name": "https://app.test", alerts: [alert(), alert({ pluginid: "10021", alert: "X-Content-Type-Options", riskcode: "0" }), alert({ pluginid: "90", confidence: "0" })] },
        { "@name": "https://cdn.other.test", alerts: [alert()] },
      ],
    }),
    "https://app.test",
  );
  assert.equal(r.alerts.length, 1);
  assert.equal(r.ignored, 3);
  const a = r.alerts[0]!;
  assert.equal(a.checkId, "ZAP_40012");
  assert.equal(a.severity, "high");
  assert.equal(a.cwe, "CWE-79");
  assert.equal(a.subject, "/search");
  assert.equal(a.detail, "XSS & co");
  assert.deepEqual(r.sites, ["https://app.test", "https://cdn.other.test"]);
});

test("zap: same alert on the same path is merged; formats rejected", () => {
  const r = parseZap(zap("https://app.test:443", [alert(), alert({ riskcode: "2", instances: [{ uri: "https://app.test/search?lang=fr", param: "lang" }] })]), "https://app.test");
  assert.equal(r.alerts.length, 1);
  assert.equal(r.alerts[0]!.instances.length, 2);
  assert.equal(r.alerts[0]!.severity, "high");
  assert.throws(() => parseZap("{", "https://app.test"), ZapFormatError);
  assert.throws(() => parseZap("{}", "https://app.test"), ZapFormatError);
  assert.throws(() => parseZap(JSON.stringify({ site: [] }), "https://app.test"), /no_site/);
  assert.equal(plain("<p>a</p><p>b &lt;c&gt;</p>"), "a\nb <c>");
});

// ─── Remediation PR ───────────────────────────────────────────────────────

test("remediation: semver ordering and the version that fixes every advisory", () => {
  assert.ok(compareSemver("1.10.0", "1.9.9") > 0);
  assert.ok(compareSemver("2.0.0-beta.1", "2.0.0") < 0);
  assert.equal(compareSemver("1.2.3", "v1.2.3"), 0);
  assert.equal(fixVersionFor([{ fixedVersion: "4.17.21" }, { fixedVersion: "4.17.12" }]), "4.17.21");
  assert.equal(fixVersionFor([{ fixedVersion: "1.0.1" }, { fixedVersion: null }]), null, "one advisory without a fix");
  assert.equal(fixVersionFor([]), null);
  assert.equal(fixVersionFor([{ fixedVersion: ">=2" }]), null);
});

const manifest = `{
  "name": "demo",
  "dependencies": {
    "lodash": "^4.17.11",
    "left-pad": "1.0.0"
  },
  "devDependencies": {
    "@types/node": "~20.1.0",
    "lodash": "^4.0.0"
  }
}
`;

test("remediation: bump keeps formatting and range style, section by section", () => {
  const r = bumpPackageJson(manifest, "lodash", "4.17.21");
  assert.ok(r.ok);
  if (!r.ok) return;
  assert.equal(r.section, "dependencies");
  assert.equal(r.from, "^4.17.11");
  assert.equal(r.to, "^4.17.21");
  assert.equal(r.text, manifest.replace('"lodash": "^4.17.11"', '"lodash": "^4.17.21"'), "only that line changes");
  const exact = bumpPackageJson(manifest, "left-pad", "1.3.0");
  assert.ok(exact.ok && exact.to === "1.3.0");
  const dev = bumpPackageJson(manifest, "@types/node", "20.2.0");
  assert.ok(dev.ok && dev.to === "~20.2.0" && dev.section === "devDependencies");
});

test("remediation: refusals", () => {
  assert.deepEqual(bumpPackageJson(manifest, "express", "5.0.0"), { ok: false, reason: "not_direct_dependency" });
  assert.deepEqual(bumpPackageJson(manifest, "lodash", "4.17.0"), { ok: false, reason: "already_fixed" });
  assert.deepEqual(bumpPackageJson("{", "lodash", "1.0.0"), { ok: false, reason: "invalid_manifest" });
  assert.deepEqual(bumpPackageJson('{"dependencies":{"a":"workspace:*"}}', "a", "1.0.0"), { ok: false, reason: "unsupported_range" });
  assert.deepEqual(bumpPackageJson('{"dependencies":{"a":"^1.0.0 || ^2.0.0"}}', "a", "2.1.0"), { ok: false, reason: "unsupported_range" });
  assert.equal(fixBranchName("@scope/pkg", "1.2.3"), "codegate/fix-scope-pkg-1.2.3");
});

// ─── Behavioural detection ────────────────────────────────────────────────

const NOW = new Date("2026-11-28T12:00:00Z");
let seq = 0;
const ev = (minutesAgo: number, over: Partial<DetectionEvent> = {}): DetectionEvent => ({
  id: `e${++seq}`,
  eventTime: new Date(NOW.getTime() - minutesAgo * 60_000),
  source: "idp",
  eventType: "authentication_success",
  outcome: "success",
  severity: "info",
  sourceIp: "203.0.113.10",
  destinationIp: null,
  destinationPort: null,
  userRef: "alice",
  hostRef: "vpn",
  ...over,
});
const rule = (code: string) => BUILTIN_RULES.find((r) => r.code === code)!;

test("behaviour: a login from an address never seen for the account fires; known addresses do not", () => {
  const history = Array.from({ length: 6 }, (_, i) => ev(60 * 24 * (i + 1)));
  const fresh = ev(10, { sourceIp: "198.51.100.7" });
  const out = evaluateRule(rule("BEHAV-001"), [ev(5), fresh], { baseline: [...history, ev(5), fresh], now: NOW });
  assert.equal(out.length, 1);
  assert.deepEqual(out[0]!.eventIds, [fresh.id]);
  assert.match(out[0]!.summary, /198\.51\.100\.7/);
  assert.equal(evaluateRule(rule("BEHAV-001"), [ev(5)], { baseline: history, now: NOW }).length, 0);
});

test("behaviour: no history (new account) is not an anomaly", () => {
  const out = evaluateRule(rule("BEHAV-001"), [ev(5, { sourceIp: "198.51.100.7" })], { baseline: [ev(60 * 30)], now: NOW });
  assert.equal(out.length, 0);
});

test("behaviour: spike compares with the usual count per window", () => {
  const fail = (m: number) => ev(m, { eventType: "authentication_failed", outcome: "failure" });
  // Usual: ~2 failures per hour over 14 days (672), now 40 in the last hour.
  const baseline = Array.from({ length: 672 }, (_, i) => fail(60 + i * 30));
  const current = Array.from({ length: 40 }, (_, i) => fail(i));
  const out = evaluateRule(rule("BEHAV-003"), current, { baseline, now: NOW });
  assert.equal(out.length, 1);
  assert.match(out[0]!.summary, /40 événement/);
  // Same volume as usual: nothing.
  const busy = Array.from({ length: 14 * 24 * 40 }, (_, i) => fail(60 + i * 1.5));
  assert.equal(evaluateRule(rule("BEHAV-003"), current, { baseline: busy, now: NOW }).length, 0);
  // Below the floor: nothing even without history.
  assert.equal(evaluateRule(rule("BEHAV-003"), current.slice(0, 10), { baseline: [], now: NOW }).length, 0);
});

test("behaviour: custom definitions are validated by the shared schema", () => {
  const custom: DetectionRuleSpec = {
    code: "X-1",
    name: "x",
    severity: "low",
    mitre: [],
    definition: { kind: "novelty", match: { eventType: "authentication_success" }, field: "hostRef", windowMinutes: 60, baselineDays: 30, minBaseline: 3, groupBy: ["userRef"] },
  };
  assert.ok(ruleDefinitionSchema.safeParse(custom.definition).success);
  assert.ok(!ruleDefinitionSchema.safeParse({ ...custom.definition, baselineDays: 90 }).success, "30 days max");
  assert.ok(!ruleDefinitionSchema.safeParse({ ...custom.definition, groupBy: [] }).success, "novelty needs a group");
  assert.ok(!ruleDefinitionSchema.safeParse({ kind: "spike", match: {}, windowMinutes: 60, baselineDays: 7, factor: 3, minCount: 10, groupBy: [] }).success, "a match needs a type or a source");
  assert.ok(ruleDefinitionSchema.safeParse({ kind: "spike", match: { source: "waf" }, windowMinutes: 60, baselineDays: 7, factor: 3, minCount: 10, groupBy: [] }).success);
});

// ─── Kubernetes admission ─────────────────────────────────────────────────

test("kyverno: one ClusterPolicy per K8s rule, Audit by default", () => {
  const yaml = admissionPolicies();
  assert.equal(yaml.match(/^kind: ClusterPolicy$/gm)?.length, ADMISSION_RULES.length);
  assert.equal(yaml.match(/validationFailureAction: Audit/g)?.length, ADMISSION_RULES.length);
  assert.ok(!/Enforce$/m.test(yaml));
  for (const r of ADMISSION_RULES) assert.ok(yaml.includes(`codegate.io/rule: ${r.rule}`), r.rule);
  assert.equal(admissionPolicies("Enforce").match(/validationFailureAction: Enforce/g)?.length, ADMISSION_RULES.length);
  assert.ok(!/\t/.test(yaml), "YAML has no tabs");
});
