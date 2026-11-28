import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateControl, evaluateFramework, FRAMEWORKS, matches, type ComplianceFacts, type Control } from "./compliance.js";
import { BUILTIN_RULES, evaluateRule, type DetectionEvent, type DetectionRuleSpec } from "./detection.js";
import { maskRaw, normalizeEvents } from "./events.js";
import { familyOf, parseProwler, ProwlerFormatError } from "./prowler.js";
import { crc32, csv, safeText, xlsx } from "../lib/xlsx.js";
import { isDue, summaryMessage } from "../lib/metrics.js";

// ─── Compliance ───────────────────────────────────────────────────────────

const facts = (over: Partial<ComplianceFacts> = {}): ComplianceFacts => ({
  activeVulns: [],
  modules: new Set(["code", "infra"]),
  signals: {},
  attestations: new Map(),
  now: new Date("2026-11-28T12:00:00Z"),
  ...over,
});

test("compliance: pattern matching on rule ids and categories", () => {
  assert.ok(matches("tls.*", { ruleId: "tls.cert_expiry", category: "infra" }));
  assert.ok(matches("category:sast", { ruleId: "SQL_STRING_CONCAT", category: "sast" }));
  assert.ok(matches("SQL_STRING_CONCAT", { ruleId: "SQL_STRING_CONCAT", category: "sast" }));
  assert.ok(!matches("tls.*", { ruleId: "web.hsts_missing", category: "web" }));
});

const control: Control = { code: "X", title: "Réseau", rules: ["port.public", "firewall.*"], modules: ["infra"], guidance: "g" };

test("compliance: open gap ⇒ non compliant; only low gaps ⇒ partial; none with data ⇒ compliant", () => {
  const gap = { id: "v1", ruleId: "firewall.inactive", category: "infra", severity: "high" as const, title: "Pare-feu inactif" };
  assert.equal(evaluateControl(control, "fw", facts({ activeVulns: [gap] })).status, "non_compliant");
  assert.equal(evaluateControl(control, "fw", facts({ activeVulns: [{ ...gap, severity: "low" }] })).status, "partial");
  assert.equal(evaluateControl(control, "fw", facts()).status, "compliant");
});

test("compliance: no data source ⇒ not assessed, never green", () => {
  const r = evaluateControl(control, "fw", facts({ modules: new Set(["code"]) }));
  assert.equal(r.status, "not_assessed");
  assert.match(r.reasons[0]!, /un serveur/);
});

test("compliance: manual controls need a valid attestation; not applicable is honoured", () => {
  const manual: Control = { code: "M", title: "Formation", manual: true, guidance: "g" };
  assert.equal(evaluateControl(manual, "fw", facts()).status, "not_assessed");
  const attested = facts({ attestations: new Map([["fw:M", { status: "compliant", reviewBy: new Date("2027-06-01"), note: null, evidenceUrl: "https://x" }]]) });
  assert.equal(evaluateControl(manual, "fw", attested).status, "compliant");
  const lapsed = facts({ attestations: new Map([["fw:M", { status: "compliant", reviewBy: new Date("2026-01-01"), note: null, evidenceUrl: null }]]) });
  assert.equal(evaluateControl(manual, "fw", lapsed).status, "not_assessed");
  const na = facts({ attestations: new Map([["fw:X", { status: "not_applicable", reviewBy: null, note: "pas de serveur", evidenceUrl: null }]]) });
  assert.equal(evaluateControl(control, "fw", na).status, "not_applicable");
});

test("compliance: signals decide; framework score ignores the unassessed", () => {
  const mfa: Control = { code: "S", title: "MFA", signals: ["mfa_coverage"], guidance: "g" };
  assert.equal(evaluateControl(mfa, "fw", facts({ signals: { mfa_coverage: false } })).status, "non_compliant");
  assert.equal(evaluateControl(mfa, "fw", facts({ signals: { mfa_coverage: true } })).status, "compliant");
  const r = evaluateFramework({ id: "fw", name: "T", version: "1", description: "", controls: [control, mfa, { code: "M", title: "m", manual: true, guidance: "g" }] }, facts({ signals: { mfa_coverage: false } }));
  assert.deepEqual(r.counts, { compliant: 1, partial: 0, non_compliant: 1, not_assessed: 1, not_applicable: 0 });
  assert.equal(r.score, 50);
});

test("compliance: every framework has unique control codes and actionable guidance", () => {
  for (const fw of FRAMEWORKS) {
    const codes = fw.controls.map((c) => c.code);
    assert.equal(new Set(codes).size, codes.length, `${fw.id}: duplicate code`);
    for (const c of fw.controls) {
      assert.ok(c.rules?.length || c.signals?.length || c.manual, `${fw.id} ${c.code}: no way to assess`);
      if (c.rules?.length) assert.ok(c.modules?.length, `${fw.id} ${c.code}: rules without modules`);
      assert.ok(c.guidance.length > 10);
    }
  }
});

// ─── Detection ────────────────────────────────────────────────────────────

const t0 = Date.UTC(2026, 10, 28, 10, 0, 0);
let n = 0;
const ev = (over: Partial<DetectionEvent> & { at: number }): DetectionEvent => ({
  id: `e${++n}`,
  eventTime: new Date(t0 + over.at * 1000),
  source: "idp",
  eventType: "authentication_failed",
  outcome: null,
  severity: "info",
  sourceIp: "203.0.113.7",
  destinationIp: null,
  destinationPort: null,
  userRef: "ana@acme.io",
  hostRef: null,
  ...over,
});
const rule = (code: string) => BUILTIN_RULES.find((r) => r.code === code)!;

test("detection AUTH-001: 10 failures then a success for the same IP and account", () => {
  const fails = Array.from({ length: 10 }, (_, i) => ev({ at: i * 20 }));
  const ok = ev({ at: 300, eventType: "authentication_success" });
  const d = evaluateRule(rule("AUTH-001"), [...fails, ok]);
  assert.equal(d.length, 1);
  assert.equal(d[0]!.groupKey, "sourceIp=203.0.113.7|userRef=ana@acme.io");
  assert.equal(d[0]!.eventIds.length, 11);
  // 9 failures are not enough; a success from another IP does not count.
  assert.deepEqual(evaluateRule(rule("AUTH-001"), [...fails.slice(1), ok]), []);
  assert.deepEqual(evaluateRule(rule("AUTH-001"), [...fails, { ...ok, sourceIp: "198.51.100.1" }]), []);
  // Outside the 10-minute window.
  assert.deepEqual(evaluateRule(rule("AUTH-001"), [...fails, ev({ at: 2000, eventType: "authentication_success" })]), []);
});

test("detection threshold and distinct: brute force on an account, password spraying, port scan", () => {
  const brute = Array.from({ length: 20 }, (_, i) => ev({ at: i * 10, sourceIp: `198.51.100.${i}` }));
  assert.equal(evaluateRule(rule("AUTH-002"), brute).length, 1, "per account, whatever the IP");
  const spray = Array.from({ length: 10 }, (_, i) => ev({ at: i * 30, userRef: `user${i}@acme.io` }));
  const s = evaluateRule(rule("AUTH-003"), spray);
  assert.equal(s.length, 1);
  assert.equal(s[0]!.groupKey, "sourceIp=203.0.113.7");
  const scan = Array.from({ length: 25 }, (_, i) => ev({ at: i, eventType: "connection_attempt", destinationIp: "10.0.0.5", destinationPort: 1000 + i }));
  assert.equal(evaluateRule(rule("NET-001"), scan).length, 1);
  const samePort = scan.map((e) => ({ ...e, destinationPort: 443 }));
  assert.deepEqual(evaluateRule(rule("NET-001"), samePort), [], "many hits on one port is not a scan");
});

test("detection single: audit logging disabled fires at once; events without the group field are ignored", () => {
  assert.equal(evaluateRule(rule("CLOUD-001"), [ev({ at: 0, eventType: "cloudtrail_stop_logging", userRef: null })]).length, 1);
  assert.deepEqual(evaluateRule(rule("CLOUD-002"), [ev({ at: 0, eventType: "access_key_created", userRef: null })]), []);
  const custom: DetectionRuleSpec = { code: "X-1", name: "x", severity: "low", mitre: [], definition: { kind: "single", match: { source: "waf", minSeverity: "high" } } };
  assert.equal(evaluateRule(custom, [ev({ at: 0, source: "waf", severity: "medium" }), ev({ at: 1, source: "waf", severity: "critical" })])[0]!.eventIds.length, 1);
});

// ─── Normalization ────────────────────────────────────────────────────────

const now = new Date("2026-11-28T12:00:00Z");

test("events: CodeGate format, masking of credentials, rejected entries by index", () => {
  const r = normalizeEvents(
    "codegate",
    {
      events: [
        { timestamp: "2026-11-28T11:59:00Z", source: "App", type: "LoginFailed", sourceIp: "203.0.113.7", user: "ana", raw: { headers: { Authorization: "Bearer abc", accept: "x" }, password: "p" } },
        { timestamp: "2026-11-28T11:59:00Z", type: "x" },
        { timestamp: "2020-01-01T00:00:00Z", source: "app", type: "old" },
        { timestamp: "2026-11-28T11:00:00Z", source: "app", type: "y", sourceIp: "not-an-ip" },
      ],
    },
    now,
  );
  assert.equal(r.events.length, 2);
  assert.equal(r.events[0]!.eventType, "login_failed");
  assert.deepEqual(r.events[0]!.raw, { headers: { Authorization: "[masqué]", accept: "x" }, password: "[masqué]" });
  assert.equal(r.events[1]!.sourceIp, null, "an invalid IP is dropped, not stored");
  assert.deepEqual(r.rejected, [{ index: 1, error: "type_and_source_required" }, { index: 2, error: "timestamp_out_of_range" }]);
  assert.equal(JSON.stringify(maskRaw({ api_key: "k", nested: { client_secret: "s" } })), '{"api_key":"[masqué]","nested":{"client_secret":"[masqué]"}}');
});

test("events: CloudTrail console logins, StopLogging, admin policy", () => {
  const r = normalizeEvents(
    "cloudtrail",
    {
      Records: [
        { eventTime: "2026-11-28T11:00:00Z", eventName: "ConsoleLogin", sourceIPAddress: "203.0.113.7", userIdentity: { arn: "arn:aws:iam::1:user/ana" }, responseElements: { ConsoleLogin: "Failure" } },
        { eventTime: "2026-11-28T11:01:00Z", eventName: "ConsoleLogin", sourceIPAddress: "203.0.113.7", userIdentity: { arn: "arn:aws:iam::1:user/ana" }, responseElements: { ConsoleLogin: "Success" } },
        { eventTime: "2026-11-28T11:02:00Z", eventName: "StopLogging", eventSource: "cloudtrail.amazonaws.com", userIdentity: { arn: "arn:aws:iam::1:user/ana" } },
        { eventTime: "2026-11-28T11:03:00Z", eventName: "AttachUserPolicy", requestParameters: { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }, userIdentity: { userName: "bob" } },
      ],
    },
    now,
  );
  assert.deepEqual(r.events.map((e) => [e.eventType, e.outcome]), [
    ["authentication_failed", "failure"],
    ["authentication_success", "success"],
    ["cloudtrail_stop_logging", "success"],
    ["role_granted_admin", "success"],
  ]);
  assert.equal(r.events[2]!.severity, "high");
  assert.equal(r.events[3]!.userRef, "bob");
});

test("events: ECS documents", () => {
  const r = normalizeEvents(
    "ecs",
    [{ "@timestamp": "2026-11-28T11:00:00Z", event: { action: "user_login", outcome: "failure", module: "okta", severity: 80 }, source: { ip: "203.0.113.9" }, user: { name: "ana" } }],
    now,
  );
  assert.deepEqual([r.events[0]!.eventType, r.events[0]!.source, r.events[0]!.severity, r.events[0]!.sourceIp], ["authentication_failed", "okta", "high", "203.0.113.9"]);
});

// ─── Prowler ──────────────────────────────────────────────────────────────

test("prowler: OCSF report — failed checks kept, passed counted, family and exposure derived", () => {
  const report = parseProwler(
    JSON.stringify([
      {
        status_code: "FAIL",
        severity: "Critical",
        metadata: { event_code: "s3_bucket_public_access" },
        finding_info: { title: "Bucket is public", desc: "d" },
        resources: [{ uid: "arn:aws:s3:::acme-assets", type: "AwsS3Bucket", region: "eu-west-3" }],
        cloud: { provider: "aws", account: { uid: "123456789012", name: "prod" } },
        remediation: { desc: "Block public access" },
      },
      { status_code: "PASS", severity: "High", metadata: { event_code: "iam_root_mfa_enabled" }, finding_info: { title: "ok" }, resources: [{ uid: "root" }], cloud: { provider: "aws", account: { uid: "123456789012" } } },
      { status_code: "FAIL", severity: "Medium", metadata: { event_code: "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22" }, finding_info: { title: "SG open" }, resources: [{ uid: "sg-1" }] },
    ]),
  );
  assert.equal(report.provider, "aws");
  assert.equal(report.accountUid, "123456789012");
  assert.equal(report.passed, 1);
  assert.deepEqual(report.findings.map((f) => [f.ruleId, f.severity, f.exposure]), [
    ["cloud.storage.s3_bucket_public_access", "critical", "public"],
    ["cloud.network.ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "medium", "public"],
  ]);
});

test("prowler: classic JSON accepted; other documents refused", () => {
  const r = parseProwler(JSON.stringify([{ Status: "FAIL", CheckID: "iam_user_mfa_enabled_console_access", CheckTitle: "MFA", Severity: "high", ResourceArn: "arn:aws:iam::1:user/bob", Provider: "aws", AccountId: "1" }]));
  assert.equal(r.findings[0]!.ruleId, "cloud.mfa.iam_user_mfa_enabled_console_access");
  assert.throws(() => parseProwler('[{"hello":1}]'), (e: unknown) => e instanceof ProwlerFormatError && e.message === "not_prowler");
  assert.equal(familyOf("rds_instance_storage_encrypted"), "encryption");
  assert.equal(familyOf("iam_policy_no_administrative_privileges"), "iam");
});

// ─── Exports ──────────────────────────────────────────────────────────────

test("xlsx: a valid stored ZIP with the workbook parts; formulas neutralised", () => {
  const buf = xlsx("Vulnérabilités", ["A", "B"], [["=HYPERLINK(\"x\")", 3], [null, new Date("2026-11-28T10:00:00Z")]]);
  assert.equal(buf.readUInt32LE(0), 0x04034b50);
  assert.equal(buf.readUInt32LE(buf.length - 22), 0x06054b50);
  const text = buf.toString("utf8");
  for (const part of ["[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml"]) assert.ok(text.includes(part));
  assert.ok(text.includes("'=HYPERLINK"), "formula prefixed with a quote");
  assert.ok(text.includes("<v>3</v>"));
  assert.equal(crc32(Buffer.from("123456789")), 0xcbf43926, "standard CRC-32 check value");
});

test("csv and safeText: injection-safe, quoted when needed", () => {
  assert.equal(safeText("+33 6"), "'+33 6");
  assert.equal(safeText("@SUM(A1)"), "'@SUM(A1)");
  assert.equal(csv(["a", "b"], [['x, "y"', -1]]), 'a,b\r\n"x, ""y""",-1\r\n');
});

// ─── Scheduled summary ────────────────────────────────────────────────────

test("summary e-mails: due on Mondays (weekly) and the 1st (monthly), once per period", () => {
  const monday = new Date("2026-11-30T06:00:00Z");
  assert.equal(isDue("weekly", null, monday), true);
  assert.equal(isDue("weekly", new Date("2026-11-30T05:00:00Z"), monday), false);
  assert.equal(isDue("weekly", null, new Date("2026-11-28T06:00:00Z")), false);
  assert.equal(isDue("monthly", null, new Date("2026-12-01T06:00:00Z")), true);
  assert.equal(isDue("monthly", new Date("2026-11-15T00:00:00Z"), new Date("2026-12-01T06:00:00Z")), false);
  const msg = summaryMessage("a@b.c", "Acme <Inc>", { score: 72, open: 4, openBySeverity: { critical: 1, high: 1, medium: 2, low: 0, info: 0 }, overdue: 1, slaCompliance: 80, exposedCritical: 0, incidentsOpen: 0, compliance: [{ id: "iso27001", name: "ISO/IEC 27001", score: 64 }] }, 65, "https://app/executive");
  assert.match(msg.subject, /72\/100/);
  assert.match(msg.text, /\(\+7\)/);
  assert.match(msg.html, /Acme &lt;Inc&gt;/, "organization name escaped");
});
