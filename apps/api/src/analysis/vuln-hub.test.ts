import { test } from "node:test";
import assert from "node:assert/strict";
import type { AgentReport } from "@codegate/shared";
import { computePriority, organizationScore } from "./priority.js";
import { fromBackup, fromCodeAnalysis, fromInfra, vulnFingerprint } from "./vuln-sources.js";
import { childrenOf } from "./asset-children.js";
import { csvRecords, parseCsv } from "../lib/csv.js";

// ─── Priority ─────────────────────────────────────────────────────────────

test("priority: severity alone sets the base", () => {
  assert.equal(computePriority({ severity: "critical" }).score, 70);
  assert.equal(computePriority({ severity: "low" }).score, 12);
});

test("priority: CVSS replaces the severity base", () => {
  const p = computePriority({ severity: "medium", cvss: 9.8 });
  assert.equal(p.score, 69);
  assert.equal(p.factors[0]!.factor, "cvss");
});

test("priority: KEV, EPSS, exposure, criticality and data add up and are explained", () => {
  const p = computePriority({
    severity: "high",
    inKev: true,
    epss: 0.6,
    exposure: "public",
    criticality: 1,
    sensitiveData: true,
    fixAvailable: true,
  });
  // 50 + 20 + 12 + 10 + 10 + 5 + 3
  assert.equal(p.score, 100);
  assert.deepEqual(
    p.factors.map((f) => f.factor),
    ["severity", "kev", "epss", "exposure", "criticality", "data", "fix"],
  );
});

test("priority: internal, low-criticality asset ranks lower; clamped at 0", () => {
  const p = computePriority({ severity: "medium", exposure: "internal", criticality: 5 });
  assert.equal(p.score, 15);
  assert.equal(computePriority({ severity: "info", criticality: 5, exposure: "internal" }).score, 0);
});

test("priority: module exposure wins over the asset's flag", () => {
  const p = computePriority({ severity: "high", exposure: "internal", internetFacing: true });
  assert.equal(p.score, 45);
});

test("organization score: 100 when clean, decreasing with open criticals", () => {
  assert.equal(organizationScore([]), 100);
  const one = organizationScore([{ severity: "critical", priorityScore: 100 }]);
  const five = organizationScore(Array.from({ length: 5 }, () => ({ severity: "critical" as const, priorityScore: 100 })));
  assert.ok(one < 100 && five < one && five > 0);
});

// ─── Fingerprint ──────────────────────────────────────────────────────────

test("fingerprint: stable, and distinct per location / scope", () => {
  const base = { assetId: "a", source: "repo_scan" as const, scopeKey: "r", ruleId: "XSS_INNERHTML", location: "src/a.ts", title: "XSS" };
  assert.equal(vulnFingerprint(base), vulnFingerprint({ ...base, title: "other title" }));
  assert.notEqual(vulnFingerprint(base), vulnFingerprint({ ...base, location: "src/b.ts" }));
  assert.notEqual(vulnFingerprint(base), vulnFingerprint({ ...base, scopeKey: "other" }));
  // Without a location, the title names the subject.
  const noLoc = { ...base, location: null };
  assert.notEqual(vulnFingerprint(noLoc), vulnFingerprint({ ...noLoc, title: "XSS 2" }));
});

// ─── Adapters ─────────────────────────────────────────────────────────────

test("code analysis: findings, suppressions, secrets and risky dependencies", () => {
  const items = fromCodeAnalysis(
    {
      findings: [{ type: "sast", severity: "high", title: "SQL", description: "d", filePath: "src/db.ts", line: 12, ruleId: "SQL_STRING_CONCAT", fingerprint: "fp-sql" }],
      suppressed: [
        { type: "sast", severity: "medium", title: "Hash", description: "d", filePath: "src/h.ts", ruleId: "WEAK_HASH", fingerprint: "fp-hash" },
        { type: "sast", severity: "high", title: "Eval", description: "d", filePath: "src/e.ts", ruleId: "DANGEROUS_EVAL", fingerprint: "fp-eval" },
      ],
      excepted: [{ type: "config", severity: "low", title: "Tag", description: "d", filePath: "Dockerfile", ruleId: "DOCKER_LATEST_TAG", fingerprint: "fp-tag" }],
      secrets: [{ secretType: "Stripe live key", location: ".env:3", maskedPreview: "sk_live_****", severity: "critical" }],
      dependencies: [
        { ecosystem: "npm", name: "left-pad", version: "1.0.0", trustScore: 90, riskLevel: "low" },
        { ecosystem: "npm", name: "lodash", version: "4.17.10", trustScore: 40, riskLevel: "high", advisories: ["GHSA-x"], cveIds: ["CVE-2019-10744"], fixAvailable: true },
      ],
    },
    { repositoryId: "r" },
    (fp) => (fp === "fp-eval" ? "accepted_risk" : "false_positive"),
  );
  assert.equal(items.length, 6, "low-risk dependency is not a vulnerability");

  const sql = items.find((i) => i.ruleId === "SQL_STRING_CONCAT")!;
  assert.equal(sql.location, "src/db.ts", "file, not line");
  assert.equal(sql.cwe, "CWE-89");
  assert.equal(sql.evidence, "ligne 12");
  assert.equal(sql.sourceRef.findingFingerprint, "fp-sql");

  assert.equal(items.find((i) => i.ruleId === "WEAK_HASH")!.initialStatus, "false_positive");
  assert.equal(items.find((i) => i.ruleId === "DANGEROUS_EVAL")!.initialStatus, "accepted", "accepted risk verdict");
  assert.equal(items.find((i) => i.ruleId === "DOCKER_LATEST_TAG")!.initialStatus, "accepted", "approved exception");

  const secret = items.find((i) => i.category === "secret")!;
  assert.equal(secret.evidence, "sk_live_****", "masked preview only");

  const dep = items.find((i) => i.category === "dependency")!;
  assert.equal(dep.ruleId, "DEPENDENCY_VULNERABLE");
  assert.equal(dep.location, "npm:lodash", "package, not version");
  assert.deepEqual(dep.cveIds, ["CVE-2019-10744"]);
  assert.equal(dep.fixAvailable, true);
});

test("infra: info is skipped, accepted checks carry the verdict, exposure is kept", () => {
  const items = fromInfra(
    [
      { category: "ports", checkId: "port.public", severity: "critical", title: "Redis public (6379)", detail: "d", recommendation: "r", exposure: "public" },
      { category: "ssh", checkId: "ssh.max_auth_tries", severity: "low", title: "MaxAuthTries", detail: "d", recommendation: "r" },
      { category: "tls", checkId: "tls.info", severity: "info", title: "TLS", detail: "d", recommendation: "r" },
    ],
    new Set(["ssh.max_auth_tries"]),
    { serverId: "s" },
  );
  assert.equal(items.length, 2);
  assert.equal(items[0]!.exposure, "public");
  assert.equal(items[0]!.location, "Redis public (6379)");
  assert.equal(items[1]!.initialStatus, "accepted");
});

test("backup: only failed checks become vulnerabilities", () => {
  const items = fromBackup(
    [
      { id: "encrypted", label: "Sauvegarde chiffrée", ok: true, severity: "critical", detail: "ok", recommendation: null },
      { id: "restore", label: "Restauration testée", ok: false, severity: "high", detail: "jamais", recommendation: "Tester" },
    ],
    { backupJobId: "j" },
  );
  assert.deepEqual(items.map((i) => i.ruleId), ["backup.restore"]);
});

// ─── Server children ──────────────────────────────────────────────────────

const report: AgentReport = {
  agentVersion: "2.0.0",
  hostname: "vps-1",
  os: "Ubuntu 24.04",
  listening: [
    { proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" },
    { proto: "tcp", address: "::", port: 22, process: "sshd" },
    { proto: "tcp", address: "0.0.0.0", port: 8080, process: "java" },
    { proto: "tcp", address: "127.0.0.1", port: 5432, process: "postgres" },
  ],
  ssh: null,
  firewall: { ufw: "active", ufwAllowed: [22], nftablesRules: null, iptablesRules: null },
  bruteforce: { fail2ban: true, crowdsec: false },
  docker: {
    containers: [
      { name: "api", image: "app:1", user: "1000", privileged: false, dockerSocketMounted: false, capAdd: [], publishedPorts: [{ hostIp: "0.0.0.0", hostPort: 4000 }], readOnlyRootfs: true, memoryLimit: 1 },
      { name: "db", image: "postgres:16", user: "999", privileged: false, dockerSocketMounted: false, capAdd: [], publishedPorts: [{ hostIp: "127.0.0.1", hostPort: 5433 }], readOnlyRootfs: false, memoryLimit: 1 },
    ],
  },
  updates: { manager: "apt", pendingSecurity: 0, autoUpdates: true },
} as AgentReport;

test("server children: containers and non-loopback services, exposure per firewall", () => {
  const kids = childrenOf("s1", report);
  const byKey = new Map(kids.map((k) => [k.key, k]));
  assert.equal(byKey.get("server:s1/container:api")!.internetFacing, true, "Docker bypasses UFW");
  assert.equal(byKey.get("server:s1/container:db")!.internetFacing, false);
  assert.equal(byKey.get("server:s1/tcp:22")!.internetFacing, true, "allowed by UFW");
  assert.equal(byKey.get("server:s1/tcp:8080")!.internetFacing, false, "blocked by UFW");
  assert.ok(!byKey.has("server:s1/tcp:5432"), "loopback is not an asset");
  assert.equal(kids.filter((k) => k.key === "server:s1/tcp:22").length, 1, "IPv4 + IPv6 bind = one service");
});

// ─── CSV ──────────────────────────────────────────────────────────────────

test("csv: quotes, escaped quotes, CRLF, semicolons and BOM", () => {
  assert.deepEqual(parseCsv('﻿a,b\r\n"x, y","say ""hi"""\n'), [["a", "b"], ["x, y", 'say "hi"']]);
  assert.deepEqual(csvRecords("Type;Name;Owner Email\ndomain;example.com;a@b.c\n\n"), [
    { type: "domain", name: "example.com", owner_email: "a@b.c" },
  ]);
  assert.throws(() => parseCsv("h\n1\n2\n3\n", 2), /too_many_rows/);
});

// ─── Environment ──────────────────────────────────────────────────────────

test("priority: a dev or staging issue ranks below the same one in production", () => {
  const prod = computePriority({ severity: "high", environment: "production" }).score;
  const unstated = computePriority({ severity: "high" }).score;
  const staging = computePriority({ severity: "high", environment: "staging" });
  const dev = computePriority({ severity: "high", environment: "development" });
  assert.equal(prod, unstated);
  assert.equal(staging.score, prod - 10);
  assert.equal(dev.score, prod - 20);
  assert.equal(dev.factors.at(-1)!.factor, "environment");
});

test("organization score: the same critical weighs less outside production", () => {
  const crit = { severity: "critical" as const, priorityScore: 80 };
  const prod = organizationScore([{ ...crit, environment: "production" }]);
  const staging = organizationScore([{ ...crit, environment: "staging" }]);
  const dev = organizationScore([{ ...crit, environment: "development" }]);
  assert.ok(prod < staging && staging < dev && dev < 100);
  assert.equal(organizationScore([{ ...crit, environment: null }]), prod);
});
