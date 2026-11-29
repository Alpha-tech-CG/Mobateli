import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const agentDir = fileURLToPath(new URL("../../../web/public/agent/", import.meta.url));
const release = readFileSync(fileURLToPath(new URL("../../../web/src/lib/agent-release.ts", import.meta.url)), "utf8");

/** The installer verifies these checksums: a changed file needs a new pin (P2-5). */
for (const file of ["codegate-agent.py", "codegate-backup.py"]) {
  test(`installer pins the SHA-256 of ${file}`, () => {
    const sha = createHash("sha256").update(readFileSync(agentDir + file)).digest("hex");
    const block = release.slice(release.indexOf(`file: "${file}"`));
    const pinned = /sha256: "([0-9a-f]{64})"/.exec(block)?.[1];
    assert.equal(pinned, sha, `update apps/web/src/lib/agent-release.ts for ${file}`);
  });
}

test("agent version matches the pinned release", () => {
  const code = readFileSync(agentDir + "codegate-agent.py", "utf8");
  const version = /^VERSION = "([^"]+)"/m.exec(code)?.[1];
  assert.match(release, new RegExp(`version: "${version}"`));
});

const python = ["python3", "python"].find((bin) => spawnSync(bin, ["--version"]).status === 0);

test("agent parsing helpers (Traefik routes, secrets, no TLS warnings)", { skip: !python && "python not installed" }, () => {
  const fixture = fileURLToPath(new URL("./fixtures/agent_check.py", import.meta.url));
  const res = spawnSync(python!, ["-I", fixture, agentDir + "codegate-agent.py"], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr || res.stdout);
  assert.match(res.stdout, /agent helpers ok/);
});

test("agent log collection: incremental parsing, masking, Fail2ban (offline)", { skip: !python && "python not installed" }, () => {
  const fixture = fileURLToPath(new URL("./fixtures/agent_check.py", import.meta.url));
  const res = spawnSync(python!, ["-I", fixture, agentDir + "codegate-agent.py"], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr || res.stdout);
  assert.match(res.stdout, /agent logs ok/);
});

test("sample auth.log through the agent parser, event normalization and AUTH-001", { skip: !python && "python not installed" }, async () => {
  const { normalizeEvents } = await import("../analysis/events.js");
  const { BUILTIN_RULES, evaluateRule } = await import("../analysis/detection.js");
  const fixtures = fileURLToPath(new URL("./fixtures/", import.meta.url));
  const now = new Date(Date.UTC(2026, 10, 29));
  const res = spawnSync(python!, ["-I", fixtures + "auth_events.py", agentDir + "codegate-agent.py", fixtures + "auth.log", fixtures + "fail2ban.log", String(now.getTime() / 1000)], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  const payload = JSON.parse(res.stdout) as { events: unknown[] };
  const { events, rejected } = normalizeEvents("codegate", payload, now);
  assert.deepEqual(rejected, []);
  assert.equal(events.length, payload.events.length);
  const detections = evaluateRule(BUILTIN_RULES.find((r) => r.code === "AUTH-001")!, events.map((e, i) => ({ ...e, id: `e${i}` })));
  assert.equal(detections.length, 1);
  assert.equal(detections[0]!.groupKey, "sourceIp=203.0.113.7|userRef=deploy");
  assert.equal(detections[0]!.eventIds.length, 11);
  assert.ok(events.every((e) => e.raw === null), "no raw line is kept");
});
