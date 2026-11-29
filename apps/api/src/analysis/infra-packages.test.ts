import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { AgentReport } from "@codegate/shared";
import { fromInfraPackages, matchPackages, osvEcosystem, packageTargets } from "./infra-packages.js";
import { vulnConfidence } from "./vuln-assurance.js";

/** Recorded OSV answers (querybatch + vulns/{id}), replayed without network. */
const recorded = JSON.parse(
  readFileSync(fileURLToPath(new URL("../__tests__/fixtures/osv-infra.json", import.meta.url)), "utf8"),
) as { querybatch: Record<string, string[]>; vulns: Record<string, unknown> };

function replay(calls: { url: string; body?: unknown }[] = []): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, body });
    if (url.endsWith("/v1/querybatch")) {
      const queries = (body as { queries: { package: { name: string; ecosystem: string }; version: string }[] }).queries;
      const results = queries.map((q) => {
        const ids = recorded.querybatch[`${q.package.ecosystem}|${q.package.name}|${q.version}`] ?? [];
        return ids.length ? { vulns: ids.map((id) => ({ id, modified: "2026-11-01T00:00:00Z" })) } : {};
      });
      return new Response(JSON.stringify({ results }), { status: 200 });
    }
    const id = decodeURIComponent(url.split("/v1/vulns/")[1] ?? "");
    const vuln = recorded.vulns[id];
    return vuln ? new Response(JSON.stringify(vuln), { status: 200 }) : new Response("{}", { status: 404 });
  }) as typeof fetch;
}

const report = {
  agentVersion: "2.1.0",
  hostname: "web1",
  os: "Debian GNU/Linux 12 (bookworm)",
  listening: [
    { proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" },
    { proto: "tcp", address: "127.0.0.1", port: 5432, process: "postgres" },
  ],
  ssh: null,
  firewall: { ufw: null, nftablesRules: null, iptablesRules: null },
  bruteforce: { fail2ban: null, crowdsec: null },
  docker: {
    containers: [
      {
        name: "web", image: "nginx:1.25-alpine", user: "", privileged: false, dockerSocketMounted: false, capAdd: [],
        publishedPorts: [{ hostIp: "0.0.0.0", hostPort: 8080 }], readOnlyRootfs: false, memoryLimit: 0,
      },
    ],
  },
  updates: { manager: "apt", pendingSecurity: null, autoUpdates: null },
  packages: {
    host: {
      distro: { id: "debian", versionId: "12" },
      manager: "dpkg",
      items: [
        { name: "openssh-server", source: "openssh", version: "1:9.2p1-2+deb12u2" },
        { name: "postgresql-15", source: "postgresql-15", version: "15.8-0+deb12u1" },
        { name: "sudo", source: "sudo", version: "1.9.13p3-1+deb12u1" },
      ],
    },
    containers: [
      {
        container: "web", image: "nginx:1.25-alpine", distro: { id: "alpine", versionId: "3.19.1" }, manager: "apk",
        items: [{ name: "libssl3", source: "openssl", version: "3.1.4-r5" }],
      },
      { container: "legacy", image: "centos:7", distro: { id: "centos", versionId: "7" }, manager: "rpm", items: [{ name: "httpd", source: "httpd", version: "2.4.6-99.el7" }] },
    ],
  },
} as unknown as AgentReport;

test("OSV ecosystems of distribution releases", () => {
  assert.equal(osvEcosystem({ id: "debian", versionId: "12" }), "Debian:12");
  assert.equal(osvEcosystem({ id: "ubuntu", versionId: "22.04" }), "Ubuntu:22.04:LTS");
  assert.equal(osvEcosystem({ id: "ubuntu", versionId: "23.10" }), "Ubuntu:23.10");
  assert.equal(osvEcosystem({ id: "alpine", versionId: "3.19.1" }), "Alpine:v3.19");
  assert.equal(osvEcosystem({ id: "rocky", versionId: "9.3" }), "Rocky Linux:9");
  assert.equal(osvEcosystem({ id: "centos", versionId: "7" }), null);
  assert.equal(osvEcosystem(null), null);
});

test("package targets: source package, exposure, uncovered distributions", () => {
  const { targets, uncovered } = packageTargets(report);
  assert.deepEqual(uncovered, ["legacy"]);
  const ssh = targets.find((t) => t.name === "openssh-server")!;
  assert.equal(ssh.source, "openssh");
  assert.equal(ssh.exposure, "public"); // sshd listens on 0.0.0.0
  assert.equal(targets.find((t) => t.name === "postgresql-15")!.exposure, "internal"); // loopback only
  assert.equal(targets.find((t) => t.name === "sudo")!.exposure, null); // not a network service
  assert.equal(targets.find((t) => t.scope === "container:web")!.exposure, "public"); // published on 0.0.0.0
});

test("matching against recorded OSV answers feeds the hub as observed package facts", async () => {
  const calls: { url: string; body?: unknown }[] = [];
  const vulns = await matchPackages(report, replay(calls));
  assert.ok(vulns);
  // One batch call with Debian / Alpine source packages and distribution versions.
  const batch = calls.find((c) => c.url.endsWith("/querybatch"))!.body as { queries: { package: { name: string; ecosystem: string }; version: string }[] };
  assert.deepEqual(
    batch.queries.map((q) => `${q.package.ecosystem}|${q.package.name}|${q.version}`).sort(),
    ["Alpine:v3.19|openssl|3.1.4-r5", "Debian:12|openssh|1:9.2p1-2+deb12u2", "Debian:12|postgresql-15|15.8-0+deb12u1", "Debian:12|sudo|1.9.13p3-1+deb12u1"],
  );
  assert.deepEqual(vulns.map((v) => v.name).sort(), ["libssl3", "openssh-server"]);

  const ssh = vulns.find((v) => v.name === "openssh-server")!;
  assert.deepEqual(ssh.advisories, ["DSA-5724-1"]);
  assert.deepEqual(ssh.cveIds, ["CVE-2024-6387"]);
  assert.equal(ssh.severity, "medium"); // Debian advisories carry no severity word
  assert.deepEqual(ssh.fixedVersions, ["1:9.2p1-2+deb12u3"]);

  const ssl = vulns.find((v) => v.name === "libssl3")!;
  assert.equal(ssl.severity, "high"); // from the advisory's database_specific severity

  const items = fromInfraPackages(vulns, { serverId: "s1" });
  const hubSsh = items.find((i) => i.sourceRef.package === "openssh-server")!;
  assert.equal(hubSsh.ruleId, "INFRA_PACKAGE_VULNERABLE");
  assert.equal(hubSsh.location, "host:Debian:12:openssh");
  assert.equal(hubSsh.exposure, "public");
  assert.match(hubSsh.evidence!, /lu dans la base dpkg/);
  assert.match(hubSsh.remediation!, /apt-get install --only-upgrade openssh-server/);
  assert.equal(hubSsh.sourceRef.verifyCommand, "dpkg-query -W -f='${Version}\\n' openssh-server");
  // A package-database observation, not a banner: verified, not "version only".
  assert.equal(hubSsh.versionOnly, undefined);
  assert.equal(vulnConfidence({ severity: hubSsh.severity, proof: hubSsh.proof!, evidence: hubSsh.evidence ?? null, location: hubSsh.location, reproducible: true }).assurance, "verified");

  const hubSsl = items.find((i) => i.sourceRef.package === "libssl3")!;
  assert.equal(hubSsl.location, "container:web:Alpine:v3.19:openssl");
  assert.match(hubSsl.title, /conteneur web/);
  assert.match(hubSsl.remediation!, /Reconstruisez l'image nginx:1\.25-alpine/);
});

test("OSV unreachable: no conclusion (null), never an empty 'all clear'", async () => {
  const down = (async () => new Response("", { status: 503 })) as unknown as typeof fetch;
  assert.equal(await matchPackages(report, down), null);
  const noPackages = { ...report, packages: undefined } as AgentReport;
  assert.deepEqual(await matchPackages(noPackages, down), []);
});
