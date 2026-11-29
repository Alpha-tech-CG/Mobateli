import type { AgentReport, Severity } from "@codegate/shared";
import { cveIdsOf, hasFix, osvQueryBatch, osvSeverity, osvVulns, type OsvVuln } from "./dependency-intel.js";
import type { VulnInput } from "./vuln-sources.js";

/**
 * Known vulnerabilities of the service packages installed on a server
 * (extension plateforme Phase B, "CVE des versions de services exposés").
 *
 * The agent reads each version from the package database (dpkg status, apk
 * installed, rpm), on the host and inside running containers; it never grabs
 * network banners. Those versions are the distribution's own (backported
 * fixes included), so they are matched against the distribution's advisory
 * feed in OSV (Debian, Ubuntu, Alpine, Rocky, AlmaLinux): an observation from
 * the package manager, not a guess from an upstream version number.
 * Deterministic for a given OSV answer; no OSV answer = no conclusion.
 */

type PackageScope = NonNullable<NonNullable<AgentReport["packages"]>["host"]>;

const MAX_QUERIES = 80;
const MAX_DETAILS_PER_PACKAGE = 5;
const MAX_DETAILS = 80;
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** OSV ecosystem of a distribution release, or null when OSV has no feed for it. */
export function osvEcosystem(distro: PackageScope["distro"]): string | null {
  if (!distro?.versionId) return null;
  const v = distro.versionId;
  switch (distro.id) {
    case "debian": {
      const major = /^(\d+)/.exec(v)?.[1];
      return major ? `Debian:${major}` : null;
    }
    case "ubuntu": {
      const m = /^(\d{2})\.(\d{2})/.exec(v);
      if (!m) return null;
      // Long-term releases are the even years' .04 (OSV: "Ubuntu:22.04:LTS").
      const lts = Number(m[1]) % 2 === 0 && m[2] === "04";
      return `Ubuntu:${m[1]}.${m[2]}${lts ? ":LTS" : ""}`;
    }
    case "alpine": {
      const m = /^(\d+)\.(\d+)/.exec(v);
      return m ? `Alpine:v${m[1]}.${m[2]}` : null;
    }
    case "rocky":
      return /^(\d+)/.test(v) ? `Rocky Linux:${/^(\d+)/.exec(v)![1]}` : null;
    case "almalinux":
      return /^(\d+)/.test(v) ? `AlmaLinux:${/^(\d+)/.exec(v)![1]}` : null;
    default:
      return null;
  }
}

/** Processes that serve a package's service, to tell whether it is exposed. */
const SERVICE_PROCESS: [RegExp, string[]][] = [
  [/^openssh/, ["sshd"]],
  [/^nginx/, ["nginx"]],
  [/^(apache2|httpd)/, ["apache2", "httpd"]],
  [/^lighttpd/, ["lighttpd"]],
  [/^caddy/, ["caddy"]],
  [/^haproxy/, ["haproxy"]],
  [/^traefik/, ["traefik"]],
  [/^postgresql/, ["postgres", "postmaster"]],
  [/^(mysql|mariadb)/, ["mysqld", "mariadbd"]],
  [/^(redis|valkey)/, ["redis-server", "valkey-server"]],
  [/^memcached/, ["memcached"]],
  [/^mongodb/, ["mongod"]],
  [/^(docker|moby)/, ["dockerd"]],
  [/^exim4/, ["exim4", "exim"]],
  [/^postfix/, ["master"]],
  [/^dovecot/, ["dovecot"]],
  [/^bind9/, ["named"]],
  [/^vsftpd/, ["vsftpd"]],
  [/^proftpd/, ["proftpd"]],
  [/^pure-ftpd/, ["pure-ftpd"]],
  [/^samba/, ["smbd"]],
  [/^openvpn/, ["openvpn"]],
  [/^squid/, ["squid"]],
  [/^php.*fpm/, ["php-fpm"]],
  [/^rabbitmq/, ["beam.smp"]],
  [/^elasticsearch/, ["java"]],
  [/^grafana/, ["grafana", "grafana-server"]],
  [/^prometheus/, ["prometheus"]],
];

const LOOPBACK = /^(127\.|::1$|localhost$)/;

function hostExposure(pkg: string, report: AgentReport): "public" | "internal" | null {
  const procs = SERVICE_PROCESS.find(([re]) => re.test(pkg))?.[1];
  if (!procs) return null; // a library (openssl, sudo): exposure depends on who uses it
  const sockets = report.listening.filter((l) => l.process && procs.some((p) => l.process!.startsWith(p)));
  if (!sockets.length) return null;
  return sockets.some((l) => !LOOPBACK.test(l.address)) ? "public" : "internal";
}

function containerExposure(name: string, report: AgentReport): "public" | "internal" | null {
  const c = report.docker?.containers.find((x) => x.name === name);
  if (!c) return null;
  if (!c.publishedPorts.length) return "internal";
  return c.publishedPorts.some((p) => !LOOPBACK.test(p.hostIp)) ? "public" : "internal";
}

interface Target {
  scope: "host" | `container:${string}`;
  container?: { name: string; image: string };
  manager: PackageScope["manager"];
  ecosystem: string;
  name: string;
  source: string;
  version: string;
  exposure: "public" | "internal" | null;
}

/** Packages to look up, deduplicated by (ecosystem, source package, version) for the query. */
export function packageTargets(report: AgentReport): { targets: Target[]; uncovered: string[] } {
  const targets: Target[] = [];
  const uncovered: string[] = [];
  const scopes: { scope: Target["scope"]; data: PackageScope; container?: { name: string; image: string } }[] = [];
  if (report.packages?.host) scopes.push({ scope: "host", data: report.packages.host });
  for (const c of report.packages?.containers ?? []) {
    scopes.push({ scope: `container:${c.container}`, data: c, container: { name: c.container, image: c.image } });
  }
  for (const s of scopes) {
    const ecosystem = osvEcosystem(s.data.distro);
    if (!ecosystem) {
      if (s.data.items.length) uncovered.push(s.container ? s.container.name : "hôte");
      continue;
    }
    // Several binaries of one source package (apache2, apache2-bin): one lookup, the first binary named.
    const seen = new Set<string>();
    for (const item of s.data.items) {
      const key = `${item.source}@${item.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({
        scope: s.scope,
        ...(s.container ? { container: s.container } : {}),
        manager: s.data.manager,
        ecosystem,
        name: item.name,
        source: item.source,
        version: item.version,
        exposure: s.container ? containerExposure(s.container.name, report) : hostExposure(item.name, report),
      });
    }
  }
  return { targets, uncovered };
}

export interface PackageVuln extends Target {
  advisories: string[];
  cveIds: string[];
  severity: Severity;
  fixAvailable: boolean | null;
  fixedVersions: string[];
  summary: string | null;
}

/** null = OSV unreachable (incomplete: close nothing). */
export async function matchPackages(report: AgentReport, fetchImpl: typeof fetch = fetch): Promise<PackageVuln[] | null> {
  const { targets } = packageTargets(report);
  if (!targets.length) return [];
  // One query per distinct (ecosystem, package, version), shared by the containers using it.
  const queryKey = (t: Target) => `${t.ecosystem}\u001f${t.source}\u001f${t.version}`;
  const keys = [...new Set(targets.map(queryKey))].slice(0, MAX_QUERIES);
  const ids = await osvQueryBatch(
    keys.map((k) => {
      const [ecosystem, name, version] = k.split("\u001f") as [string, string, string];
      return { ecosystem, name, version };
    }),
    fetchImpl,
  );
  if (!ids) return null;
  const idsOf = new Map(keys.map((k, i) => [k, ids[i] ?? []]));
  const wanted = [...new Set([...idsOf.values()].flatMap((list) => list.slice(0, MAX_DETAILS_PER_PACKAGE)))].slice(0, MAX_DETAILS);
  const details = await osvVulns(wanted, fetchImpl);

  const out: PackageVuln[] = [];
  for (const t of targets) {
    const advisories = idsOf.get(queryKey(t)) ?? [];
    if (!advisories.length) continue;
    const known: OsvVuln[] = advisories.flatMap((id) => (details.has(id) ? [details.get(id)!] : []));
    // Unknown severity (OSV gave only the id): still a known vulnerability.
    let severity: Severity = known.length ? "low" : "medium";
    for (const v of known) if (RANK[osvSeverity(v)] > RANK[severity]) severity = osvSeverity(v);
    const fixed = new Set<string>();
    for (const v of known) {
      for (const a of v.affected ?? []) {
        if (a.package?.name && a.package.name !== t.source) continue;
        for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
      }
    }
    out.push({
      ...t,
      advisories,
      cveIds: [...new Set(known.flatMap(cveIdsOf).concat(advisories.filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))))],
      severity,
      fixAvailable: known.length ? known.every(hasFix) : null,
      fixedVersions: [...fixed].slice(0, 5),
      summary: known.find((v) => v.summary)?.summary?.slice(0, 300) ?? null,
    });
  }
  return out;
}

const VERIFY: Record<Target["manager"], (name: string) => string> = {
  dpkg: (n) => `dpkg-query -W -f='\${Version}\\n' ${n}`,
  apk: (n) => `apk info -v ${n}`,
  rpm: (n) => `rpm -q ${n}`,
};

const UPGRADE: Record<Target["manager"], (name: string) => string> = {
  dpkg: (n) => `apt-get install --only-upgrade ${n}`,
  apk: (n) => `apk upgrade ${n}`,
  rpm: (n) => `dnf upgrade ${n}`,
};

/** Vulnerable packages → Vulnerability Hub items (source "infra"). */
export function fromInfraPackages(vulns: PackageVuln[], ref: Record<string, unknown>): VulnInput[] {
  return vulns.map((v) => {
    const where = v.container ? ` (conteneur ${v.container.name})` : "";
    const verify = v.container ? `docker exec ${v.container.name} ${VERIFY[v.manager](v.name)}` : VERIFY[v.manager](v.name);
    return {
      ruleId: "INFRA_PACKAGE_VULNERABLE",
      title: `Paquet vulnérable : ${v.name} ${v.version}${where}`,
      severity: v.severity,
      category: "infra",
      // Scope + package, not version: an upgrade still vulnerable stays the same problem.
      location: `${v.scope}:${v.ecosystem}:${v.source}`,
      cveIds: v.cveIds,
      cwe: "CWE-1395",
      owaspRef: "A06",
      evidence: [
        `${v.name} ${v.version} lu dans la base ${v.manager} (${v.ecosystem})`,
        `avis ${v.advisories.slice(0, 5).join(", ")}${v.advisories.length > 5 ? "…" : ""}`,
      ].join(" · "),
      remediation: v.container
        ? `Reconstruisez l'image ${v.container.image} sur une base à jour (ou mettez à jour l'image), puis recréez le conteneur.`
        : v.fixAvailable === false
          ? "Aucune version corrigée publiée par la distribution : limitez l'exposition du service en attendant le correctif."
          : `Mettez à jour le paquet : ${UPGRADE[v.manager](v.name)}${v.fixedVersions.length ? ` (corrigé en ${v.fixedVersions.slice(0, 2).join(" / ")})` : ""}.`,
      fixAvailable: v.fixAvailable,
      exposure: v.exposure,
      sourceRef: {
        ...ref,
        scope: v.scope,
        manager: v.manager,
        ecosystem: v.ecosystem,
        package: v.name,
        sourcePackage: v.source,
        version: v.version,
        advisories: v.advisories.slice(0, 20),
        fixedVersions: v.fixedVersions,
        verifyCommand: verify,
      },
      // Read from the package database by the agent: an observation, not a banner.
      proof: "observed" as const,
      reproducible: true,
    };
  });
}

/** OSV transport of the report route (tests replace it: no network in tests). */
export const osvTransport: { fetch: typeof fetch } = { fetch: (input, init) => fetch(input, init) };
