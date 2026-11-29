import { prisma, type Prisma } from "@codegate/db";
import type { Severity } from "@codegate/shared";
import { computePriority } from "../analysis/priority.js";
import { vulnFingerprint, type VulnInput, type VulnSource } from "../analysis/vuln-sources.js";
import { combineSignals, refreshCveIntel, storedSignals } from "./threat-intel.js";
import { vulnConfidence } from "../analysis/vuln-assurance.js";

/**
 * Vulnerability Hub (extension plateforme §4.6): one index of every module's
 * findings, deduplicated per asset, prioritised, assigned and tracked against
 * an SLA. Each module keeps its own detailed tables; after every analysis it
 * calls `syncVulnerabilities` with the complete set for one scope (a PR, a
 * repository snapshot, a server report, a backup job). What the scope no
 * longer reports is marked fixed; what comes back after a fix is reopened.
 */

const SEVERITY_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const ACTIVE = ["open", "in_progress"] as const;
const DAY = 86_400_000;

export interface SlaDays {
  criticalDays: number;
  highDays: number;
  mediumDays: number;
  lowDays: number;
}
export const DEFAULT_SLA: SlaDays = { criticalDays: 7, highDays: 30, mediumDays: 90, lowDays: 180 };

export async function slaFor(organizationId: string): Promise<SlaDays> {
  const p = await prisma.slaPolicy.findUnique({ where: { organizationId } });
  return p ?? DEFAULT_SLA;
}

export function dueDate(severity: Severity, from: Date, sla: SlaDays): Date | null {
  const days =
    severity === "critical" ? sla.criticalDays
    : severity === "high" ? sla.highDays
    : severity === "medium" ? sla.mediumDays
    : severity === "low" ? sla.lowDays
    : null;
  return days == null ? null : new Date(from.getTime() + days * DAY);
}

interface AssetContext {
  id: string;
  organizationId: string;
  criticality: number;
  internetFacing: boolean | null;
  sensitiveData: boolean;
  ownerUserId: string | null;
  team: string | null;
  environment: string | null;
}

function priorityOf(item: Pick<VulnInput, "severity" | "cvss" | "exposure" | "fixAvailable">, asset: AssetContext, signal: { epss: number | null; inKev: boolean }) {
  return computePriority({
    severity: item.severity,
    cvss: item.cvss ?? null,
    epss: signal.epss,
    inKev: signal.inKev,
    exposure: item.exposure ?? null,
    internetFacing: asset.internetFacing,
    criticality: asset.criticality,
    sensitiveData: asset.sensitiveData,
    fixAvailable: item.fixAvailable ?? null,
    environment: asset.environment,
  });
}

export interface SyncResult {
  created: number;
  updated: number;
  fixed: number;
  reopened: number;
}

export async function syncVulnerabilities(p: {
  assetId: string;
  source: VulnSource;
  scopeKey: string;
  items: VulnInput[];
  now?: Date;
  /** Incomplete analysis (cut short): add and update, close nothing. */
  partial?: boolean;
}): Promise<SyncResult> {
  const now = p.now ?? new Date();
  const asset = await prisma.asset.findUniqueOrThrow({
    where: { id: p.assetId },
    select: { id: true, organizationId: true, criticality: true, internetFacing: true, sensitiveData: true, ownerUserId: true, team: true, environment: true },
  });

  // Dedup the incoming set (two findings with the same key: keep the worst).
  const incoming = new Map<string, VulnInput>();
  for (const item of p.items) {
    const fp = vulnFingerprint({ assetId: asset.id, source: p.source, scopeKey: p.scopeKey, ruleId: item.ruleId, location: item.location, title: item.title });
    const prev = incoming.get(fp);
    if (!prev || SEVERITY_ORDER[item.severity] > SEVERITY_ORDER[prev.severity]) incoming.set(fp, item);
  }

  const cves = [...new Set([...incoming.values()].flatMap((i) => i.cveIds ?? []))];
  let signals = await storedSignals(cves);
  const unknown = cves.filter((id) => !signals.has(id));
  if (unknown.length) {
    // New CVEs: fetch EPSS now (short timeout); KEV comes with the daily refresh.
    await refreshCveIntel(unknown, { timeoutMs: 4000 });
    signals = await storedSignals(cves);
  }

  const [sla, existing] = await Promise.all([
    slaFor(asset.organizationId),
    prisma.vulnerability.findMany({
      where: { assetId: asset.id, source: p.source, scopeKey: p.scopeKey },
      select: { id: true, fingerprint: true, status: true, validatedAt: true },
    }),
  ]);
  const byFp = new Map(existing.map((v) => [v.fingerprint, v]));

  const creates: Prisma.VulnerabilityCreateManyInput[] = [];
  const ops: Prisma.PrismaPromise<unknown>[] = [];
  const result: SyncResult = { created: 0, updated: 0, fixed: 0, reopened: 0 };

  for (const [fingerprint, item] of incoming) {
    const signal = combineSignals(item.cveIds ?? [], signals);
    const priority = priorityOf(item, asset, signal);
    const facts = {
      category: item.category,
      ruleId: item.ruleId,
      title: item.title.slice(0, 500),
      severity: item.severity,
      cvss: item.cvss ?? null,
      cveIds: item.cveIds ?? [],
      cwe: item.cwe ?? null,
      owaspRef: item.owaspRef ?? null,
      epss: signal.epss,
      inKev: signal.inKev,
      fixAvailable: item.fixAvailable ?? null,
      exposure: item.exposure ?? null,
      priorityScore: priority.score,
      priorityDetail: priority.factors as unknown as Prisma.InputJsonValue,
      location: item.location ?? null,
      evidence: item.evidence?.slice(0, 2000) ?? null,
      remediation: item.remediation?.slice(0, 2000) ?? null,
      sourceRef: item.sourceRef as Prisma.InputJsonValue,
      lastSeenAt: now,
    };
    const proof = vulnConfidence({
      severity: item.severity,
      ...(item.assurance ? { assurance: item.assurance } : {}),
      ...(item.proof ? { proof: item.proof } : {}),
      evidence: item.evidence ?? null,
      location: item.location ?? null,
      reproducible: item.reproducible ?? false,
      versionOnly: item.versionOnly ?? false,
      corroborated: item.corroborated ?? false,
    });
    const proofFacts = {
      assurance: proof.assurance,
      confidence: proof.confidence,
      confidenceDetail: proof.factors as unknown as Prisma.InputJsonValue,
    };
    const prev = byFp.get(fingerprint);
    if (!prev) {
      result.created++;
      creates.push({
        ...facts,
        ...proofFacts,
        organizationId: asset.organizationId,
        assetId: asset.id,
        fingerprint,
        source: p.source,
        scopeKey: p.scopeKey,
        status: item.initialStatus ?? "open",
        assigneeId: asset.ownerUserId,
        team: asset.team,
        dueAt: dueDate(item.severity, now, sla),
        firstSeenAt: now,
      });
      continue;
    }
    // A person's validation stands while the entry keeps its identity.
    const data: Prisma.VulnerabilityUpdateInput = { ...facts, ...(prev.validatedAt ? {} : proofFacts) };
    if (prev.status === "fixed") {
      // Regression: it is back after being fixed.
      result.reopened++;
      data.status = item.initialStatus ?? "open";
      data.resolvedAt = null;
      data.slaAlertedAt = null;
      data.dueAt = dueDate(item.severity, now, sla);
    } else if (item.initialStatus && (ACTIVE as readonly string[]).includes(prev.status)) {
      // A verdict recorded in the module since the last sync.
      data.status = item.initialStatus;
    }
    result.updated++;
    ops.push(prisma.vulnerability.update({ where: { id: prev.id }, data }));
  }

  const gone = p.partial ? [] : existing.filter((v) => !incoming.has(v.fingerprint) && (ACTIVE as readonly string[]).includes(v.status));
  if (gone.length) {
    result.fixed = gone.length;
    ops.push(
      prisma.vulnerability.updateMany({
        where: { id: { in: gone.map((v) => v.id) } },
        data: { status: "fixed", resolvedAt: now },
      }),
    );
  }
  if (creates.length) ops.push(prisma.vulnerability.createMany({ data: creates, skipDuplicates: true }));
  if (ops.length) await prisma.$transaction(ops);
  return result;
}

/** Recompute the priority of an asset's (or some CVEs') active vulnerabilities. */
export async function recomputePriorities(where: { assetId?: string; cveIds?: string[] }): Promise<number> {
  const vulns = await prisma.vulnerability.findMany({
    where: {
      status: { in: [...ACTIVE] },
      ...(where.assetId ? { assetId: where.assetId } : {}),
      ...(where.cveIds ? { cveIds: { hasSome: where.cveIds } } : {}),
    },
    include: {
      asset: { select: { id: true, organizationId: true, criticality: true, internetFacing: true, sensitiveData: true, ownerUserId: true, team: true, environment: true } },
    },
  });
  if (!vulns.length) return 0;
  const signals = await storedSignals(vulns.flatMap((v) => v.cveIds));
  const ops = vulns.map((v) => {
    const signal = combineSignals(v.cveIds, signals);
    const priority = priorityOf(
      {
        severity: v.severity,
        cvss: v.cvss == null ? null : Number(v.cvss),
        exposure: (v.exposure as "public" | "internal" | null) ?? null,
        fixAvailable: v.fixAvailable,
      },
      v.asset,
      signal,
    );
    return prisma.vulnerability.update({
      where: { id: v.id },
      data: {
        epss: signal.epss,
        inKev: signal.inKev,
        priorityScore: priority.score,
        priorityDetail: priority.factors as unknown as Prisma.InputJsonValue,
      },
    });
  });
  for (let i = 0; i < ops.length; i += 200) await prisma.$transaction(ops.slice(i, i + 200));
  return vulns.length;
}

/** Daily: refresh EPSS + KEV for every CVE still open somewhere, then rescore. */
export async function refreshThreatIntel(): Promise<{ cves: number; rescored: number }> {
  const rows = await prisma.vulnerability.findMany({
    where: { status: { in: [...ACTIVE] }, NOT: { cveIds: { isEmpty: true } } },
    select: { cveIds: true },
  });
  const cves = [...new Set(rows.flatMap((r) => r.cveIds))];
  if (!cves.length) return { cves: 0, rescored: 0 };
  const changed = await refreshCveIntel(cves, { withKev: true });
  const rescored = changed.length ? await recomputePriorities({ cveIds: changed }) : 0;
  return { cves: cves.length, rescored };
}

/**
 * A closed or merged pull request no longer carries risk of its own: once
 * merged, its code is tracked by the repository analysis. Its still-active
 * entries leave the hub (the PR tables keep the proof); human verdicts stay.
 */
export async function closePullRequestScope(where: { repositoryId: string; externalId: string }): Promise<number> {
  const pr = await prisma.pullRequest.findUnique({
    where: { repositoryId_externalId: where },
    select: { id: true },
  });
  if (!pr) return 0;
  const res = await prisma.vulnerability.deleteMany({
    where: { source: "pr", scopeKey: pr.id, status: { in: [...ACTIVE] } },
  });
  return res.count;
}

/** Active PR entries whose pull request was purged (retention) leave the hub. */
export async function purgeOrphanPullRequestScopes(): Promise<number> {
  const scopes = await prisma.vulnerability.findMany({
    where: { source: "pr", status: { in: [...ACTIVE] } },
    distinct: ["scopeKey"],
    select: { scopeKey: true },
  });
  if (!scopes.length) return 0;
  const alive = await prisma.pullRequest.findMany({
    where: { id: { in: scopes.map((s) => s.scopeKey) } },
    select: { id: true },
  });
  const keep = new Set(alive.map((p) => p.id));
  const orphan = scopes.map((s) => s.scopeKey).filter((k) => !keep.has(k));
  if (!orphan.length) return 0;
  const res = await prisma.vulnerability.deleteMany({
    where: { source: "pr", scopeKey: { in: orphan }, status: { in: [...ACTIVE] } },
  });
  return res.count;
}

/**
 * Wrapper used by the modules: the hub must never break an analysis, so any
 * error is reported to the caller's logger and swallowed.
 */
export async function syncSafely(
  log: { warn: (obj: object, msg: string) => void } | undefined,
  run: () => Promise<unknown>,
): Promise<void> {
  try {
    await run();
  } catch (err) {
    log?.warn({ err: err instanceof Error ? err.message : String(err) }, "vulnerability hub sync failed");
  }
}
