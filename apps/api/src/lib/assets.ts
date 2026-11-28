import { prisma, type Prisma } from "@codegate/db";
import { agentReportSchema, type AgentReport } from "@codegate/shared";
import { evaluateBackup } from "../analysis/backup.js";
import { childrenOf } from "../analysis/asset-children.js";
import { fromBackup, fromCodeAnalysis, fromInfra } from "../analysis/vuln-sources.js";
import type { DependencyResult, FindingResult, SecretResult } from "../analysis/types.js";
import { syncVulnerabilities } from "./vuln-hub.js";

/**
 * Asset Inventory (extension plateforme §4.1). Every repository, server,
 * verified web target and backup job has one asset, created on first sight;
 * the agent's reports add the server's containers and listening services as
 * children and record what appeared or disappeared. Fields a person curated
 * (criticality, environment, owner, team, tags) are never overwritten.
 */

type AssetLink =
  | { repositoryId: string }
  | { serverId: string }
  | { bruteforceTargetId: string }
  | { backupJobId: string }
  | { scanTargetId: string }
  | Record<string, never>;

interface AssetSeed {
  organizationId: string;
  type: Prisma.AssetCreateInput["type"];
  name: string;
  externalKey: string;
  link?: AssetLink;
  environment?: string | null;
  internetFacing?: boolean | null;
  attributes?: Prisma.InputJsonValue;
  parentId?: string | null;
}

export async function upsertAsset(seed: AssetSeed, now = new Date()) {
  const where = { organizationId_externalKey: { organizationId: seed.organizationId, externalKey: seed.externalKey } };
  const existing = await prisma.asset.findUnique({ where, select: { id: true, curatedAt: true, status: true } });
  if (!existing) {
    return prisma.asset.create({
      data: {
        organizationId: seed.organizationId,
        type: seed.type,
        name: seed.name,
        externalKey: seed.externalKey,
        environment: seed.environment ?? null,
        internetFacing: seed.internetFacing ?? null,
        ...(seed.attributes !== undefined ? { attributes: seed.attributes } : {}),
        parentId: seed.parentId ?? null,
        ...(seed.link ?? {}),
        firstSeenAt: now,
        lastSeenAt: now,
      },
    });
  }
  return prisma.asset.update({
    where: { id: existing.id },
    data: {
      name: seed.name,
      lastSeenAt: now,
      ...(existing.status === "inactive" ? { status: "active" as const } : {}),
      ...(seed.attributes !== undefined ? { attributes: seed.attributes } : {}),
      ...(existing.curatedAt
        ? {}
        : {
            ...(seed.environment !== undefined ? { environment: seed.environment } : {}),
            ...(seed.internetFacing !== undefined ? { internetFacing: seed.internetFacing } : {}),
          }),
    },
  });
}

export async function recordAssetChange(
  assetId: string,
  field: string,
  before: unknown,
  after: unknown,
  source: "agent" | "user" | "system" | "import",
  actorId?: string | null,
) {
  await prisma.assetChange.create({
    data: {
      assetId,
      field,
      before: (before ?? null) as Prisma.InputJsonValue,
      after: (after ?? null) as Prisma.InputJsonValue,
      source,
      actorId: actorId ?? null,
    },
  });
}

// ─── Assets of existing objects ───────────────────────────────────────────

export function repositoryAsset(repo: { id: string; organizationId: string; name: string; provider: string; defaultBranch: string }) {
  return upsertAsset({
    organizationId: repo.organizationId,
    type: "repository",
    name: repo.name,
    externalKey: `repository:${repo.id}`,
    link: { repositoryId: repo.id },
    attributes: { provider: repo.provider, defaultBranch: repo.defaultBranch },
  });
}

export function serverAsset(server: { id: string; organizationId: string; name: string; environment: string; hostname?: string | null; os?: string | null; provider?: string | null }, internetFacing?: boolean | null) {
  return upsertAsset({
    organizationId: server.organizationId,
    type: "server",
    name: server.name,
    externalKey: `server:${server.id}`,
    link: { serverId: server.id },
    environment: server.environment,
    ...(internetFacing !== undefined ? { internetFacing } : {}),
    attributes: { hostname: server.hostname ?? null, os: server.os ?? null, provider: server.provider ?? null },
  });
}

export function targetAsset(target: { id: string; organizationId: string; name: string; origin: string; environment: string; verifiedAt: Date | null }) {
  return upsertAsset({
    organizationId: target.organizationId,
    type: "url",
    name: target.name,
    externalKey: `bruteforce-target:${target.id}`,
    link: { bruteforceTargetId: target.id },
    environment: target.environment,
    internetFacing: true,
    attributes: { origin: target.origin, verified: !!target.verifiedAt },
  });
}

export function backupAsset(job: { id: string; organizationId: string; name: string; type: string; frequencyHours: number }) {
  return upsertAsset({
    organizationId: job.organizationId,
    type: "backup",
    name: job.name,
    externalKey: `backup:${job.id}`,
    link: { backupJobId: job.id },
    attributes: { kind: job.type, frequencyHours: job.frequencyHours },
  });
}

// ─── Children reported by the server agent ────────────────────────────────


/** Update the server's child assets and history from a fresh report. */
export async function syncServerChildren(
  server: { id: string; organizationId: string; name: string; environment: string; hostname?: string | null; os?: string | null; provider?: string | null },
  report: AgentReport,
  firstReport: boolean,
  now = new Date(),
) {
  const children = childrenOf(server.id, report);
  const exposed = children.some((c) => c.internetFacing === true);
  const parent = await serverAsset(server, exposed);

  const before = await prisma.asset.findMany({
    where: { parentId: parent.id },
    select: { id: true, externalKey: true, status: true, name: true },
  });
  const known = new Map(before.map((a) => [a.externalKey, a]));

  for (const c of children) {
    const prev = known.get(c.key);
    const asset = await upsertAsset(
      {
        organizationId: server.organizationId,
        type: c.type,
        name: c.name,
        externalKey: c.key,
        environment: server.environment,
        internetFacing: c.internetFacing,
        attributes: c.attributes as Prisma.InputJsonValue,
        parentId: parent.id,
      },
      now,
    );
    if (!firstReport && (!prev || prev.status === "inactive")) {
      await recordAssetChange(asset.id, "status", prev ? "inactive" : null, "active", "agent");
    }
  }

  const current = new Set(children.map((c) => c.key));
  for (const a of before) {
    if (current.has(a.externalKey) || a.status !== "active") continue;
    await prisma.asset.update({ where: { id: a.id }, data: { status: "inactive" } });
    await recordAssetChange(a.id, "status", "active", "inactive", "agent");
  }
  return parent;
}

// ─── Backfill and module syncs ────────────────────────────────────────────

/** Sync the hub from a backup job's current state (freshness is time-based). */
export async function syncBackupJob(jobId: string, now = new Date()) {
  const job = await prisma.backupJob.findUnique({
    where: { id: jobId },
    include: {
      runs: { orderBy: { finishedAt: "desc" }, take: 1 },
      restoreTests: { orderBy: { completedAt: "desc" }, take: 1 },
    },
  });
  if (!job) return;
  const asset = await backupAsset(job);
  const evaluation = evaluateBackup(job, job.runs[0] ?? null, job.restoreTests[0] ?? null, now);
  await syncVulnerabilities({
    assetId: asset.id,
    source: "backup",
    scopeKey: job.id,
    items: fromBackup(evaluation.checks, { backupJobId: job.id }),
    now,
  });
  if (job.serverId) {
    const server = await prisma.asset.findUnique({ where: { serverId: job.serverId }, select: { id: true } });
    if (server) {
      await prisma.assetRelation.upsert({
        where: { fromId_toId_kind: { fromId: asset.id, toId: server.id, kind: "backs_up" } },
        create: { fromId: asset.id, toId: server.id, kind: "backs_up" },
        update: {},
      });
    }
  }
}

/** Sync the hub from a server's stored findings (backfill, acceptance change). */
export async function syncServerFromStore(serverId: string) {
  const server = await prisma.server.findUnique({
    where: { id: serverId },
    include: { findings: true, acceptances: true },
  });
  if (!server) return;
  const asset = await serverAsset(server);
  const accepted = new Set(
    server.acceptances.filter((a) => !a.expiresAt || a.expiresAt > new Date()).map((a) => a.checkId),
  );
  await syncVulnerabilities({
    assetId: asset.id,
    source: "infra",
    scopeKey: server.id,
    items: fromInfra(
      server.findings.map(({ evidence, exposure, ...f }) => ({
        ...f,
        ...(evidence ? { evidence } : {}),
        ...(exposure === "public" || exposure === "internal" ? { exposure } : {}),
      })),
      accepted,
      { serverId: server.id },
    ),
  });
}

interface StoredScanResult {
  secrets?: SecretResult[];
  findings?: FindingResult[];
  dependencies?: DependencyResult[];
}

/** Sync the hub from a repository's latest completed scan. */
export async function syncRepositoryFromStore(repositoryId: string) {
  const repo = await prisma.repository.findUnique({
    where: { id: repositoryId },
    include: { scans: { where: { status: "done" }, orderBy: { createdAt: "desc" }, take: 1 } },
  });
  const scan = repo?.scans[0];
  if (!repo || !scan) return;
  const result = (scan.result ?? {}) as StoredScanResult;
  const asset = await repositoryAsset(repo);
  await syncVulnerabilities({
    assetId: asset.id,
    source: "repo_scan",
    scopeKey: repo.id,
    items: fromCodeAnalysis(
      { findings: result.findings ?? [], secrets: result.secrets ?? [], dependencies: result.dependencies ?? [] },
      { repositoryId: repo.id, scanId: scan.id },
    ),
    now: scan.finishedAt ?? scan.createdAt,
  });
}

/**
 * Make sure every existing object of the organization has its asset, and
 * index the findings of objects seen for the first time. Cheap when nothing
 * is new (one query per kind).
 */
export async function ensureOrgAssets(organizationId: string): Promise<number> {
  const [repos, servers, targets, jobs] = await Promise.all([
    prisma.repository.findMany({ where: { organizationId, asset: null } }),
    prisma.server.findMany({ where: { organizationId, asset: null } }),
    prisma.bruteForceTarget.findMany({ where: { organizationId, asset: null } }),
    prisma.backupJob.findMany({ where: { organizationId, asset: null }, select: { id: true } }),
  ]);
  for (const repo of repos) {
    await repositoryAsset(repo);
    // Only the latest repository snapshot is indexed: CodeGate does not know
    // which past pull requests are still open (closed ones would be noise);
    // PRs enter the hub at their next analysis.
    await syncRepositoryFromStore(repo.id);
  }
  for (const s of servers) {
    const report = agentReportSchema.safeParse(s.lastReport);
    if (report.success) await syncServerChildren(s, report.data, true);
    await syncServerFromStore(s.id);
  }
  for (const t of targets) await targetAsset(t);
  for (const j of jobs) await syncBackupJob(j.id);
  return repos.length + servers.length + targets.length + jobs.length;
}
