import type { FastifyInstance } from "fastify";
import { prisma, type Prisma } from "@codegate/db";
import {
  assetsQuerySchema,
  createAssetSchema,
  importAssetsSchema,
  MANUAL_ASSET_TYPES,
  updateAssetSchema,
  type CreateAssetInput,
} from "@codegate/shared";
import { recordAudit } from "../lib/audit.js";
import { ensureOrgAssets, recordAssetChange } from "../lib/assets.js";
import { recomputePriorities } from "../lib/vuln-hub.js";
import { csvRecords } from "../lib/csv.js";
import { assetScopeWhere, teamScope, vulnScopeWhere } from "../lib/scope.js";

/** Asset Inventory (extension plateforme §4.1). */

const MANAGE = ["owner", "admin", "security_manager", "devops"] as const;
const CURATED = ["name", "environment", "criticality", "sensitiveData", "internetFacing", "ownerUserId", "team", "tags", "status"] as const;
const MAX_IMPORT = 1000;

function manualKey(type: string, name: string): string {
  return `manual:${type}:${name.trim().toLowerCase()}`;
}

async function ownerIdFor(organizationId: string, email: string | null): Promise<string | null | "unknown"> {
  if (!email) return null;
  const user = await prisma.user.findFirst({ where: { organizationId, email: email.toLowerCase() }, select: { id: true } });
  return user?.id ?? "unknown";
}

function bool(v: string | undefined): boolean | null {
  if (!v) return null;
  if (/^(1|true|oui|yes|y)$/i.test(v)) return true;
  if (/^(0|false|non|no|n)$/i.test(v)) return false;
  return null;
}

export async function assetRoutes(app: FastifyInstance) {
  app.get("/api/v1/assets", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    const q = assetsQuerySchema.parse(req.query);
    await ensureOrgAssets(orgId);
    const teams = await teamScope(req.principal);

    const assets = await prisma.asset.findMany({
      where: {
        organizationId: orgId,
        AND: [assetScopeWhere(teams)],
        ...(q.type ? { type: q.type } : {}),
        ...(q.status ? { status: q.status } : { status: { not: "deleted" } }),
        ...(q.team ? { team: q.team } : {}),
        ...(q.q ? { name: { contains: q.q, mode: "insensitive" as const } } : {}),
      },
      orderBy: [{ criticality: "asc" }, { name: "asc" }],
      take: 2000,
    });
    const counts = await prisma.vulnerability.groupBy({
      by: ["assetId", "severity"],
      where: { organizationId: orgId, status: { in: ["open", "in_progress"] }, AND: [vulnScopeWhere(teams)] },
      _count: { _all: true },
      _max: { priorityScore: true },
    });
    const stats = new Map<string, { open: number; critical: number; high: number; maxPriority: number }>();
    for (const c of counts) {
      const s = stats.get(c.assetId) ?? { open: 0, critical: 0, high: 0, maxPriority: 0 };
      s.open += c._count._all;
      if (c.severity === "critical") s.critical += c._count._all;
      if (c.severity === "high") s.high += c._count._all;
      s.maxPriority = Math.max(s.maxPriority, c._max.priorityScore ?? 0);
      stats.set(c.assetId, s);
    }
    return {
      assets: assets.map((a) => ({
        ...a,
        vulnerabilities: stats.get(a.id) ?? { open: 0, critical: 0, high: 0, maxPriority: 0 },
      })),
    };
  });

  app.get("/api/v1/assets/:id", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const asset = await prisma.asset.findFirst({
      where: { id, organizationId: req.principal.organizationId, AND: [assetScopeWhere(await teamScope(req.principal))] },
      include: {
        parent: { select: { id: true, name: true, type: true } },
        children: { orderBy: [{ status: "asc" }, { name: "asc" }] },
        changes: { orderBy: { createdAt: "desc" }, take: 100 },
        relationsFrom: { include: { to: { select: { id: true, name: true, type: true } } } },
        relationsTo: { include: { from: { select: { id: true, name: true, type: true } } } },
      },
    });
    if (!asset) return reply.code(404).send({ error: "not_found" });
    const vulnerabilities = await prisma.vulnerability.findMany({
      where: { assetId: { in: [asset.id, ...asset.children.map((c) => c.id)] }, status: { in: ["open", "in_progress"] } },
      orderBy: { priorityScore: "desc" },
      take: 200,
      select: { id: true, title: true, severity: true, priorityScore: true, status: true, dueAt: true, source: true, assetId: true },
    });
    return { asset, vulnerabilities };
  });

  app.patch(
    "/api/v1/assets/:id",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const orgId = req.principal.organizationId;
      const body = updateAssetSchema.parse(req.body);
      const asset = await prisma.asset.findFirst({ where: { id, organizationId: orgId, AND: [assetScopeWhere(await teamScope(req.principal))] } });
      if (!asset) return reply.code(404).send({ error: "not_found" });
      if (body.ownerUserId) {
        const owner = await prisma.user.findFirst({ where: { id: body.ownerUserId, organizationId: orgId }, select: { id: true } });
        if (!owner) return reply.code(422).send({ error: "owner_not_member" });
      }

      const changed = CURATED.filter(
        (k) => body[k] !== undefined && JSON.stringify(body[k]) !== JSON.stringify(asset[k]),
      );
      if (!changed.length) return { asset };

      const updated = await prisma.asset.update({
        where: { id },
        data: { ...body, curatedAt: new Date() } as Prisma.AssetUncheckedUpdateInput,
      });
      for (const k of changed) await recordAssetChange(id, k, asset[k], body[k], "user", req.principal.userId);

      // Ownership flows to the vulnerabilities nobody re-assigned by hand.
      if (changed.includes("ownerUserId")) {
        await prisma.vulnerability.updateMany({
          where: { assetId: id, status: { in: ["open", "in_progress"] }, OR: [{ assigneeId: null }, { assigneeId: asset.ownerUserId }] },
          data: { assigneeId: body.ownerUserId ?? null },
        });
      }
      if (changed.includes("team")) {
        await prisma.vulnerability.updateMany({
          where: { assetId: id, status: { in: ["open", "in_progress"] }, OR: [{ team: null }, { team: asset.team }] },
          data: { team: body.team ?? null },
        });
      }
      if (changed.some((k) => k === "criticality" || k === "sensitiveData" || k === "internetFacing" || k === "environment")) {
        await recomputePriorities({ assetId: id });
      }

      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "asset.updated",
        resourceType: "asset",
        resourceId: id,
        metadata: { fields: changed },
      });
      return { asset: updated };
    },
  );

  async function createManual(orgId: string, input: CreateAssetInput, actorId: string) {
    const owner = await ownerIdFor(orgId, input.ownerEmail);
    const externalKey = manualKey(input.type, input.name);
    const exists = await prisma.asset.findUnique({ where: { organizationId_externalKey: { organizationId: orgId, externalKey } } });
    if (exists) return { asset: exists, created: false };
    const asset = await prisma.asset.create({
      data: {
        organizationId: orgId,
        type: input.type,
        name: input.name,
        externalKey,
        environment: input.environment,
        criticality: input.criticality,
        sensitiveData: input.sensitiveData,
        internetFacing: input.internetFacing,
        team: input.team,
        ownerUserId: owner === "unknown" ? null : owner,
        tags: input.tags,
        curatedAt: new Date(),
      },
    });
    await recordAssetChange(asset.id, "status", null, "active", "import", actorId);
    return { asset, created: true };
  }

  app.post(
    "/api/v1/assets",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const body = createAssetSchema.parse(req.body);
      const { asset, created } = await createManual(req.principal.organizationId, body, req.principal.userId);
      if (!created) return reply.code(409).send({ error: "asset_exists", asset });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "asset.created",
        resourceType: "asset",
        resourceId: asset.id,
        metadata: { type: asset.type, name: asset.name },
      });
      return reply.code(201).send({ asset });
    },
  );

  app.post(
    "/api/v1/assets/import",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)], bodyLimit: 1_100_000 },
    async (req, reply) => {
      const { csv } = importAssetsSchema.parse(req.body);
      let records: Record<string, string>[];
      try {
        records = csvRecords(csv, MAX_IMPORT);
      } catch {
        return reply.code(422).send({ error: "too_many_rows", max: MAX_IMPORT });
      }
      const errors: { row: number; error: string }[] = [];
      let created = 0;
      let skipped = 0;
      for (const [i, r] of records.entries()) {
        const parsed = createAssetSchema.safeParse({
          type: r.type,
          name: r.name,
          environment: r.environment || null,
          criticality: r.criticality ? Number(r.criticality) : 3,
          sensitiveData: bool(r.sensitive_data) ?? false,
          internetFacing: bool(r.internet_facing),
          team: r.team || null,
          ownerEmail: r.owner_email || null,
          tags: r.tags ? r.tags.split("|").map((t) => t.trim()).filter(Boolean) : [],
        });
        if (!parsed.success) {
          const field = parsed.error.issues[0]?.path.join(".") ?? "row";
          errors.push({ row: i + 2, error: `invalid_${field}` });
          continue;
        }
        const res = await createManual(req.principal.organizationId, parsed.data, req.principal.userId);
        if (res.created) created++;
        else skipped++;
      }
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "asset.imported",
        resourceType: "asset",
        metadata: { rows: records.length, created, skipped, errors: errors.length },
      });
      return { rows: records.length, created, skipped, errors: errors.slice(0, 100), allowedTypes: MANUAL_ASSET_TYPES };
    },
  );

  /** Only hand-declared assets can be deleted; the others follow their module. */
  app.delete(
    "/api/v1/assets/:id",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const asset = await prisma.asset.findFirst({ where: { id, organizationId: req.principal.organizationId, AND: [assetScopeWhere(await teamScope(req.principal))] } });
      if (!asset) return reply.code(404).send({ error: "not_found" });
      if (!asset.externalKey.startsWith("manual:")) return reply.code(409).send({ error: "asset_managed_by_module" });
      await prisma.asset.delete({ where: { id } });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "asset.deleted",
        resourceType: "asset",
        resourceId: id,
        metadata: { type: asset.type, name: asset.name },
      });
      return reply.code(204).send();
    },
  );
}
