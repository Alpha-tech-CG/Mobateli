import type { FastifyInstance } from "fastify";
import { prisma, type Prisma } from "@codegate/db";
import {
  bulkVulnerabilitySchema,
  findingFeedbackSchema,
  type FindingFeedbackInput,
  slaPolicySchema,
  updateVulnerabilitySchema,
  validateVulnerabilitySchema,
  vulnerabilitiesQuerySchema,
  vulnerabilityTicketSchema,
  type Role,
  type UpdateVulnerabilityInput,
} from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { recordAudit } from "../lib/audit.js";
import { ensureOrgAssets } from "../lib/assets.js";
import { DEFAULT_SLA, dueDate, slaFor } from "../lib/vuln-hub.js";
import { createVulnerabilityTicket, TicketError } from "../lib/vuln-tickets.js";
import { FixPrError, planFixPr } from "../lib/remediation-pr.js";
import { requestApproval } from "../lib/approvals.js";
import { environmentOf, organizationScore } from "../analysis/priority.js";
import { applyRepositoryVerdict } from "../lib/verdicts.js";
import { assetScopeWhere, teamScope, vulnScopeWhere } from "../lib/scope.js";
import { humanConfirmed, needsReview, vulnConfidence } from "../analysis/vuln-assurance.js";
import { replayVulnerability, ReplayError } from "../lib/replay.js";

/** Vulnerability Hub (extension plateforme §4.6). */

const TRIAGE: ReadonlySet<Role> = new Set(["owner", "admin", "security_manager"]);
// DevOps fix infrastructure and configuration; verdicts stay with the triage roles.
const WORK: Role[] = ["owner", "admin", "security_manager", "devops", "developer"];
const ACTIVE = ["open", "in_progress"] as const;
const DAY = 86_400_000;
/** High/critical without a verified proof. */
const TO_CONFIRM: Prisma.VulnerabilityWhereInput = { severity: { in: ["high", "critical"] }, assurance: { not: "verified" } };

type Vuln = Prisma.VulnerabilityGetPayload<{ include: { asset: { select: { id: true; name: true; type: true; repositoryId: true; serverId: true } } } }>;

/**
 * Apply a change to one vulnerability, with the module side effects that keep
 * verdicts consistent: on code, a false positive or accepted risk becomes the
 * repository's verdict on that alert (same rules as the findings triage: a
 * category for a false positive, an expiry for an accepted risk), so the next
 * analysis does not raise it again; an accepted infra risk becomes a server
 * risk acceptance, so the server score reflects it.
 */
async function applyChange(
  v: Vuln,
  body: UpdateVulnerabilityInput,
  actor: { userId: string; role: Role; organizationId: string },
): Promise<{ error?: string; data?: Prisma.VulnerabilityUpdateInput }> {
  const data: Prisma.VulnerabilityUpdateInput = {};
  const verdict = body.status === "accepted" || body.status === "false_positive" || body.status === "mitigated";
  const undoVerdict = v.status === "accepted" || v.status === "false_positive" || v.status === "mitigated";

  if (body.status !== undefined && body.status !== v.status) {
    if ((verdict || undoVerdict) && !TRIAGE.has(actor.role)) return { error: "forbidden" };
    if (verdict && !body.reason) return { error: "reason_required" };
    data.status = body.status;
    data.statusReason = body.reason ?? null;
    data.resolvedAt = body.status === "fixed" ? new Date() : null;
    if (body.status === "open" || body.status === "in_progress") data.slaAlertedAt = null;

    const ref = v.sourceRef as Record<string, unknown>;
    // Code: verdict on the alert, repository-wide (FindingFeedback).
    // A mitigation is a hub-level decision: the alert itself stays true in the module.
    const moduleVerdict = body.status === "accepted" || body.status === "false_positive";
    const undoModuleVerdict = v.status === "accepted" || v.status === "false_positive";
    if ((v.source === "pr" || v.source === "repo_scan") && typeof ref.findingFingerprint === "string" && typeof ref.repositoryId === "string" && (moduleVerdict || undoModuleVerdict)) {
      let input: FindingFeedbackInput | null = null;
      if (moduleVerdict) {
        const parsed = findingFeedbackSchema.safeParse({
          verdict: body.status === "accepted" ? "accepted_risk" : "false_positive",
          note: body.reason,
          ...(body.category ? { category: body.category } : {}),
          ...(body.expiresAt ? { expiresAt: body.expiresAt } : {}),
        });
        if (!parsed.success) {
          const field = parsed.error.issues[0]?.path.join(".");
          return { error: field === "category" ? "category_required" : field === "expiresAt" ? "expiry_required" : "reason_required" };
        }
        input = parsed.data;
      }
      await applyRepositoryVerdict(
        {
          repositoryId: ref.repositoryId,
          fingerprint: ref.findingFingerprint,
          ruleId: v.ruleId,
          filePath: typeof ref.filePath === "string" ? ref.filePath : null,
        },
        input,
        actor.userId,
      );
    }
    // Infra: accepted ⇄ server risk acceptance.
    if (v.source === "infra" && typeof ref.serverId === "string" && typeof ref.checkId === "string") {
      const key = { serverId: ref.serverId, checkId: ref.checkId };
      if (body.status === "accepted") {
        await prisma.serverRiskAcceptance.upsert({
          where: { serverId_checkId: key },
          create: { ...key, kind: "accepted", justification: body.reason!, acceptedById: actor.userId, expiresAt: body.expiresAt ? new Date(body.expiresAt) : null },
          update: { kind: "accepted", justification: body.reason!, acceptedById: actor.userId, expiresAt: body.expiresAt ? new Date(body.expiresAt) : null },
        });
      } else if (v.status === "accepted") {
        await prisma.serverRiskAcceptance.deleteMany({ where: key });
      }
    }
  }

  if (body.assigneeId !== undefined) {
    // A developer may take a vulnerability, not hand it to someone else.
    if (!TRIAGE.has(actor.role) && body.assigneeId !== actor.userId && body.assigneeId !== null) return { error: "forbidden" };
    if (body.assigneeId) {
      const member = await prisma.user.findFirst({ where: { id: body.assigneeId, organizationId: actor.organizationId, active: true }, select: { id: true } });
      if (!member) return { error: "assignee_not_member" };
    }
    data.assigneeId = body.assigneeId;
  }
  if (body.team !== undefined) data.team = body.team;
  if (body.dueAt !== undefined) {
    if (!TRIAGE.has(actor.role)) return { error: "forbidden" };
    data.dueAt = body.dueAt ? new Date(body.dueAt) : null;
    data.slaAlertedAt = null;
  }
  return { data };
}

export async function vulnerabilityRoutes(app: FastifyInstance, config: AppConfig) {
  const include = { asset: { select: { id: true, name: true, type: true, repositoryId: true, serverId: true, environment: true } } } as const;

  app.get("/api/v1/vulnerabilities", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    const q = vulnerabilitiesQuerySchema.parse(req.query);
    await ensureOrgAssets(orgId);
    const scope = vulnScopeWhere(await teamScope(req.principal));
    const where: Prisma.VulnerabilityWhereInput = {
      organizationId: orgId,
      AND: [scope],
      ...(q.status === "active" ? { status: { in: [...ACTIVE] } } : q.status === "all" ? {} : { status: q.status }),
      ...(q.severity ? { severity: q.severity } : {}),
      ...(q.source ? { source: q.source } : {}),
      ...(q.environment === "production"
        ? { asset: { OR: [{ environment: "production" }, { environment: null }] } }
        : q.environment
          ? { asset: { environment: q.environment } }
          : {}),
      ...(q.assurance === "to_confirm" ? TO_CONFIRM : q.assurance ? { assurance: q.assurance } : {}),
      ...(q.assetId ? { OR: [{ assetId: q.assetId }, { asset: { parentId: q.assetId } }] } : {}),
      ...(q.assigneeId === "me" ? { assigneeId: req.principal.userId } : q.assigneeId === "none" ? { assigneeId: null } : q.assigneeId ? { assigneeId: q.assigneeId } : {}),
      ...(q.team ? { team: q.team } : {}),
      ...(q.overdue === "true" ? { dueAt: { lt: new Date() }, status: { in: [...ACTIVE] } } : {}),
      ...(q.q ? { title: { contains: q.q, mode: "insensitive" as const } } : {}),
    };
    const [total, vulnerabilities] = await Promise.all([
      prisma.vulnerability.count({ where }),
      prisma.vulnerability.findMany({
        where,
        include,
        orderBy: [{ priorityScore: "desc" }, { firstSeenAt: "asc" }],
        take: q.limit,
        skip: q.offset,
      }),
    ]);
    return { total, vulnerabilities };
  });

  app.get("/api/v1/vulnerabilities/summary", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    await ensureOrgAssets(orgId);
    const teams = await teamScope(req.principal);
    const vScope = vulnScopeWhere(teams);
    const aScope = assetScopeWhere(teams);
    const now = new Date();
    const since = new Date(now.getTime() - 90 * DAY);
    const [open, byStatus, closed, assets, exposedCritical] = await Promise.all([
      prisma.vulnerability.findMany({
        where: { organizationId: orgId, status: { in: [...ACTIVE] }, AND: [vScope] },
        select: { severity: true, priorityScore: true, dueAt: true, assetId: true, source: true, assurance: true, asset: { select: { environment: true } } },
      }),
      prisma.vulnerability.groupBy({ by: ["status"], where: { organizationId: orgId, AND: [vScope] }, _count: { _all: true } }),
      prisma.vulnerability.findMany({
        where: { organizationId: orgId, status: "fixed", resolvedAt: { gte: since }, dueAt: { not: null }, AND: [vScope] },
        select: { resolvedAt: true, dueAt: true, firstSeenAt: true, severity: true },
      }),
      prisma.asset.count({ where: { organizationId: orgId, status: "active", AND: [aScope] } }),
      prisma.asset.count({ where: { organizationId: orgId, status: "active", criticality: { lte: 2 }, internetFacing: true, AND: [aScope] } }),
    ]);

    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const bySource: Record<string, number> = {};
    for (const v of open) {
      bySeverity[v.severity]++;
      bySource[v.source] = (bySource[v.source] ?? 0) + 1;
    }
    const byEnvironment: Record<string, number> = { production: 0, staging: 0, development: 0 };
    for (const v of open) byEnvironment[environmentOf(v.asset.environment)]!++;
    const byAssurance: Record<string, number> = {};
    for (const v of open) byAssurance[v.assurance] = (byAssurance[v.assurance] ?? 0) + 1;
    const toConfirm = open.filter(needsReview).length;
    const overdue = open.filter((v) => v.dueAt && v.dueAt < now).length;
    const withinSla = closed.filter((v) => v.resolvedAt! <= v.dueAt!).length;
    const criticalClosed = closed.filter((v) => v.severity === "critical");
    const mttrCriticalDays = criticalClosed.length
      ? Math.round((criticalClosed.reduce((s, v) => s + (v.resolvedAt!.getTime() - v.firstSeenAt.getTime()), 0) / criticalClosed.length / DAY) * 10) / 10
      : null;

    return {
      score: organizationScore(open.map((v) => ({ ...v, environment: v.asset.environment }))),
      assets,
      exposedCriticalAssets: exposedCritical,
      open: open.length,
      bySeverity,
      bySource,
      byAssurance,
      byEnvironment,
      toConfirm,
      byStatus: Object.fromEntries(byStatus.map((s) => [s.status, s._count._all])),
      overdue,
      slaCompliance: closed.length ? Math.round((withinSla / closed.length) * 100) : null,
      mttrCriticalDays,
    };
  });

  app.get("/api/v1/vulnerabilities/:id", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const v = await prisma.vulnerability.findFirst({ where: { id, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] }, include });
    if (!v) return reply.code(404).send({ error: "not_found" });
    return { vulnerability: v };
  });

  app.patch(
    "/api/v1/vulnerabilities/:id",
    { preHandler: [app.authenticate, app.requireRole(...WORK)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = updateVulnerabilitySchema.parse(req.body);
      const v = await prisma.vulnerability.findFirst({ where: { id, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] }, include });
      if (!v) return reply.code(404).send({ error: "not_found" });
      const res = await applyChange(v, body, req.principal);
      if (res.error) return reply.code(res.error === "forbidden" ? 403 : 422).send({ error: res.error });
      const updated = await prisma.vulnerability.update({ where: { id }, data: res.data!, include });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "vulnerability.updated",
        resourceType: "vulnerability",
        resourceId: id,
        metadata: {
          title: v.title,
          ...(body.status ? { from: v.status, to: body.status } : {}),
          ...(body.reason ? { reason: body.reason } : {}),
          ...(body.assigneeId !== undefined ? { assigneeId: body.assigneeId } : {}),
        },
      });
      return { vulnerability: updated };
    },
  );

  // Human validation: a person reproduced the entry (or sends it back for review).
  app.post(
    "/api/v1/vulnerabilities/:id/validation",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin", "security_manager")] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = validateVulnerabilitySchema.parse(req.body);
      const v = await prisma.vulnerability.findFirst({ where: { id, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] }, include });
      if (!v) return reply.code(404).send({ error: "not_found" });
      // Either way the person's decision stands over later analyses.
      const proof =
        body.decision === "confirmed"
          ? humanConfirmed()
          : vulnConfidence({ severity: v.severity, assurance: "uncertain", evidence: v.evidence, location: v.location });
      const updated = await prisma.vulnerability.update({
        where: { id },
        data: {
          assurance: proof.assurance,
          confidence: proof.confidence,
          confidenceDetail: proof.factors as unknown as Prisma.InputJsonValue,
          validatedAt: new Date(),
          validatedById: req.principal.userId,
          validationNote: body.note,
        },
        include,
      });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: body.decision === "confirmed" ? "vulnerability.confirmed" : "vulnerability.review_requested",
        resourceType: "vulnerability",
        resourceId: id,
        metadata: { title: v.title, from: v.assurance, to: proof.assurance, note: body.note },
      });
      return { vulnerability: updated };
    },
  );

  // Controlled replay of a web entry: the same requests, on the verified target.
  app.post(
    "/api/v1/vulnerabilities/:id/replay",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin", "security_manager", "devops")] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const orgId = req.principal.organizationId;
      const visible = await prisma.vulnerability.count({ where: { id, organizationId: orgId, AND: [vulnScopeWhere(await teamScope(req.principal))] } });
      if (!visible) return reply.code(404).send({ error: "not_found" });
      try {
        const r = await replayVulnerability(orgId, id, req.principal.userId);
        await recordAudit({
          organizationId: orgId,
          actorType: "user",
          actorId: req.principal.userId,
          action: "vulnerability.replayed",
          resourceType: "vulnerability",
          resourceId: id,
          metadata: {
            title: r.vulnerability.title,
            outcome: r.record.outcome,
            request: r.record.request,
            requests: r.record.requests,
            from: r.before,
            to: { assurance: r.vulnerability.assurance, confidence: r.vulnerability.confidence },
          },
        });
        const vulnerability = await prisma.vulnerability.findUniqueOrThrow({ where: { id }, include });
        return { replay: r.record, vulnerability };
      } catch (err) {
        if (err instanceof ReplayError) {
          const code = err.message;
          const status = code === "not_found" || code === "target_gone" ? 404 : code === "replay_cooldown" ? 429 : code === "replay_error" ? 502 : 409;
          return reply.code(status).send({ error: code });
        }
        throw err;
      }
    },
  );

  app.post(
    "/api/v1/vulnerabilities/bulk",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin", "security_manager")] },
    async (req) => {
      const body = bulkVulnerabilitySchema.parse(req.body);
      const vulns = await prisma.vulnerability.findMany({
        where: { id: { in: body.ids }, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] },
        include,
      });
      const change: UpdateVulnerabilityInput = {
        ...(body.status ? { status: body.status } : {}),
        ...(body.assigneeId !== undefined ? { assigneeId: body.assigneeId } : {}),
        ...(body.team !== undefined ? { team: body.team } : {}),
      };
      let updated = 0;
      const errors: { id: string; error: string }[] = [];
      for (const v of vulns) {
        const res = await applyChange(v, change, req.principal);
        if (res.error) {
          errors.push({ id: v.id, error: res.error });
          continue;
        }
        await prisma.vulnerability.update({ where: { id: v.id }, data: res.data! });
        updated++;
      }
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "vulnerability.bulk_updated",
        resourceType: "vulnerability",
        metadata: { count: updated, ...change },
      });
      return { updated, errors };
    },
  );

  app.post(
    "/api/v1/vulnerabilities/:id/ticket",
    { preHandler: [app.authenticate, app.requireRole(...WORK)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const { provider } = vulnerabilityTicketSchema.parse(req.body);
      const visible = await prisma.vulnerability.count({ where: { id, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] } });
      if (!visible) return reply.code(404).send({ error: "not_found" });
      try {
        const ticket = await createVulnerabilityTicket(config, req.principal.organizationId, id, provider);
        await recordAudit({
          organizationId: req.principal.organizationId,
          actorType: "user",
          actorId: req.principal.userId,
          action: "remediation.created",
          resourceType: "vulnerability",
          resourceId: id,
          metadata: ticket,
        });
        return reply.code(201).send({ ticket });
      } catch (err) {
        if (err instanceof TicketError) {
          return reply.code(err.code === "not_found" ? 404 : err.code === "ticket_exists" ? 409 : 422).send({ error: err.code });
        }
        req.log.warn({ err: err instanceof Error ? err.message : String(err), provider }, "ticket creation failed");
        return reply.code(502).send({ error: "tracker_unavailable" });
      }
    },
  );

  // ── Remediation PR (phase D): planned here, opened after approval ──
  app.get("/api/v1/vulnerabilities/:id/fix-pr", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const visible = await prisma.vulnerability.count({ where: { id, organizationId: req.principal.organizationId, AND: [vulnScopeWhere(await teamScope(req.principal))] } });
    if (!visible) return reply.code(404).send({ error: "not_found" });
    try {
      const plan = await planFixPr(req.principal.organizationId, id);
      return { available: true, plan: { repository: plan.repository, package: plan.name, from: plan.current, to: plan.fixedVersion, branch: plan.branch } };
    } catch (err) {
      if (err instanceof FixPrError) return { available: false, reason: err.message };
      throw err;
    }
  });

  app.post(
    "/api/v1/vulnerabilities/:id/fix-pr",
    { preHandler: [app.authenticate, app.requireRole(...WORK)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const orgId = req.principal.organizationId;
      const visible = await prisma.vulnerability.count({ where: { id, organizationId: orgId, AND: [vulnScopeWhere(await teamScope(req.principal))] } });
      if (!visible) return reply.code(404).send({ error: "not_found" });
      let plan;
      try {
        plan = await planFixPr(orgId, id);
      } catch (err) {
        if (err instanceof FixPrError) return reply.code(err.message === "not_found" ? 404 : 409).send({ error: err.message });
        throw err;
      }
      const approval = await requestApproval({
        organizationId: orgId,
        encryptionKey: config.ENCRYPTION_KEY,
        kind: "remediation_pr",
        dedupeKey: `remediation_pr:${id}`,
        title: `PR de correctif : ${plan.name} ${plan.current} → ${plan.fixedVersion} sur ${plan.repository}`,
        detail: { vulnerabilityId: id, repository: plan.repository, package: plan.name, from: plan.current, to: plan.fixedVersion, branch: plan.branch },
        repositoryId: plan.repositoryId,
        repositoryName: plan.repository,
        requestedById: req.principal.userId,
        oneShot: true,
      });
      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "vulnerability.fix_pr_requested",
        resourceType: "vulnerability",
        resourceId: id,
        metadata: { approvalId: approval.id, package: plan.name, to: plan.fixedVersion },
      });
      return reply.code(202).send({ approvalId: approval.id, status: approval.status, expiresAt: approval.expiresAt });
    },
  );

  // ── SLA policy ──
  app.get("/api/v1/sla-policy", { preHandler: [app.authenticate] }, async (req) => {
    const policy = await slaFor(req.principal.organizationId);
    return { policy: { criticalDays: policy.criticalDays, highDays: policy.highDays, mediumDays: policy.mediumDays, lowDays: policy.lowDays }, defaults: DEFAULT_SLA };
  });

  app.put(
    "/api/v1/sla-policy",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin")] },
    async (req) => {
      const orgId = req.principal.organizationId;
      const body = slaPolicySchema.parse(req.body);
      await prisma.slaPolicy.upsert({ where: { organizationId: orgId }, create: { organizationId: orgId, ...body }, update: body });
      // Every active deadline is recomputed from its first sighting under the
      // new policy (deadlines set by hand included — the dashboard says so).
      const active = await prisma.vulnerability.findMany({
        where: { organizationId: orgId, status: { in: [...ACTIVE] } },
        select: { id: true, severity: true, firstSeenAt: true },
      });
      for (let i = 0; i < active.length; i += 200) {
        await prisma.$transaction(
          active.slice(i, i + 200).map((v) =>
            prisma.vulnerability.update({ where: { id: v.id }, data: { dueAt: dueDate(v.severity, v.firstSeenAt, body), slaAlertedAt: null } }),
          ),
        );
      }
      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "sla.updated",
        resourceType: "organization",
        resourceId: orgId,
        metadata: body,
      });
      return { policy: body, recomputed: active.length };
    },
  );
}
