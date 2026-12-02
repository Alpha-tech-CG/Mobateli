import type { FastifyInstance } from "fastify";
import { prisma } from "@codegate/db";
import { memberScopeSchema, reportSubscriptionSchema, vulnerabilitiesQuerySchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { recordAudit } from "../lib/audit.js";
import { headline } from "../lib/metrics.js";
import { teamScope, vulnScopeWhere } from "../lib/scope.js";
import { csv, xlsx } from "../lib/xlsx.js";

/**
 * Executive dashboard, exports and the e-mailed summary (extension
 * plateforme §4.9), plus member scopes (ABAC, §8.1).
 */

const EXEC = ["owner", "admin", "security_manager", "auditor"] as const;
const DAY = 86_400_000;

/** One UTC day, as YYYY-MM-DD (the buckets of the activity charts). */
const dayKey = (d: Date) => d.toISOString().slice(0, 10);

export async function executiveRoutes(app: FastifyInstance, config: AppConfig) {
  /**
   * Daily activity for the overview charts, open to every role and limited
   * to the member's teams like the hub: vulnerabilities found and fixed per
   * day, pull requests analysed per day by decision.
   */
  app.get("/api/v1/dashboard/activity", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    const { days: raw } = req.query as { days?: string };
    const days = raw === "7" || raw === "90" ? Number(raw) : 30;
    const today = new Date(`${dayKey(new Date())}T00:00:00.000Z`);
    const since = new Date(today.getTime() - (days - 1) * DAY);
    const teams = await teamScope(req.principal);
    const vScope = vulnScopeWhere(teams);
    const prScope = teams ? { repository: { asset: { team: { in: teams } } } } : {};
    const [found, fixed, prs] = await Promise.all([
      prisma.vulnerability.findMany({ where: { organizationId: orgId, firstSeenAt: { gte: since }, AND: [vScope] }, select: { firstSeenAt: true } }),
      prisma.vulnerability.findMany({ where: { organizationId: orgId, status: "fixed", resolvedAt: { gte: since }, AND: [vScope] }, select: { resolvedAt: true } }),
      prisma.pullRequest.findMany({ where: { repository: { organizationId: orgId }, createdAt: { gte: since }, ...prScope }, select: { createdAt: true, status: true } }),
    ]);
    const series = Array.from({ length: days }, (_, i) => ({
      day: dayKey(new Date(since.getTime() + i * DAY)),
      vulnerabilitiesFound: 0,
      vulnerabilitiesFixed: 0,
      pullRequests: { passed: 0, warning: 0, blocked: 0, escalated: 0, pending: 0 },
    }));
    const at = new Map(series.map((d) => [d.day, d]));
    for (const v of found) { const d = at.get(dayKey(v.firstSeenAt)); if (d) d.vulnerabilitiesFound++; }
    for (const v of fixed) { const d = v.resolvedAt && at.get(dayKey(v.resolvedAt)); if (d) d.vulnerabilitiesFixed++; }
    for (const pr of prs) {
      const d = at.get(dayKey(pr.createdAt));
      if (!d) continue;
      // In progress counts as pending: the chart shows decisions, not states.
      const k = pr.status === "analyzing" ? "pending" : pr.status;
      d.pullRequests[k]++;
    }
    return { days, series };
  });

  app.get("/api/v1/dashboard/executive", { preHandler: [app.authenticate, app.requireRole(...EXEC)] }, async (req) => {
    const orgId = req.principal.organizationId;
    const now = new Date();
    const [current, trend, topRisks, incidents, inProgress] = await Promise.all([
      headline(orgId, now),
      prisma.metricSnapshot.findMany({
        where: { organizationId: orgId, day: { gte: new Date(now.getTime() - 90 * DAY) } },
        orderBy: { day: "asc" },
        select: { day: true, score: true, overdue: true, incidentsOpen: true, openBySeverity: true, compliance: true },
      }),
      prisma.vulnerability.findMany({
        where: { organizationId: orgId, status: { in: ["open", "in_progress"] } },
        orderBy: { priorityScore: "desc" },
        take: 5,
        select: { id: true, title: true, severity: true, priorityScore: true, dueAt: true, asset: { select: { name: true } } },
      }),
      prisma.incident.findMany({
        where: { organizationId: orgId, severity: { in: ["high", "critical"] }, OR: [{ status: { in: ["open", "investigating", "contained"] } }, { closedAt: { gte: new Date(now.getTime() - 30 * DAY) } }] },
        orderBy: { lastEventAt: "desc" },
        take: 5,
        select: { id: true, title: true, severity: true, status: true, lastEventAt: true },
      }),
      prisma.vulnerability.count({ where: { organizationId: orgId, status: "in_progress" } }),
    ]);
    return { current, trend, topRisks, incidents, actionsInProgress: inProgress };
  });

  app.get("/api/v1/vulnerabilities/export", { preHandler: [app.authenticate] }, async (req, reply) => {
    const q = vulnerabilitiesQuerySchema.parse(req.query);
    const format = (req.query as { format?: string }).format === "csv" ? "csv" : "xlsx";
    const orgId = req.principal.organizationId;
    const rows = await prisma.vulnerability.findMany({
      where: {
        organizationId: orgId,
        AND: [vulnScopeWhere(await teamScope(req.principal))],
        ...(q.status === "active" ? { status: { in: ["open", "in_progress"] } } : q.status === "all" ? {} : { status: q.status }),
        ...(q.severity ? { severity: q.severity } : {}),
        ...(q.source ? { source: q.source } : {}),
      },
      orderBy: { priorityScore: "desc" },
      take: 20_000,
      include: { asset: { select: { name: true, type: true, environment: true } } },
    });
    const members = new Map((await prisma.user.findMany({ where: { organizationId: orgId }, select: { id: true, name: true } })).map((u) => [u.id, u.name]));
    const header = ["Priorité", "Sévérité", "Titre", "Actif", "Type d'actif", "Environnement", "Origine", "Règle", "Emplacement", "CVE", "CWE", "Statut", "Responsable", "Équipe", "Échéance", "Détectée le", "Corrigée le", "Ticket"];
    const data = rows.map((v) => [
      v.priorityScore,
      v.severity,
      v.title,
      v.asset.name,
      v.asset.type,
      v.asset.environment,
      v.source,
      v.ruleId,
      v.location,
      v.cveIds.join(" "),
      v.cwe,
      v.status,
      v.assigneeId ? (members.get(v.assigneeId) ?? "") : "",
      v.team,
      v.dueAt,
      v.firstSeenAt,
      v.resolvedAt,
      v.ticketUrl,
    ]);
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "vulnerability.exported",
      resourceType: "vulnerability",
      metadata: { format, rows: rows.length },
    });
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === "csv") {
      return reply
        .header("content-type", "text/csv; charset=utf-8")
        .header("content-disposition", `attachment; filename="codegate-vulnerabilites-${stamp}.csv"`)
        .send(`﻿${csv(header, data)}`);
    }
    return reply
      .header("content-type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
      .header("content-disposition", `attachment; filename="codegate-vulnerabilites-${stamp}.xlsx"`)
      .send(xlsx("Vulnérabilités", header, data));
  });

  // ── E-mailed summary ──
  app.get("/api/v1/reports/subscription", { preHandler: [app.authenticate, app.requireRole(...EXEC)] }, async (req) => {
    const sub = await prisma.reportSubscription.findUnique({ where: { userId: req.principal.userId } });
    return { frequency: sub?.frequency ?? null, lastSentAt: sub?.lastSentAt ?? null, emailConfigured: !!config.RESEND_API_KEY };
  });

  app.put("/api/v1/reports/subscription", { preHandler: [app.authenticate, app.requireRole(...EXEC)] }, async (req, reply) => {
    if (req.principal.apiKeyId) return reply.code(403).send({ error: "forbidden" });
    const { frequency } = reportSubscriptionSchema.parse(req.body);
    if (!frequency) {
      await prisma.reportSubscription.deleteMany({ where: { userId: req.principal.userId } });
    } else {
      await prisma.reportSubscription.upsert({
        where: { userId: req.principal.userId },
        create: { organizationId: req.principal.organizationId, userId: req.principal.userId, frequency },
        update: { frequency },
      });
    }
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: frequency ? "report.subscribed" : "report.unsubscribed",
      resourceType: "user",
      resourceId: req.principal.userId,
      metadata: { frequency },
    });
    return { frequency };
  });

  // ── ABAC: limit a member to some teams ──
  app.put("/api/v1/organization/members/:id/scope", { preHandler: [app.authenticate, app.requireRole("owner", "admin")] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { scopeTeams } = memberScopeSchema.parse(req.body);
    const user = await prisma.user.findFirst({ where: { id, organizationId: req.principal.organizationId }, select: { id: true, role: true } });
    if (!user) return reply.code(404).send({ error: "not_found" });
    if ((user.role === "owner" || user.role === "admin") && scopeTeams.length) return reply.code(422).send({ error: "admins_are_unrestricted" });
    const teams = [...new Set(scopeTeams)];
    await prisma.user.update({ where: { id }, data: { scopeTeams: teams } });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "member.scope_changed",
      resourceType: "user",
      resourceId: id,
      metadata: { scopeTeams: teams },
    });
    return { id, scopeTeams: teams };
  });
}
