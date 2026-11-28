import type { FastifyInstance } from "fastify";
import { waitUntil } from "@vercel/functions";
import { prisma, type Prisma } from "@codegate/db";
import {
  createDetectionRuleSchema,
  eventsQuerySchema,
  incidentActionSchema,
  incidentNoteSchema,
  incidentsQuerySchema,
  ingestEventsSchema,
  updateDetectionRuleSchema,
  updateIncidentSchema,
} from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { recordAudit } from "../lib/audit.js";
import { normalizeEvents } from "../analysis/events.js";
import { BUILTIN_RULES } from "../analysis/detection.js";
import { rulesFor, runDetection, type TimelineEntry } from "../lib/detection-runner.js";
import { ActionError, runIncidentAction, type IncidentAction } from "../lib/incident-actions.js";

/**
 * Detect & Respond (extension plateforme §4.7): event ingestion, detection
 * rules (built-in + the organization's), incidents and response actions.
 */

const INGEST = ["owner", "admin", "security_manager"] as const;
const SOC = ["owner", "admin", "security_manager", "soc_analyst"] as const;
const RULES = ["owner", "admin", "security_manager"] as const;
const ACTIVE = ["open", "investigating", "contained"];

export async function detectionRoutes(app: FastifyInstance, config: AppConfig) {
  // ── Events ──
  app.post("/api/v1/events", { preHandler: [app.authenticate, app.requireRole(...INGEST)], bodyLimit: 5_000_000 }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const body = ingestEventsSchema.parse(req.body);
    const { events, rejected } = normalizeEvents(body.format, body.payload);
    if (!events.length) return reply.code(422).send({ error: "no_valid_event", rejected: rejected.slice(0, 50) });
    await prisma.securityEvent.createMany({
      data: events.map((e) => ({
        organizationId: orgId,
        eventTime: e.eventTime,
        source: e.source,
        eventType: e.eventType,
        outcome: e.outcome,
        severity: e.severity,
        sourceIp: e.sourceIp,
        destinationIp: e.destinationIp,
        destinationPort: e.destinationPort,
        userRef: e.userRef,
        hostRef: e.hostRef,
        message: e.message,
        ...(e.raw != null ? { raw: e.raw as Prisma.InputJsonValue } : {}),
      })),
    });
    // Detection runs right after the response, kept alive on serverless.
    waitUntil(runDetection(orgId, config.ENCRYPTION_KEY).catch((err: unknown) => req.log.error({ err }, "detection failed")));
    return reply.code(202).send({ accepted: events.length, rejected: rejected.slice(0, 50), rejectedCount: rejected.length });
  });

  app.get("/api/v1/events", { preHandler: [app.authenticate, app.requireRole(...SOC, "auditor")] }, async (req) => {
    const q = eventsQuerySchema.parse(req.query);
    const events = await prisma.securityEvent.findMany({
      where: {
        organizationId: req.principal.organizationId,
        eventTime: { gte: new Date(Date.now() - q.hours * 3_600_000) },
        ...(q.type ? { eventType: q.type } : {}),
        ...(q.source ? { source: q.source } : {}),
        ...(q.ip ? { OR: [{ sourceIp: q.ip }, { destinationIp: q.ip }] } : {}),
        ...(q.user ? { userRef: { contains: q.user, mode: "insensitive" as const } } : {}),
      },
      orderBy: { eventTime: "desc" },
      take: q.limit,
    });
    return { events };
  });

  // ── Rules ──
  app.get("/api/v1/detection-rules", { preHandler: [app.authenticate] }, async (req) => {
    return { rules: await rulesFor(req.principal.organizationId) };
  });

  app.post("/api/v1/detection-rules", { preHandler: [app.authenticate, app.requireRole(...RULES)] }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const body = createDetectionRuleSchema.parse(req.body);
    if (BUILTIN_RULES.some((r) => r.code === body.code)) return reply.code(409).send({ error: "code_reserved" });
    const exists = await prisma.detectionRule.findUnique({ where: { organizationId_code: { organizationId: orgId, code: body.code } } });
    if (exists) return reply.code(409).send({ error: "code_exists" });
    const rule = await prisma.detectionRule.create({
      data: { organizationId: orgId, ...body, definition: body.definition as unknown as Prisma.InputJsonValue, createdById: req.principal.userId },
    });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "detection_rule.created",
      resourceType: "detection_rule",
      resourceId: rule.id,
      metadata: { code: rule.code, kind: body.definition.kind },
    });
    return reply.code(201).send({ rule });
  });

  /** Switch a rule on or off (built-in rules included, through an override). */
  app.patch("/api/v1/detection-rules/:code", { preHandler: [app.authenticate, app.requireRole(...RULES)] }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const { code } = req.params as { code: string };
    const { enabled } = updateDetectionRuleSchema.parse(req.body);
    const builtin = BUILTIN_RULES.find((r) => r.code === code);
    if (builtin) {
      await prisma.detectionRule.upsert({
        where: { organizationId_code: { organizationId: orgId, code } },
        create: { organizationId: orgId, code, name: builtin.name, severity: builtin.severity, mitre: builtin.mitre, definition: { builtin: true }, enabled, createdById: req.principal.userId },
        update: { enabled },
      });
    } else {
      const res = await prisma.detectionRule.updateMany({ where: { organizationId: orgId, code }, data: { enabled } });
      if (!res.count) return reply.code(404).send({ error: "not_found" });
    }
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: enabled ? "detection_rule.enabled" : "detection_rule.disabled",
      resourceType: "detection_rule",
      metadata: { code },
    });
    return { code, enabled };
  });

  app.delete("/api/v1/detection-rules/:code", { preHandler: [app.authenticate, app.requireRole(...RULES)] }, async (req, reply) => {
    const { code } = req.params as { code: string };
    if (BUILTIN_RULES.some((r) => r.code === code)) return reply.code(409).send({ error: "builtin_rule" });
    const res = await prisma.detectionRule.deleteMany({ where: { organizationId: req.principal.organizationId, code } });
    if (!res.count) return reply.code(404).send({ error: "not_found" });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "detection_rule.removed",
      resourceType: "detection_rule",
      metadata: { code },
    });
    return reply.code(204).send();
  });

  // ── Incidents ──
  app.get("/api/v1/incidents", { preHandler: [app.authenticate, app.requireRole(...SOC, "auditor", "viewer")] }, async (req) => {
    const q = incidentsQuerySchema.parse(req.query);
    const incidents = await prisma.incident.findMany({
      where: {
        organizationId: req.principal.organizationId,
        ...(q.status === "active" ? { status: { in: ACTIVE } } : q.status === "all" ? {} : { status: q.status }),
        ...(q.severity ? { severity: q.severity } : {}),
      },
      orderBy: [{ lastEventAt: "desc" }],
      take: q.limit,
      select: { id: true, title: true, severity: true, status: true, mitre: true, ruleCode: true, assigneeId: true, firstEventAt: true, lastEventAt: true, eventIds: true, createdAt: true },
    });
    return { incidents: incidents.map(({ eventIds, ...i }) => ({ ...i, eventCount: eventIds.length })) };
  });

  app.get("/api/v1/incidents/:id", { preHandler: [app.authenticate, app.requireRole(...SOC, "auditor", "viewer")] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = await prisma.incident.findFirst({ where: { id, organizationId: req.principal.organizationId } });
    if (!incident) return reply.code(404).send({ error: "not_found" });
    const events = await prisma.securityEvent.findMany({
      where: { organizationId: req.principal.organizationId, id: { in: incident.eventIds.slice(-200) } },
      orderBy: { eventTime: "asc" },
      select: { id: true, eventTime: true, source: true, eventType: true, outcome: true, severity: true, sourceIp: true, destinationIp: true, destinationPort: true, userRef: true, hostRef: true, message: true },
    });
    const rule = (await rulesFor(req.principal.organizationId)).find((r) => r.code === incident.ruleCode) ?? null;
    return { incident, events, rule: rule ? { code: rule.code, name: rule.name, playbook: rule.playbook ?? null, mitre: rule.mitre } : null };
  });

  app.patch("/api/v1/incidents/:id", { preHandler: [app.authenticate, app.requireRole(...SOC)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const orgId = req.principal.organizationId;
    const body = updateIncidentSchema.parse(req.body);
    const incident = await prisma.incident.findFirst({ where: { id, organizationId: orgId } });
    if (!incident) return reply.code(404).send({ error: "not_found" });
    if ((body.status === "closed" || body.status === "false_positive") && !body.resolution && !incident.resolution) {
      return reply.code(422).send({ error: "resolution_required" });
    }
    if (body.assigneeId) {
      const member = await prisma.user.findFirst({ where: { id: body.assigneeId, organizationId: orgId, active: true }, select: { id: true } });
      if (!member) return reply.code(422).send({ error: "assignee_not_member" });
    }
    const now = new Date();
    const entries: TimelineEntry[] = [];
    if (body.status && body.status !== incident.status) entries.push({ at: now.toISOString(), kind: "status", actor: req.principal.userId, text: `${incident.status} → ${body.status}${body.resolution ? ` : ${body.resolution}` : ""}` });
    if (body.assigneeId !== undefined && body.assigneeId !== incident.assigneeId) entries.push({ at: now.toISOString(), kind: "assigned", actor: req.principal.userId, text: body.assigneeId ? "Incident assigné" : "Assignation retirée", data: { assigneeId: body.assigneeId } });
    const closing = body.status === "closed" || body.status === "false_positive";
    const updated = await prisma.incident.update({
      where: { id },
      data: {
        ...(body.status !== undefined ? { status: body.status } : {}),
        ...(body.assigneeId !== undefined ? { assigneeId: body.assigneeId } : {}),
        ...(body.resolution !== undefined ? { resolution: body.resolution } : {}),
        ...(closing ? { closedAt: now } : body.status ? { closedAt: null } : {}),
        timeline: [...(incident.timeline as unknown as TimelineEntry[]), ...entries] as unknown as Prisma.InputJsonValue,
      },
    });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "incident.updated",
      resourceType: "incident",
      resourceId: id,
      metadata: { ...(body.status ? { from: incident.status, to: body.status } : {}), ...(body.assigneeId !== undefined ? { assigneeId: body.assigneeId } : {}) },
    });
    return { incident: updated };
  });

  app.post("/api/v1/incidents/:id/notes", { preHandler: [app.authenticate, app.requireRole(...SOC)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { text } = incidentNoteSchema.parse(req.body);
    const incident = await prisma.incident.findFirst({ where: { id, organizationId: req.principal.organizationId }, select: { timeline: true } });
    if (!incident) return reply.code(404).send({ error: "not_found" });
    const entry: TimelineEntry = { at: new Date().toISOString(), kind: "note", actor: req.principal.userId, text };
    await prisma.incident.update({ where: { id }, data: { timeline: [...(incident.timeline as unknown as TimelineEntry[]), entry] as unknown as Prisma.InputJsonValue } });
    return reply.code(201).send({ entry });
  });

  app.post("/api/v1/incidents/:id/actions", { preHandler: [app.authenticate, app.requireRole(...SOC)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = incidentActionSchema.parse(req.body);
    try {
      const result = await runIncidentAction(config, req.principal, id, body.action as IncidentAction, body.target);
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: result.done ? `incident.action_${body.action}` : "incident.action_requested",
        resourceType: "incident",
        resourceId: id,
        metadata: { action: body.action, ...(body.target ? { target: body.target } : {}), ...(result.approvalId ? { approvalId: result.approvalId } : {}) },
      });
      return reply.code(result.done ? 200 : 202).send(result);
    } catch (err) {
      if (err instanceof ActionError) return reply.code(err.message === "not_found" ? 404 : 422).send({ error: err.message });
      req.log.warn({ err: err instanceof Error ? err.message : String(err) }, "incident action failed");
      return reply.code(502).send({ error: "action_failed" });
    }
  });

  /** Manual re-run (e.g. after enabling a rule). */
  app.post("/api/v1/detection/run", { preHandler: [app.authenticate, app.requireRole(...RULES)] }, async (req) => {
    return runDetection(req.principal.organizationId, config.ENCRYPTION_KEY);
  });
}
