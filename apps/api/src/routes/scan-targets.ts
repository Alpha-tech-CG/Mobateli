import type { FastifyInstance } from "fastify";
import { waitUntil } from "@vercel/functions";
import { prisma, type Prisma } from "@codegate/db";
import { analyzeOpenApiSchema, createScanTargetSchema, updateScanTargetSchema, zapImportSchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { requestApproval } from "../lib/approvals.js";
import { importZapReport, startActiveScan } from "../lib/dast-scan.js";
import { ACTIVE_SCAN_FREE_ENVIRONMENTS } from "../analysis/dast.js";
import { ZapFormatError } from "../analysis/zap.js";
import { recordAudit } from "../lib/audit.js";
import { newVerificationToken, TargetRejected, verifyOwnership } from "../lib/bruteforce-runner.js";
import { inWindow, runWebScan, targetAssetSeed } from "../lib/web-scan.js";
import { discoverSubdomains } from "../lib/ct-discovery.js";
import { upsertAsset } from "../lib/assets.js";
import { analyzeOpenApi, OpenApiError, parseOpenApi } from "../analysis/openapi.js";
import { webScore } from "../analysis/web.js";

/**
 * Web Shield (extension plateforme §4.3, §9.2): verified external targets
 * and passive scans. Nothing is sent to a target before its ownership is
 * proven; a scan respects the target's window and request budget and can be
 * stopped at any time; every action is audited.
 */

const MANAGE = ["owner", "admin", "security_manager", "devops"] as const;

function publicTarget<T extends { verificationToken: string; verifiedAt: Date | null }>(t: T) {
  // The token is only useful until the target is verified.
  return { ...t, verificationToken: t.verifiedAt ? null : t.verificationToken };
}

export async function scanTargetRoutes(app: FastifyInstance, config: AppConfig) {
  app.get("/api/v1/scan-targets", { preHandler: [app.authenticate] }, async (req) => {
    const targets = await prisma.scanTarget.findMany({
      where: { organizationId: req.principal.organizationId },
      orderBy: { createdAt: "asc" },
      include: {
        scans: { orderBy: { createdAt: "desc" }, take: 1, select: { id: true, status: true, score: true, createdAt: true, finishedAt: true, error: true } },
      },
    });
    return { targets: targets.map((t) => ({ ...publicTarget(t), lastScan: t.scans[0] ?? null, scans: undefined })) };
  });

  app.post("/api/v1/scan-targets", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const body = createScanTargetSchema.parse(req.body);
    const exists = await prisma.scanTarget.findUnique({ where: { organizationId_origin: { organizationId: orgId, origin: body.origin } } });
    if (exists) return reply.code(409).send({ error: "target_exists" });
    if (await app.billing.refuseIfOverLimit(reply, orgId, "webTargets")) return;
    // Same origin already proven for BruteForce Shield: the proof carries over.
    const proven = await prisma.bruteForceTarget.findFirst({
      where: { organizationId: orgId, origin: body.origin, verifiedAt: { not: null } },
      select: { verifiedAt: true },
    });
    const target = await prisma.scanTarget.create({
      data: {
        organizationId: orgId,
        ...body,
        verificationToken: newVerificationToken(),
        verifiedAt: proven?.verifiedAt ?? null,
        verifiedBy: proven ? "bruteforce_target" : null,
      },
    });
    await upsertAsset(targetAssetSeed(target));
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "scan_target.created",
      resourceType: "scan_target",
      resourceId: target.id,
      metadata: { origin: target.origin, verifiedFromBruteforce: !!proven },
    });
    return reply.code(201).send({ target: publicTarget(target) });
  });

  app.patch("/api/v1/scan-targets/:id", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = updateScanTargetSchema.parse(req.body);
    const data = Object.fromEntries(Object.entries(body).filter(([, v]) => v !== undefined)) as Prisma.ScanTargetUpdateManyMutationInput;
    const res = await prisma.scanTarget.updateMany({ where: { id, organizationId: req.principal.organizationId }, data });
    if (!res.count) return reply.code(404).send({ error: "not_found" });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "scan_target.updated",
      resourceType: "scan_target",
      resourceId: id,
      metadata: body,
    });
    const target = await prisma.scanTarget.findUniqueOrThrow({ where: { id } });
    return { target: publicTarget(target) };
  });

  app.delete("/api/v1/scan-targets/:id", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const res = await prisma.scanTarget.deleteMany({ where: { id, organizationId: req.principal.organizationId } });
    if (!res.count) return reply.code(404).send({ error: "not_found" });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "scan_target.removed",
      resourceType: "scan_target",
      resourceId: id,
    });
    return reply.code(204).send();
  });

  app.post("/api/v1/scan-targets/:id/verify", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: req.principal.organizationId } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    if (target.verifiedAt) return { target: publicTarget(target), method: target.verifiedBy };
    try {
      const { verified, method } = await verifyOwnership(target.origin, target.verificationToken);
      if (!verified) return reply.code(422).send({ error: "verification_not_found" });
      const updated = await prisma.scanTarget.update({ where: { id }, data: { verifiedAt: new Date(), verifiedBy: method } });
      await upsertAsset(targetAssetSeed(updated));
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "scan_target.verified",
        resourceType: "scan_target",
        resourceId: id,
        metadata: { method },
      });
      return { target: publicTarget(updated), method };
    } catch (err) {
      if (err instanceof TargetRejected) return reply.code(400).send({ error: err.message });
      throw err;
    }
  });

  app.post("/api/v1/scan-targets/:id/scans", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: req.principal.organizationId } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
    if (!inWindow(target.windowStartHour, target.windowEndHour)) {
      return reply.code(409).send({ error: "outside_scan_window", window: [target.windowStartHour, target.windowEndHour] });
    }
    const running = await prisma.webScan.findFirst({ where: { targetId: id, status: { in: ["queued", "running"] } }, select: { id: true } });
    if (running) return reply.code(409).send({ error: "scan_in_progress", scanId: running.id });
    const scan = await prisma.webScan.create({ data: { targetId: id, requestedById: req.principal.userId } });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "web_scan.started",
      resourceType: "scan_target",
      resourceId: id,
      metadata: { scanId: scan.id, maxRequests: target.maxRequests },
    });
    waitUntil(runWebScan(scan.id).catch((err: unknown) => req.log.error({ err, scanId: scan.id }, "web scan crashed")));
    return reply.code(202).send({ scanId: scan.id });
  });

  /**
   * Active DAST, light mode (phase D). Staging and development targets start
   * at once; any other target needs a human approval (Approbations, 24 h,
   * one scan per approval).
   */
  app.post("/api/v1/scan-targets/:id/active-scans", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const orgId = req.principal.organizationId;
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: orgId } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
    if (ACTIVE_SCAN_FREE_ENVIRONMENTS.has(target.environment)) {
      const started = await startActiveScan(orgId, id, req.principal.userId, null);
      if (!started.ok) return reply.code(409).send({ error: started.error });
      return reply.code(202).send({ scanId: started.scanId });
    }
    const approval = await requestApproval({
      organizationId: orgId,
      encryptionKey: config.ENCRYPTION_KEY,
      kind: "active_scan",
      dedupeKey: `active_scan:${id}`,
      title: `Scan actif (DAST léger) de ${target.origin} — environnement ${target.environment}`,
      detail: { targetId: id, origin: target.origin, environment: target.environment, maxRequests: target.maxRequests },
      requestedById: req.principal.userId,
      oneShot: true,
    });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "web_scan.active_requested",
      resourceType: "scan_target",
      resourceId: id,
      metadata: { approvalId: approval.id, environment: target.environment },
    });
    return reply.code(202).send({ approvalId: approval.id, status: approval.status, expiresAt: approval.expiresAt });
  });

  /** OWASP ZAP JSON report run by the customer against this verified target. */
  app.post("/api/v1/scan-targets/:id/zap-import", { preHandler: [app.authenticate, app.requireRole(...MANAGE)], bodyLimit: 21_000_000 }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: req.principal.organizationId } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
    const { report } = zapImportSchema.parse(req.body);
    let result;
    try {
      result = await importZapReport(target, report);
    } catch (err) {
      if (err instanceof ZapFormatError) return reply.code(422).send({ error: err.message });
      throw err;
    }
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "web_scan.zap_imported",
      resourceType: "scan_target",
      resourceId: id,
      metadata: { alerts: result.alerts.length, ignored: result.ignored, created: result.created, fixed: result.fixed, zapVersion: result.version },
    });
    return { alerts: result.alerts.length, ignored: result.ignored, created: result.created, updated: result.updated, fixed: result.fixed, sites: result.sites.slice(0, 10) };
  });

  app.get("/api/v1/web-scans/:id", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await prisma.webScan.findFirst({
      where: { id, target: { organizationId: req.principal.organizationId } },
      include: { target: { select: { id: true, name: true, origin: true } } },
    });
    if (!scan) return reply.code(404).send({ error: "not_found" });
    return { scan };
  });

  app.get("/api/v1/scan-targets/:id/scans", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: req.principal.organizationId }, select: { id: true } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    const scans = await prisma.webScan.findMany({
      where: { targetId: id },
      orderBy: { createdAt: "desc" },
      take: 30,
      select: { id: true, status: true, score: true, requests: true, error: true, createdAt: true, finishedAt: true },
    });
    return { scans };
  });

  /** Stop takes effect before the next request (§9.2 « arrêter immédiatement »). */
  app.post("/api/v1/web-scans/:id/stop", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await prisma.webScan.findFirst({ where: { id, target: { organizationId: req.principal.organizationId } } });
    if (!scan) return reply.code(404).send({ error: "not_found" });
    if (scan.status !== "queued" && scan.status !== "running") return reply.code(409).send({ error: "scan_not_running" });
    await prisma.webScan.update({
      where: { id },
      data: scan.status === "queued" ? { stopRequestedAt: new Date(), status: "stopped", finishedAt: new Date() } : { stopRequestedAt: new Date() },
    });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "web_scan.stop_requested",
      resourceType: "scan_target",
      resourceId: scan.targetId,
      metadata: { scanId: id },
    });
    return reply.code(202).send({ stopping: true });
  });

  app.post("/api/v1/scan-targets/:id/discover", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = await prisma.scanTarget.findFirst({ where: { id, organizationId: req.principal.organizationId }, select: { id: true, verifiedAt: true } });
    if (!target) return reply.code(404).send({ error: "not_found" });
    if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
    const result = await discoverSubdomains(id);
    if (!result) return reply.code(502).send({ error: "ct_unavailable" });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "scan_target.subdomains_discovered",
      resourceType: "scan_target",
      resourceId: id,
      metadata: result,
    });
    return result;
  });

  /** Review an OpenAPI document sent in the request (nothing is fetched or stored). */
  app.post("/api/v1/openapi/analyze", { preHandler: [app.authenticate], bodyLimit: 2_200_000 }, async (req, reply) => {
    const { document } = analyzeOpenApiSchema.parse(req.body);
    try {
      const summary = analyzeOpenApi(parseOpenApi(document));
      return { ...summary, score: webScore(summary.findings) };
    } catch (err) {
      if (err instanceof OpenApiError) return reply.code(422).send({ error: err.message });
      throw err;
    }
  });
}
