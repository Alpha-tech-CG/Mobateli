import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { requestApproval } from "../lib/approvals.js";
import { recordAudit } from "../lib/audit.js";
import { ACTIVE_SCAN_FREE_ENVIRONMENTS } from "../analysis/dast.js";
import { requestScannerRun } from "../lib/scanner-worker/requests.js";
import { SCANNER_IMAGES } from "../lib/scanner-worker/images.js";
import { workerCapability } from "../lib/scanner-worker/sandbox.js";

/**
 * Third-party scanners run by CodeGate in the isolated worker
 * (extension plateforme §4.3 D, §4.5 B and C):
 * - ZAP on a verified target: baseline (passive) by default; active only on
 *   staging / development, or after a human approval — same rule as the
 *   in-house active DAST;
 * - Checkov or KICS on a repository's IaC files, offline;
 * - Prowler on a cloud account, with the cloud connector's credentials.
 */

const MANAGE = ["owner", "admin", "security_manager", "devops"] as const;

const requestSchema = z.discriminatedUnion("tool", [
  z.object({ tool: z.literal("zap"), scanTargetId: z.string().uuid(), mode: z.enum(["baseline", "active"]).default("baseline") }),
  z.object({ tool: z.enum(["checkov", "kics"]), repositoryId: z.string().uuid() }),
  z.object({ tool: z.literal("prowler"), provider: z.enum(["aws", "azure", "gcp"]) }),
]);

const PUBLIC_FIELDS = { id: true, tool: true, mode: true, status: true, reason: true, scanTargetId: true, repositoryId: true, approvalId: true, image: true, summary: true, createdAt: true, startedAt: true, finishedAt: true } as const;

export async function scannerRunRoutes(app: FastifyInstance, config: AppConfig) {
  /** What this deployment can run, and the exact images (by digest). */
  app.get("/api/v1/scanner-runs/capabilities", { preHandler: [app.authenticate] }, async () => {
    const capable = workerCapability(config);
    return {
      available: capable.ok,
      reason: capable.ok ? null : capable.reason,
      iacTool: config.SCANNER_IAC_TOOL,
      images: Object.fromEntries(Object.entries(SCANNER_IMAGES).map(([k, v]) => [k, `${v.repository}:${v.tag}@${v.digest}`])),
    };
  });

  app.post("/api/v1/scanner-runs", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const body = requestSchema.parse(req.body);

    if (body.tool === "zap") {
      const target = await prisma.scanTarget.findFirst({ where: { id: body.scanTargetId, organizationId: orgId } });
      if (!target) return reply.code(404).send({ error: "not_found" });
      if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
      if (body.mode === "active" && !ACTIVE_SCAN_FREE_ENVIRONMENTS.has(target.environment)) {
        // Attack payloads on a production target: a human decides first.
        const approval = await requestApproval({
          organizationId: orgId,
          encryptionKey: config.ENCRYPTION_KEY,
          kind: "active_scan",
          dedupeKey: `active_scan_zap:${target.id}`,
          title: `Scan actif ZAP de ${target.origin} — environnement ${target.environment}`,
          detail: { targetId: target.id, origin: target.origin, environment: target.environment, engine: "zap" },
          requestedById: req.principal.userId,
          oneShot: true,
        });
        await recordAudit({ organizationId: orgId, actorType: "user", actorId: req.principal.userId, action: "scanner_run.zap_active_requested", resourceType: "scan_target", resourceId: target.id, metadata: { approvalId: approval.id, environment: target.environment } });
        return reply.code(202).send({ approvalId: approval.id, status: approval.status, expiresAt: approval.expiresAt });
      }
      const run = await requestScannerRun(config, { organizationId: orgId, tool: "zap", mode: body.mode, scanTargetId: target.id, requestedById: req.principal.userId });
      await recordAudit({ organizationId: orgId, actorType: "user", actorId: req.principal.userId, action: "scanner_run.requested", resourceType: "scanner_run", resourceId: run.id, metadata: { tool: "zap", mode: body.mode, targetId: target.id, status: run.status, reason: run.reason } });
      return reply.code(202).send(run);
    }

    if (body.tool === "prowler") {
      const run = await requestScannerRun(config, { organizationId: orgId, tool: "prowler", mode: body.provider, requestedById: req.principal.userId });
      await recordAudit({ organizationId: orgId, actorType: "user", actorId: req.principal.userId, action: "scanner_run.requested", resourceType: "scanner_run", resourceId: run.id, metadata: { tool: "prowler", provider: body.provider, status: run.status, reason: run.reason } });
      return reply.code(202).send(run);
    }

    const repo = await prisma.repository.findFirst({ where: { id: body.repositoryId, organizationId: orgId }, select: { id: true } });
    if (!repo) return reply.code(404).send({ error: "not_found" });
    const run = await requestScannerRun(config, { organizationId: orgId, tool: body.tool, mode: "repository", repositoryId: repo.id, requestedById: req.principal.userId });
    await recordAudit({ organizationId: orgId, actorType: "user", actorId: req.principal.userId, action: "scanner_run.requested", resourceType: "scanner_run", resourceId: run.id, metadata: { tool: body.tool, repositoryId: repo.id, status: run.status, reason: run.reason } });
    return reply.code(202).send(run);
  });

  app.get("/api/v1/scanner-runs", { preHandler: [app.authenticate] }, async (req) => {
    const q = z.object({ tool: z.enum(["zap", "prowler", "checkov", "kics"]).optional(), limit: z.coerce.number().int().min(1).max(100).default(30) }).parse(req.query);
    const runs = await prisma.scannerRun.findMany({
      where: { organizationId: req.principal.organizationId, ...(q.tool ? { tool: q.tool } : {}) },
      orderBy: { createdAt: "desc" },
      take: q.limit,
      select: PUBLIC_FIELDS,
    });
    return { runs };
  });

  app.get("/api/v1/scanner-runs/:id", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const run = await prisma.scannerRun.findFirst({ where: { id, organizationId: req.principal.organizationId }, select: PUBLIC_FIELDS });
    if (!run) return reply.code(404).send({ error: "not_found" });
    return run;
  });
}
