import type { FastifyInstance } from "fastify";
import { prisma } from "@codegate/db";
import { attestationSchema, prowlerImportSchema } from "@codegate/shared";
import { recordAudit } from "../lib/audit.js";
import { evaluateCompliance } from "../lib/compliance-facts.js";
import { frameworkById } from "../analysis/compliance.js";
import { parseProwler, ProwlerFormatError } from "../analysis/prowler.js";
import { importCloudReport } from "../lib/cloud-import.js";
import { admissionPolicies, ADMISSION_RULES } from "../analysis/kyverno.js";

/**
 * Compliance Center (extension plateforme §4.8) and the cloud posture import
 * (§4.5, Prowler report).
 */

const ATTEST = ["owner", "admin", "security_manager"] as const;
const CLOUD = ["owner", "admin", "security_manager", "devops"] as const;
const MAX_REVIEW_MS = 2 * 365 * 86_400_000;

export async function complianceRoutes(app: FastifyInstance) {
  app.get("/api/v1/compliance", { preHandler: [app.authenticate] }, async (req) => {
    const results = await evaluateCompliance(req.principal.organizationId);
    return {
      frameworks: results.map((f) => ({ id: f.id, name: f.name, version: f.version, score: f.score, counts: f.counts })),
    };
  });

  app.get("/api/v1/compliance/:framework", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { framework } = req.params as { framework: string };
    if (!frameworkById(framework)) return reply.code(404).send({ error: "unknown_framework" });
    const result = (await evaluateCompliance(req.principal.organizationId)).find((f) => f.id === framework)!;
    return { framework: { ...result, description: frameworkById(framework)!.description } };
  });

  app.put(
    "/api/v1/compliance/:framework/controls/:code",
    { preHandler: [app.authenticate, app.requireRole(...ATTEST)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const { framework, code } = req.params as { framework: string; code: string };
      const fw = frameworkById(framework);
      const control = fw?.controls.find((c) => c.code === code);
      if (!control) return reply.code(404).send({ error: "unknown_control" });
      const body = attestationSchema.parse(req.body);
      // A measured control is not self-declared: only "not applicable" is accepted.
      if (!control.manual && body.status !== "not_applicable") return reply.code(422).send({ error: "measured_control" });
      if (body.reviewBy && new Date(body.reviewBy).getTime() - Date.now() > MAX_REVIEW_MS) {
        return reply.code(422).send({ error: "review_too_far" });
      }
      const data = {
        status: body.status,
        note: body.note,
        evidenceUrl: body.evidenceUrl,
        team: body.team,
        reviewBy: body.reviewBy ? new Date(body.reviewBy) : new Date(Date.now() + 365 * 86_400_000),
        attestedById: req.principal.userId,
      };
      const attestation = await prisma.complianceAttestation.upsert({
        where: { organizationId_framework_controlCode: { organizationId: orgId, framework, controlCode: code } },
        create: { organizationId: orgId, framework, controlCode: code, ...data },
        update: data,
      });
      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "compliance.attested",
        resourceType: "compliance_control",
        resourceId: `${framework}:${code}`,
        metadata: { status: body.status, evidence: !!body.evidenceUrl, reviewBy: data.reviewBy.toISOString() },
      });
      return { attestation };
    },
  );

  app.delete(
    "/api/v1/compliance/:framework/controls/:code",
    { preHandler: [app.authenticate, app.requireRole(...ATTEST)] },
    async (req, reply) => {
      const { framework, code } = req.params as { framework: string; code: string };
      const res = await prisma.complianceAttestation.deleteMany({ where: { organizationId: req.principal.organizationId, framework, controlCode: code } });
      if (!res.count) return reply.code(404).send({ error: "not_found" });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "compliance.attestation_removed",
        resourceType: "compliance_control",
        resourceId: `${framework}:${code}`,
      });
      return reply.code(204).send();
    },
  );

  // ── Kubernetes admission (phase D): CodeGate's K8s rules as Kyverno policies ──
  app.get("/api/v1/iac/admission-policies", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { mode, format } = req.query as { mode?: string; format?: string };
    if (format === "json") return { policies: ADMISSION_RULES };
    const yaml = admissionPolicies(mode === "enforce" ? "Enforce" : "Audit");
    return reply
      .type("application/yaml; charset=utf-8")
      .header("content-disposition", 'attachment; filename="codegate-kyverno.yaml"')
      .send(yaml);
  });

  // ── Cloud posture: Prowler report import ──
  app.post("/api/v1/cloud/prowler-import", { preHandler: [app.authenticate, app.requireRole(...CLOUD)], bodyLimit: 21_000_000 }, async (req, reply) => {
    const { report } = prowlerImportSchema.parse(req.body);
    let parsed;
    try {
      parsed = parseProwler(report);
    } catch (err) {
      if (err instanceof ProwlerFormatError) return reply.code(422).send({ error: err.message });
      throw err;
    }
    const result = await importCloudReport(req.principal.organizationId, parsed, req.principal.userId);
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "cloud.report_imported",
      resourceType: "asset",
      resourceId: result.accountAssetId,
      metadata: { provider: parsed.provider, account: parsed.accountUid, failed: result.failed, passed: result.passed, resources: result.resources },
    });
    return { provider: parsed.provider, account: parsed.accountUid, ...result };
  });
}
