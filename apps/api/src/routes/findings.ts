import type { FastifyInstance, FastifyReply } from "fastify";
import { prisma, type Prisma } from "@codegate/db";
import {
  findingFeedbackSchema,
  findingsQuerySchema,
  updateFindingSchema,
  type FindingFeedbackInput,
} from "@codegate/shared";
import { recordAudit } from "../lib/audit.js";
import { applyRepositoryVerdict } from "../lib/verdicts.js";
import { rescorePullRequest } from "../lib/rescore.js";
import { revocationGuide } from "../analysis/revocation.js";
import type { AppConfig } from "../config.js";
import type { FindingDetails, FindingResult } from "../analysis/types.js";
import { explainWithAi, selectProvider } from "../lib/ai-explainer.js";

/**
 * Findings triage and the team's verdicts (cahier §13.1, §13.3, US02; anti-
 * noise rules).
 *
 * A verdict is stored per repository and alert fingerprint (rule + file +
 * flagged code, see analysis/fingerprint.ts), so it survives re-analysis and
 * applies to the same alert in every PR of the repository:
 *  - "false positive": a category and a reason are required; it lapses after
 *    90 days by default (the alert then comes back for a fresh look);
 *  - "accepted risk": a reason and an expiry date are required;
 *  - "confirmed" (true positive): anyone in the team may say so.
 * Dismissing or accepting an alert is a security decision: reviewers only,
 * always audited.
 */

const REVIEWERS = ["owner", "admin", "security_manager"] as const;
const IS_REVIEWER = new Set<string>(REVIEWERS);

async function findOwnedFinding(id: string, organizationId: string) {
  return prisma.finding.findFirst({
    where: { id, pullRequest: { repository: { organizationId } } },
    select: {
      id: true,
      ruleId: true,
      filePath: true,
      status: true,
      fingerprint: true,
      pullRequestId: true,
      pullRequest: { select: { repositoryId: true } },
    },
  });
}
type OwnedFinding = NonNullable<Awaited<ReturnType<typeof findOwnedFinding>>>;

/**
 * Store (or clear) the repository's verdict on this alert — see
 * lib/verdicts.ts — and return this PR's new score.
 */
async function applyVerdict(finding: OwnedFinding & { fingerprint: string }, input: FindingFeedbackInput | null, userId: string) {
  const { rescored, expiresAt } = await applyRepositoryVerdict(
    {
      repositoryId: finding.pullRequest.repositoryId,
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      filePath: finding.filePath,
    },
    input,
    userId,
  );
  return { rescored: rescored.get(finding.pullRequestId) ?? null, expiresAt };
}

/** Findings stored before fingerprints existed get one at the next analysis. */
function needsFingerprint(finding: OwnedFinding, reply: FastifyReply) {
  if (finding.fingerprint) return false;
  void reply.code(409).send({ error: "rescan_required" });
  return true;
}

const DISMISSING = new Set(["false_positive", "accepted_risk"]);

export async function findingRoutes(app: FastifyInstance, opts: { config?: AppConfig } = {}) {
  app.get("/api/v1/findings", { preHandler: [app.authenticate] }, async (req) => {
    const q = findingsQuerySchema.parse(req.query);
    const findings = await prisma.finding.findMany({
      where: {
        pullRequest: {
          repository: {
            organizationId: req.principal.organizationId,
            ...(q.repositoryId ? { id: q.repositoryId } : {}),
          },
        },
        ...(q.status ? { status: q.status } : {}),
        ...(q.severity ? { severity: q.severity } : {}),
      },
      orderBy: { createdAt: "desc" },
      take: q.limit,
      include: {
        pullRequest: {
          select: { id: true, number: true, title: true, repository: { select: { name: true } } },
        },
      },
    });
    return { findings };
  });

  // Triage status of one finding. Dismissing it (false positive, accepted
  // risk) or reopening a dismissed one is a verdict on the alert: reviewers
  // only, with the same requirements as PUT …/feedback, applied repository-wide.
  app.patch(
    "/api/v1/findings/:id",
    {
      preHandler: [
        app.authenticate,
        app.requireRole("owner", "admin", "security_manager", "developer"),
      ],
    },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = updateFindingSchema.parse(req.body);
      const finding = await findOwnedFinding(id, req.principal.organizationId);
      if (!finding) return reply.code(404).send({ error: "not_found" });
      if (finding.status === "suppressed") return reply.code(409).send({ error: "covered_by_exception" });

      const touchesVerdict = DISMISSING.has(body.status) || DISMISSING.has(finding.status);
      if (touchesVerdict && !IS_REVIEWER.has(req.principal.role)) {
        return reply.code(403).send({ error: "forbidden" });
      }

      let rescored = null;
      if (touchesVerdict) {
        if (needsFingerprint(finding, reply)) return reply;
        let verdict: FindingFeedbackInput | null = null;
        if (DISMISSING.has(body.status)) {
          const parsed = findingFeedbackSchema.safeParse({
            verdict: body.status,
            ...(body.reason ? { note: body.reason } : {}),
            ...(body.category ? { category: body.category } : {}),
            ...(body.expiresAt ? { expiresAt: body.expiresAt } : {}),
          });
          if (!parsed.success) return reply.code(400).send({ error: "validation_error", issues: parsed.error.issues });
          verdict = parsed.data;
        }
        ({ rescored } = await applyVerdict({ ...finding, fingerprint: finding.fingerprint! }, verdict, req.principal.userId));
        if (!DISMISSING.has(body.status) && body.status !== "open") {
          await prisma.finding.update({ where: { id }, data: { status: body.status } });
        }
      } else {
        await prisma.finding.update({ where: { id }, data: { status: body.status } });
        // Keep this PR's Vulnerability Hub entry in step (verdicts are mirrored by applyRepositoryVerdict).
        if (finding.fingerprint) {
          await prisma.vulnerability.updateMany({
            where: {
              organizationId: req.principal.organizationId,
              source: "pr",
              scopeKey: finding.pullRequestId,
              sourceRef: { path: ["findingFingerprint"], equals: finding.fingerprint },
            },
            data:
              body.status === "resolved" ? { status: "fixed", resolvedAt: new Date() }
              : body.status === "acknowledged" ? { status: "in_progress", resolvedAt: null }
              : { status: "open", resolvedAt: null },
          });
        }
      }

      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: `finding.${body.status}`,
        resourceType: "finding",
        resourceId: id,
        metadata: {
          from: finding.status,
          to: body.status,
          ruleId: finding.ruleId,
          ...(body.reason ? { reason: body.reason } : {}),
          ...(body.category ? { category: body.category } : {}),
        },
      });

      return { finding: { id, status: body.status }, pullRequest: rescored };
    },
  );

  // The team's verdict on an alert: false positive, accepted risk, or
  // confirmed as real (true positive — any team member may say so).
  app.put(
    "/api/v1/findings/:id/feedback",
    {
      preHandler: [
        app.authenticate,
        app.requireRole("owner", "admin", "security_manager", "developer"),
      ],
    },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = findingFeedbackSchema.parse(req.body);
      if (body.verdict !== "confirmed" && !IS_REVIEWER.has(req.principal.role)) {
        return reply.code(403).send({ error: "forbidden" });
      }
      const finding = await findOwnedFinding(id, req.principal.organizationId);
      if (!finding) return reply.code(404).send({ error: "not_found" });
      if (needsFingerprint(finding, reply)) return reply;

      const { rescored, expiresAt } = await applyVerdict(
        { ...finding, fingerprint: finding.fingerprint! },
        body,
        req.principal.userId,
      );
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "finding.feedback",
        resourceType: "finding",
        resourceId: finding.id,
        metadata: {
          verdict: body.verdict,
          ruleId: finding.ruleId,
          filePath: finding.filePath,
          note: body.note ?? null,
          category: body.category ?? null,
          expiresAt: expiresAt?.toISOString() ?? null,
        },
      });
      return { status: "recorded", verdict: body.verdict, expiresAt, pullRequest: rescored };
    },
  );

  app.delete(
    "/api/v1/findings/:id/feedback",
    { preHandler: [app.authenticate, app.requireRole(...REVIEWERS)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const finding = await findOwnedFinding(id, req.principal.organizationId);
      if (!finding?.fingerprint) return reply.code(404).send({ error: "not_found" });
      await applyVerdict({ ...finding, fingerprint: finding.fingerprint }, null, req.principal.userId);
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "finding.feedback_cleared",
        resourceType: "finding",
        resourceId: finding.id,
        metadata: { ruleId: finding.ruleId },
      });
      return reply.code(204).send();
    },
  );

  // US03: guided revocation of an exposed secret.
  app.get("/api/v1/secrets/:id/revocation", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const secret = await prisma.secretFinding.findFirst({
      where: { id, pullRequest: { repository: { organizationId: req.principal.organizationId } } },
      select: { secretType: true, location: true, maskedPreview: true, status: true, revokedAt: true },
    });
    if (!secret) return reply.code(404).send({ error: "not_found" });
    return { secret, guide: revocationGuide(secret.secretType) };
  });

  // Proof of remediation: the key was rotated at the provider.
  app.post(
    "/api/v1/secrets/:id/revoked",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin", "security_manager", "developer")] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const secret = await prisma.secretFinding.findFirst({
        where: { id, pullRequest: { repository: { organizationId: req.principal.organizationId } } },
        select: { id: true, pullRequestId: true, secretType: true },
      });
      if (!secret) return reply.code(404).send({ error: "not_found" });
      await prisma.secretFinding.update({
        where: { id },
        data: { status: "resolved", revokedAt: new Date() },
      });
      const rescored = await rescorePullRequest(secret.pullRequestId);
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "secret.revoked",
        resourceType: "secret_finding",
        resourceId: id,
        metadata: { secretType: secret.secretType },
      });
      return { id, revoked: true, pullRequest: rescored };
    },
  );

  // Plain-language explanation of one alert, on demand (cahier §5.6, §9.4):
  // for alerts the PR analysis did not explain (beyond its cap, older ones).
  // Stored in details.ai — display only, it changes no status, score or
  // verdict. Without a configured provider the deterministic text stands.
  app.post(
    "/api/v1/findings/:id/explain",
    {
      preHandler: [app.authenticate, app.requireRole("owner", "admin", "security_manager", "developer")],
      config: { rateLimit: { max: 20, timeWindow: "1 minute" } },
    },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const owned = await findOwnedFinding(id, req.principal.organizationId);
      if (!owned) return reply.code(404).send({ error: "not_found" });
      const row = await prisma.finding.findUniqueOrThrow({ where: { id } });
      const details = (row.details ?? {}) as Partial<FindingDetails> & { cwe?: string; owasp?: string };
      if (details.ai) return { ai: details.ai, cached: true };

      const config = opts.config;
      const provider = config ? selectProvider(config) : null;
      if (!config || !provider) return { ai: null, reason: "not_configured" };
      const finding: FindingResult = {
        type: row.type,
        severity: row.severity,
        title: row.title,
        description: row.description,
        ...(row.filePath ? { filePath: row.filePath } : {}),
        ...(row.line ? { line: row.line } : {}),
        ...(row.ruleId ? { ruleId: row.ruleId } : {}),
        ...(row.remediation ? { remediation: row.remediation } : {}),
        ...(details.cwe ? { cwe: details.cwe } : {}),
        ...(details.owasp ? { owasp: details.owasp } : {}),
        details: { scenario: "", conditions: [], reproduction: "", ...details },
      };
      const ai = await explainWithAi(config, finding, { provider, log: req.log });
      if (!ai) return { ai: null, reason: "unavailable" };
      await prisma.finding.update({ where: { id }, data: { details: { ...details, ai } as unknown as Prisma.InputJsonValue } });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "finding.ai_explained",
        resourceType: "finding",
        resourceId: id,
        metadata: { provider: ai.provider, model: ai.model },
      });
      return { ai, cached: false };
    },
  );
}
