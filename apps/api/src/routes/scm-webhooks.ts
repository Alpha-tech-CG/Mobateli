import type { FastifyInstance, FastifyReply } from "fastify";
import { repositoryAllowed, type Billing } from "../lib/billing/billing.js";
import { createHash } from "node:crypto";
import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import type { Jobs } from "../lib/jobs.js";
import { decrypt } from "../lib/crypto.js";
import { recordAudit } from "../lib/audit.js";
import { repositoryAsset } from "../lib/assets.js";
import { closePullRequestScope, syncSafely } from "../lib/vuln-hub.js";
import { isStaleEvent, verifyBasicAuth, verifyBitbucketSignature } from "../lib/webhook-verify.js";
import { mapAzureDevopsEvent, mapBitbucketEvent, type ScmEvent, type ScmPrEvent } from "../lib/scm-events.js";
import { bitbucketForOrg, bitbucketRepoPath } from "../lib/bitbucket.js";
import { azureForOrg } from "../lib/azure-devops.js";
import { looksAiGenerated } from "./webhooks.js";

type Provider = "bitbucket" | "azure_devops";

/** The repository belongs to another CodeGate organization. */
class ForeignRepositoryError extends Error {}
/** The organization's own credentials cannot see this repository. */
class InaccessibleRepositoryError extends Error {}

const UUID = /^[0-9a-f-]{36}$/i;

/**
 * A webhook proves which organization is calling, not that the repository is
 * theirs. A repository seen for the first time is therefore confirmed with
 * the organization's own API credentials before it is created — this also
 * keeps the vendors' "test delivery" sample payloads out of the inventory.
 */
async function confirmAccess(config: AppConfig, provider: Provider, organizationId: string, ev: ScmPrEvent) {
  try {
    if (provider === "bitbucket") {
      const api = await bitbucketForOrg(organizationId, config.ENCRYPTION_KEY);
      if (!api) throw new Error("not_connected");
      const repo = await api.request<{ uuid?: string }>(bitbucketRepoPath(ev.repository.name));
      if (repo.uuid !== ev.repository.externalId) throw new Error("uuid_mismatch");
    } else {
      const api = await azureForOrg(organizationId, config.ENCRYPTION_KEY);
      if (!api) throw new Error("not_connected");
      const repo = await api.request<{ id?: string }>(
        `/_apis/git/repositories/${encodeURIComponent(ev.repository.externalId)}`,
      );
      if (repo.id?.toLowerCase() !== ev.repository.externalId.toLowerCase()) throw new Error("id_mismatch");
    }
  } catch {
    throw new InaccessibleRepositoryError();
  }
}

async function ingest(config: AppConfig, provider: Provider, organizationId: string, ev: ScmEvent, jobs: Jobs, billing: Billing) {
  if (ev.kind === "ignore") return "ignored";
  if (ev.kind === "close") {
    const repo = await prisma.repository.findUnique({
      where: { provider_externalId: { provider, externalId: ev.repositoryExternalId } },
      select: { id: true, organizationId: true },
    });
    if (repo && repo.organizationId === organizationId) {
      await syncSafely(undefined, () =>
        closePullRequestScope({ repositoryId: repo.id, externalId: ev.pullRequestExternalId }),
      );
    }
    return "closed";
  }

  const where = { provider_externalId: { provider, externalId: ev.repository.externalId } };
  const owned = await prisma.repository.findUnique({ where, select: { organizationId: true } });
  if (owned && owned.organizationId !== organizationId) throw new ForeignRepositoryError();
  if (!owned) await confirmAccess(config, provider, organizationId, ev);
  // Same plan limit as GitHub and GitLab: a new repository beyond it is not tracked.
  if (!(await repositoryAllowed(billing, organizationId, provider, ev.repository.externalId))) return "plan_limit_reached";

  const repoRow = await prisma.repository.upsert({
    where,
    create: {
      organizationId,
      provider,
      externalId: ev.repository.externalId,
      name: ev.repository.name,
      defaultBranch: ev.repository.defaultBranch ?? "main",
    },
    update: {
      // Renames follow the provider; the id stays.
      name: ev.repository.name,
      ...(ev.repository.defaultBranch ? { defaultBranch: ev.repository.defaultBranch } : {}),
    },
  });
  if (!owned) {
    // Asset Inventory: the repository is listed from its first pull request.
    await syncSafely(undefined, async () => {
      await repositoryAsset(repoRow);
    });
  }

  const p = ev.pullRequest;
  const aiGenerated = looksAiGenerated(p.author, p.title, p.body);
  const row = await prisma.pullRequest.upsert({
    where: { repositoryId_externalId: { repositoryId: repoRow.id, externalId: p.externalId } },
    create: {
      repositoryId: repoRow.id,
      externalId: p.externalId,
      number: p.number,
      title: p.title,
      author: p.author,
      aiGenerated,
      headSha: p.headSha,
      baseBranch: p.baseBranch,
      status: "pending",
    },
    update: { title: p.title, aiGenerated, headSha: p.headSha, baseBranch: p.baseBranch, status: "pending" },
    select: { id: true },
  });

  await recordAudit({
    organizationId,
    actorType: "system",
    action: `pr.${ev.reason}`,
    resourceType: "pull_request",
    resourceId: row.id,
    metadata: { provider, number: p.number, aiGenerated },
  });
  await jobs.dispatchPrAnalysis({ pullRequestId: row.id, reason: ev.reason, headSha: p.headSha });
  return "accepted";
}

/**
 * Bitbucket Cloud and Azure DevOps webhooks (extension plateforme, Phase D).
 * One URL per organization; authenticity is the provider's own mechanism
 * (HMAC signature / basic auth), replay protection is the event date window
 * plus a claim on the body digest. Registered inside webhookRoutes, which
 * keeps the raw body for signature checks.
 */
export async function scmWebhookRoutes(app: FastifyInstance, config: AppConfig, jobs: Jobs) {
  async function handle(
    reply: FastifyReply,
    provider: Provider,
    organizationId: string,
    raw: Buffer,
    map: (payload: unknown) => ScmEvent,
    log: FastifyInstance["log"],
  ) {
    let payload: unknown;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch {
      return reply.code(400).send({ error: "invalid_json" });
    }
    const ev = map(payload);
    if (isStaleEvent(ev.eventDate)) return reply.code(401).send({ error: "stale_delivery" });

    // Delivery ids travel in unsigned headers; the body is what is verified,
    // so the claim is on its digest (a provider retry is byte-identical).
    const claim = `${provider}:${createHash("sha256").update(raw).digest("hex")}`;
    if (!(await jobs.claimDelivery(claim))) return reply.code(200).send({ status: "duplicate" });

    try {
      const status = await ingest(config, provider, organizationId, ev, jobs, app.billing);
      return reply.code(status === "accepted" ? 202 : 200).send({ status });
    } catch (err) {
      if (err instanceof ForeignRepositoryError) {
        log.warn({ organizationId, provider }, "scm webhook for a repository owned by another org — rejected");
        return reply.code(403).send({ error: "repository_not_owned" });
      }
      if (err instanceof InaccessibleRepositoryError) {
        // Not retried: the same credentials will not see it on a retry either.
        return reply.code(200).send({ status: "ignored_inaccessible_repository" });
      }
      log.error({ err, provider }, "scm webhook handler error");
      await jobs.releaseDelivery(claim);
      return reply.code(500).send({ error: "handler_error" });
    }
  }

  app.post("/webhooks/bitbucket/:orgId", async (req, reply) => {
    const { orgId } = req.params as { orgId: string };
    const conn = UUID.test(orgId)
      ? await prisma.bitbucketConnection.findUnique({
          where: { organizationId: orgId },
          select: { webhookSecretEncrypted: true },
        })
      : null;
    if (!conn) return reply.code(404).send({ error: "not_configured" });
    const raw = req.body as Buffer;
    const secret = decrypt(conn.webhookSecretEncrypted, config.ENCRYPTION_KEY);
    if (!verifyBitbucketSignature(raw, req.headers["x-hub-signature"] as string | undefined, secret)) {
      return reply.code(401).send({ error: "invalid_signature" });
    }
    const eventKey = req.headers["x-event-key"] as string | undefined;
    return handle(reply, "bitbucket", orgId, raw, (p) => mapBitbucketEvent(eventKey, p), req.log);
  });

  app.post("/webhooks/azure-devops/:orgId", async (req, reply) => {
    const { orgId } = req.params as { orgId: string };
    const conn = UUID.test(orgId)
      ? await prisma.azureDevopsConnection.findUnique({
          where: { organizationId: orgId },
          select: { webhookUsername: true, webhookPasswordHash: true },
        })
      : null;
    if (!conn) return reply.code(404).send({ error: "not_configured" });
    if (!verifyBasicAuth(req.headers.authorization, conn.webhookUsername, conn.webhookPasswordHash)) {
      return reply.code(401).send({ error: "invalid_credentials" });
    }
    return handle(reply, "azure_devops", orgId, req.body as Buffer, mapAzureDevopsEvent, req.log);
  });
}
