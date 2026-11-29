import type { FastifyInstance, FastifyRequest } from "fastify";
import { countWebhookFailure } from "../lib/telemetry/prometheus.js";
import { createHash } from "node:crypto";
import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import {
  verifyGithubSignature,
  verifyLinearSignature,
  verifyVercelSignature,
} from "../lib/webhook-verify.js";
import { openSecret } from "../lib/crypto.js";
import { getGithubSettings } from "../lib/github.js";
import type { Jobs } from "../lib/jobs.js";
import { recordAudit } from "../lib/audit.js";
import { evaluateDeployGate } from "../analysis/deploy-gate.js";
import { notifySlack } from "../lib/notify.js";
import { requestApproval } from "../lib/approvals.js";
import { closePullRequestScope, syncSafely } from "../lib/vuln-hub.js";
import { repositoryAllowed, type Billing } from "../lib/billing/billing.js";
import { scmWebhookRoutes } from "./scm-webhooks.js";

/** Heuristic: was this PR likely opened by an AI coding agent? (cahier §5.1) */
export function looksAiGenerated(authorLogin: string, title: string, body: string): boolean {
  const needles = ["cursor", "claude", "copilot", "codex", "windsurf", "devin", "[bot]"];
  const hay = `${authorLogin} ${title} ${body}`.toLowerCase();
  return needles.some((n) => hay.includes(n)) || /generated with/i.test(body);
}

async function resolveOrg(
  installationId: number,
  opts?: { autoLink?: boolean; accountLogin?: string },
): Promise<string | null> {
  const inst = await prisma.githubInstallation.findUnique({
    where: { installationId: BigInt(installationId) },
    select: { organizationId: true },
  });
  if (inst) return inst.organizationId;

  // Dev convenience: when exactly one organization exists, auto-link a new
  // installation to it so self-hosted single-org testing works without a
  // manual mapping step. Never in production (there, use a connect flow).
  if (opts?.autoLink) {
    const orgs = await prisma.organization.findMany({ select: { id: true }, take: 2 });
    if (orgs.length === 1) {
      await prisma.githubInstallation.create({
        data: {
          organizationId: orgs[0]!.id,
          installationId: BigInt(installationId),
          accountLogin: opts.accountLogin ?? "github",
        },
      });
      return orgs[0]!.id;
    }
  }
  return null;
}

export type GithubRepo = { id: number; full_name: string; default_branch?: string };

export async function upsertRepository(
  organizationId: string,
  installationId: number,
  repo: GithubRepo,
): Promise<string> {
  const row = await prisma.repository.upsert({
    where: { provider_externalId: { provider: "github", externalId: String(repo.id) } },
    create: {
      organizationId,
      provider: "github",
      externalId: String(repo.id),
      name: repo.full_name,
      defaultBranch: repo.default_branch ?? "main",
      installationId: BigInt(installationId),
    },
    update: {
      name: repo.full_name,
      installationId: BigInt(installationId),
      ...(repo.default_branch ? { defaultBranch: repo.default_branch } : {}),
    },
    select: { id: true },
  });
  return row.id;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
async function handlePullRequest(
  req: FastifyRequest,
  payload: any,
  jobs: Jobs,
  devAutoLink: boolean,
  billing: Billing,
): Promise<void> {
  const action: string = payload.action;
  if (action === "closed" && payload.repository?.id && payload.pull_request?.id) {
    // Vulnerability Hub: a closed / merged PR stops carrying its own entries.
    const repo = await prisma.repository.findUnique({
      where: { provider_externalId: { provider: "github", externalId: String(payload.repository.id) } },
      select: { id: true },
    });
    if (repo) {
      await syncSafely(req.log, () =>
        closePullRequestScope({ repositoryId: repo.id, externalId: String(payload.pull_request.id) }),
      );
    }
    return;
  }
  if (!["opened", "synchronize", "reopened"].includes(action)) return;

  const installationId: number | undefined = payload.installation?.id;
  if (!installationId) return;
  const organizationId = await resolveOrg(installationId, {
    autoLink: devAutoLink,
    ...(payload.installation?.account?.login
      ? { accountLogin: payload.installation.account.login }
      : {}),
  });
  if (!organizationId) {
    req.log.warn({ installationId }, "webhook for unknown installation — skipped");
    return;
  }

  // A repository beyond the plan's limit is not tracked (and not analysed):
  // the dashboard shows the limit, GitHub just gets its 200.
  if (!(await repositoryAllowed(billing, organizationId, "github", String(payload.repository?.id)))) {
    req.log.warn({ organizationId }, "repository over plan limit — PR not analysed");
    return;
  }
  const repositoryId = await upsertRepository(organizationId, installationId, payload.repository);

  const pr = payload.pull_request;
  const aiGenerated = looksAiGenerated(pr.user?.login ?? "", pr.title ?? "", pr.body ?? "");

  const row = await prisma.pullRequest.upsert({
    where: {
      repositoryId_externalId: { repositoryId, externalId: String(pr.id) },
    },
    create: {
      repositoryId,
      externalId: String(pr.id),
      number: pr.number,
      title: pr.title ?? "",
      author: pr.user?.login ?? "unknown",
      aiGenerated,
      headSha: pr.head?.sha ?? null,
      baseBranch: pr.base?.ref ?? null,
      status: "pending",
    },
    update: {
      title: pr.title ?? "",
      aiGenerated,
      headSha: pr.head?.sha ?? null,
      baseBranch: pr.base?.ref ?? null,
      status: "pending",
    },
    select: { id: true },
  });

  await recordAudit({
    organizationId,
    actorType: "system",
    action: `pr.${action}`,
    resourceType: "pull_request",
    resourceId: row.id,
    metadata: { number: pr.number, aiGenerated },
  });

  await jobs.dispatchPrAnalysis({
    pullRequestId: row.id,
    reason: action as "opened" | "synchronize" | "reopened",
    headSha: pr.head?.sha ?? null,
  });
}

async function handleInstallationRepositories(payload: any, billing: Billing): Promise<void> {
  const installationId: number | undefined = payload.installation?.id;
  if (!installationId) return;
  const organizationId = await resolveOrg(installationId);
  if (!organizationId) return;

  for (const repo of payload.repositories_added ?? []) {
    if (!(await repositoryAllowed(billing, organizationId, "github", String(repo.id)))) continue;
    await upsertRepository(organizationId, installationId, repo);
  }
  for (const repo of payload.repositories_removed ?? []) {
    await prisma.repository.deleteMany({
      where: { provider: "github", externalId: String(repo.id) },
    });
  }
}

/** A GitLab webhook referenced a project owned by another organization. */
class ForeignProjectError extends Error {}

async function handleGitlabMergeRequest(
  organizationId: string,
  payload: any,
  jobs: Jobs,
  billing: Billing,
): Promise<void> {
  const attrs = payload.object_attributes ?? {};
  const action: string = attrs.action;
  if ((action === "close" || action === "merge") && payload.project?.id && attrs.iid != null) {
    const repo = await prisma.repository.findUnique({
      where: { provider_externalId: { provider: "gitlab", externalId: String(payload.project.id) } },
      select: { id: true },
    });
    if (repo) {
      await syncSafely(undefined, () => closePullRequestScope({ repositoryId: repo.id, externalId: String(attrs.iid) }));
    }
    return;
  }
  if (!["open", "reopen", "update"].includes(action)) return;

  const project = payload.project ?? {};
  if (!project.id || !project.path_with_namespace) return;

  // The GitLab token only proves which org is calling, not that the project
  // is theirs. Never attach an MR to a project another org already owns.
  const owned = await prisma.repository.findUnique({
    where: { provider_externalId: { provider: "gitlab", externalId: String(project.id) } },
    select: { organizationId: true },
  });
  if (owned && owned.organizationId !== organizationId) {
    throw new ForeignProjectError();
  }
  if (!(await repositoryAllowed(billing, organizationId, "gitlab", String(project.id)))) return;

  const repoRow = await prisma.repository.upsert({
    where: { provider_externalId: { provider: "gitlab", externalId: String(project.id) } },
    create: {
      organizationId,
      provider: "gitlab",
      externalId: String(project.id),
      name: project.path_with_namespace,
      defaultBranch: project.default_branch ?? "main",
    },
    update: { name: project.path_with_namespace },
    select: { id: true },
  });

  const author = payload.user?.username ?? "unknown";
  const title: string = attrs.title ?? "";
  const aiGenerated = looksAiGenerated(author, title, attrs.description ?? "");

  const row = await prisma.pullRequest.upsert({
    where: {
      repositoryId_externalId: { repositoryId: repoRow.id, externalId: String(attrs.iid) },
    },
    create: {
      repositoryId: repoRow.id,
      externalId: String(attrs.iid),
      number: attrs.iid,
      title,
      author,
      aiGenerated,
      headSha: attrs.last_commit?.id ?? null,
      baseBranch: attrs.target_branch ?? null,
      status: "pending",
    },
    update: {
      title,
      aiGenerated,
      headSha: attrs.last_commit?.id ?? null,
      baseBranch: attrs.target_branch ?? null,
      status: "pending",
    },
    select: { id: true },
  });

  await recordAudit({
    organizationId,
    actorType: "system",
    action: `pr.${action === "open" ? "opened" : action}`,
    resourceType: "pull_request",
    resourceId: row.id,
    metadata: { provider: "gitlab", iid: attrs.iid, aiGenerated },
  });

  await jobs.dispatchPrAnalysis({
    pullRequestId: row.id,
    reason: action === "open" ? "opened" : action === "reopen" ? "reopened" : "synchronize",
    headSha: attrs.last_commit?.id ?? null,
  });
}

async function handleVercelDeployment(
  req: FastifyRequest,
  payload: any,
  encryptionKey: string,
): Promise<void> {
  const deployment = payload.payload?.deployment ?? payload.deployment;
  const meta = deployment?.meta ?? {};
  const org: string | undefined = meta.githubCommitOrg;
  const name: string | undefined = meta.githubCommitRepo;
  const deploymentId: string | undefined = deployment?.id ?? payload.payload?.deployment?.id;
  if (!org || !name || !deploymentId) {
    req.log.warn("vercel deployment without git repo metadata — skipped");
    return;
  }
  const fullName = `${org}/${name}`;

  const repo = await prisma.repository.findFirst({
    where: { provider: "github", name: fullName },
    select: { id: true, organizationId: true, protectionLevel: true },
  });
  if (!repo) {
    req.log.warn({ fullName }, "vercel deploy for unknown repository — skipped");
    return;
  }

  // Gather the security posture of what's being shipped.
  const prWhere = { pullRequest: { repositoryId: repo.id } };
  const [openSecrets, criticalFindings, highFindings, criticalDependencies, latestPr] =
    await Promise.all([
      prisma.secretFinding.count({ where: { ...prWhere, status: "open" } }),
      prisma.finding.count({ where: { ...prWhere, severity: "critical", status: "open" } }),
      prisma.finding.count({ where: { ...prWhere, severity: "high", status: "open" } }),
      prisma.dependency.count({ where: { ...prWhere, riskLevel: "critical" } }),
      prisma.pullRequest.findFirst({
        where: { repositoryId: repo.id },
        orderBy: { createdAt: "desc" },
        select: { status: true },
      }),
    ]);

  const result = evaluateDeployGate(
    {
      openSecrets,
      criticalFindings,
      highFindings,
      criticalDependencies,
      latestPrBlocked: latestPr?.status === "blocked",
    },
    repo.protectionLevel,
  );

  const check = await prisma.deployCheck.upsert({
    where: { provider_externalId: { provider: "vercel", externalId: deploymentId } },
    create: {
      repositoryId: repo.id,
      provider: "vercel",
      externalId: deploymentId,
      target: meta.githubCommitRef ?? deployment?.target ?? null,
      commitSha: meta.githubCommitSha ?? null,
      decision: result.decision,
      reason: result.reason,
    },
    update: { decision: result.decision, reason: result.reason },
  });

  await recordAudit({
    organizationId: repo.organizationId,
    actorType: "system",
    action: `deploy.${result.decision}`,
    resourceType: "repository",
    resourceId: repo.id,
    metadata: { deploymentId, decision: result.decision, reason: result.reason },
  });

  if (result.decision === "blocked") {
    await notifySlack(repo.organizationId, encryptionKey, {
      title: "Déploiement bloqué",
      severity: "critical",
      repository: fullName,
      detail: result.reason,
    });
  } else if (result.decision === "requires_approval") {
    // US05: the decision is a human's; the reviewer is notified.
    await requestApproval({
      organizationId: repo.organizationId,
      encryptionKey,
      kind: "deployment",
      dedupeKey: `deploy:${deploymentId}`,
      title: `Déploiement de ${fullName}${meta.githubCommitRef ? ` (${meta.githubCommitRef})` : ""}`,
      detail: { deploymentId, deployCheckId: check.id, reason: result.reason },
      repositoryId: repo.id,
      repositoryName: fullName,
    });
  }
}

async function handleInstallationDeleted(payload: any): Promise<void> {
  const installationId: number | undefined = payload.installation?.id;
  if (!installationId) return;
  // Removes the mapping and cascades to its repositories is not automatic
  // (repos belong to the org, not the installation) — detach them instead.
  await prisma.repository.updateMany({
    where: { installationId: BigInt(installationId) },
    data: { installationId: null },
  });
  await prisma.githubInstallation.deleteMany({
    where: { installationId: BigInt(installationId) },
  });
}
/* eslint-enable @typescript-eslint/no-explicit-any */

export async function webhookRoutes(
  app: FastifyInstance,
  config: AppConfig,
  jobs: Jobs,
) {
  // Capture the raw body (needed for signature verification) instead of the
  // default JSON parse. Scoped to this plugin only.
  app.addContentTypeParser(
    "application/json",
    { parseAs: "buffer" },
    (_req, body, done) => done(null, body),
  );

  // Refused or failed deliveries (bad signature, bad JSON, handler error,
  // provider not configured): one counter per provider and status, for the
  // "webhooks en échec" alert (cahier §13.1).
  app.addHook("onResponse", async (req, reply) => {
    if (reply.statusCode < 400) return;
    const provider = /^\/webhooks\/([a-z]+)/.exec(req.routeOptions.url ?? "")?.[1] ?? "unknown";
    countWebhookFailure(provider, reply.statusCode);
  });
  // Bitbucket Cloud + Azure DevOps (same raw-body parser as above).
  await scmWebhookRoutes(app, config, jobs);

  app.post("/webhooks/github", async (req, reply) => {
    const webhookSecret = (await getGithubSettings(config))?.webhookSecret;
    if (!webhookSecret) {
      return reply.code(503).send({ error: "github_not_configured" });
    }

    const raw = req.body as Buffer;
    const signature = req.headers["x-hub-signature-256"] as string | undefined;
    if (!verifyGithubSignature(raw, signature, webhookSecret)) {
      return reply.code(401).send({ error: "invalid_signature" });
    }

    const event = req.headers["x-github-event"] as string | undefined;
    let payload: unknown;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch {
      return reply.code(400).send({ error: "invalid_json" });
    }

    // Claim only once the body is known-good, so a rejected delivery doesn't
    // turn its retry into a "duplicate".
    const deliveryId = req.headers["x-github-delivery"] as string | undefined;
    if (deliveryId && !(await jobs.claimDelivery(deliveryId))) {
      // Replay of an already-processed delivery — acknowledge and stop.
      return reply.code(200).send({ status: "duplicate" });
    }

    const devAutoLink = config.NODE_ENV !== "production";
    try {
      switch (event) {
        case "pull_request":
          await handlePullRequest(req, payload, jobs, devAutoLink, app.billing);
          break;
        case "installation_repositories":
          await handleInstallationRepositories(payload, app.billing);
          break;
        case "installation": {
          const action = (payload as { action?: string }).action;
          if (action === "created") {
            // Pre-link the installation (dev: to the sole org) and log its id.
            const instId = (payload as { installation?: { id?: number } }).installation?.id;
            const login = (payload as { installation?: { account?: { login?: string } } })
              .installation?.account?.login;
            if (instId) {
              const org = await resolveOrg(instId, {
                autoLink: devAutoLink,
                ...(login ? { accountLogin: login } : {}),
              });
              req.log.info({ installationId: instId, login, linked: org !== null }, "github app installed");
            }
          } else if (action === "deleted") {
            await handleInstallationDeleted(payload);
          }
          break;
        }
        default:
          // Unhandled event — acknowledge so GitHub stops retrying.
          break;
      }
    } catch (err) {
      req.log.error({ err, event }, "webhook handler error");
      // Release the idempotency claim so GitHub's retry is processed afresh.
      if (deliveryId) await jobs.releaseDelivery(deliveryId);
      return reply.code(500).send({ error: "handler_error" });
    }

    return reply.code(202).send({ status: "accepted" });
  });

  app.post("/webhooks/gitlab", async (req, reply) => {
    const raw = req.body as Buffer;
    const token = req.headers["x-gitlab-token"] as string | undefined;
    if (!token) return reply.code(401).send({ error: "missing_token" });

    // Identify the org by the hash of the shared secret token.
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const conn = await prisma.gitlabConnection.findUnique({
      where: { tokenHash },
      select: { organizationId: true },
    });
    if (!conn) return reply.code(401).send({ error: "invalid_token" });

    let payload: any;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch {
      return reply.code(400).send({ error: "invalid_json" });
    }

    const deliveryId = req.headers["x-gitlab-event-uuid"] as string | undefined;
    if (deliveryId && !(await jobs.claimDelivery(deliveryId))) {
      return reply.code(200).send({ status: "duplicate" });
    }

    try {
      if (payload.object_kind === "merge_request") {
        await handleGitlabMergeRequest(conn.organizationId, payload, jobs, app.billing);
      }
    } catch (err) {
      if (err instanceof ForeignProjectError) {
        req.log.warn({ organizationId: conn.organizationId }, "gitlab MR for a project owned by another org — rejected");
        return reply.code(403).send({ error: "project_not_owned" });
      }
      req.log.error({ err }, "gitlab webhook handler error");
      if (deliveryId) await jobs.releaseDelivery(deliveryId);
      return reply.code(500).send({ error: "handler_error" });
    }

    return reply.code(202).send({ status: "accepted" });
  });

  // Linear → CodeGate (§13.3): keep remediation issues in sync. One URL per
  // organization; the body is signed with that organization's secret.
  app.post("/webhooks/linear/:orgId", async (req, reply) => {
    const { orgId } = req.params as { orgId: string };
    const conn = /^[0-9a-f-]{36}$/i.test(orgId)
      ? await prisma.linearConnection.findUnique({
          where: { organizationId: orgId },
          select: { webhookSecretEncrypted: true },
        })
      : null;
    if (!conn?.webhookSecretEncrypted) return reply.code(404).send({ error: "not_configured" });

    const raw = req.body as Buffer;
    const secret = await openSecret(conn.webhookSecretEncrypted, config.ENCRYPTION_KEY);
    if (!verifyLinearSignature(raw, req.headers["linear-signature"] as string | undefined, secret)) {
      return reply.code(401).send({ error: "invalid_signature" });
    }

    let payload: any;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch {
      return reply.code(400).send({ error: "invalid_json" });
    }
    // Replay protection: Linear stamps each delivery (ms since epoch).
    if (typeof payload.webhookTimestamp === "number" && Math.abs(Date.now() - payload.webhookTimestamp) > 5 * 60_000) {
      return reply.code(401).send({ error: "stale_delivery" });
    }
    if (payload.type !== "Issue" || payload.action !== "update" || !payload.data?.id) {
      return reply.code(200).send({ status: "ignored" });
    }

    const issue = await prisma.remediationIssue.findFirst({
      where: { provider: "linear", externalId: String(payload.data.id), pullRequest: { repository: { organizationId: orgId } } },
    });
    if (!issue) return reply.code(200).send({ status: "unknown_issue" });

    const stateType: string | undefined = payload.data.state?.type;
    const status = stateType === "completed" ? "done" : stateType === "canceled" ? "canceled" : "open";
    if (status === issue.status) return reply.code(200).send({ status: "unchanged" });

    await prisma.remediationIssue.update({
      where: { id: issue.id },
      data: { status, closedAt: status === "open" ? null : new Date() },
    });
    if (status === "done") {
      // The fix shipped: open findings of that PR are resolved (false
      // positives keep their verdict).
      await prisma.finding.updateMany({
        where: { pullRequestId: issue.pullRequestId, status: { in: ["open", "acknowledged"] } },
        data: { status: "resolved" },
      });
    }
    await recordAudit({
      organizationId: orgId,
      actorType: "system",
      action: `remediation.${status}`,
      resourceType: "pull_request",
      resourceId: issue.pullRequestId,
      metadata: { provider: "linear", identifier: issue.identifier },
    });
    return reply.code(202).send({ status });
  });

  app.post("/webhooks/vercel", async (req, reply) => {
    if (!config.VERCEL_WEBHOOK_SECRET) {
      return reply.code(503).send({ error: "vercel_not_configured" });
    }

    const raw = req.body as Buffer;
    const signature = req.headers["x-vercel-signature"] as string | undefined;
    if (!verifyVercelSignature(raw, signature, config.VERCEL_WEBHOOK_SECRET)) {
      return reply.code(401).send({ error: "invalid_signature" });
    }

    let payload: unknown;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch {
      return reply.code(400).send({ error: "invalid_json" });
    }

    const deliveryId = req.headers["x-vercel-id"] as string | undefined;
    if (deliveryId && !(await jobs.claimDelivery(deliveryId))) {
      return reply.code(200).send({ status: "duplicate" });
    }

    try {
      if ((payload as { type?: string }).type === "deployment.created") {
        await handleVercelDeployment(req, payload, config.ENCRYPTION_KEY);
      }
    } catch (err) {
      req.log.error({ err }, "vercel webhook handler error");
      if (deliveryId) await jobs.releaseDelivery(deliveryId);
      return reply.code(500).send({ error: "handler_error" });
    }

    return reply.code(202).send({ status: "accepted" });
  });
}
