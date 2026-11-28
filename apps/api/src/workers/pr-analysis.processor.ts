import { prisma, withDbRetry } from "@codegate/db";
import { recordAudit } from "../lib/audit.js";
import { fetchPrDiff } from "../lib/github-diff.js";
import { analyzeDiff } from "../analysis/analyzer.js";
import { enrichDependencies } from "../analysis/dependency-intel.js";
import { decide } from "../analysis/risk.js";
import { buildPrComment } from "../analysis/explainer.js";
import { resolveEnforcement } from "../analysis/policy.js";
import { createCheckRun, upsertPrComment } from "../lib/github-feedback.js";
import {
  buildRemediationIssue,
  createLinearIssue,
  shouldCreateRemediation,
} from "../lib/linear.js";
import { buildJiraIssue, createJiraIssue } from "../lib/jira.js";
import { decrypt } from "../lib/crypto.js";
import { notifySlack } from "../lib/notify.js";
import { fetchMrDiff, gitlabForOrg, setCommitStatus, upsertMrNote } from "../lib/gitlab.js";
import type { PrAnalysisJob } from "../queues/pr-analysis.js";
import type { AppConfig } from "../config.js";
import { repositoryAsset } from "../lib/assets.js";
import { syncSafely, syncVulnerabilities } from "../lib/vuln-hub.js";
import { fromCodeAnalysis } from "../analysis/vuln-sources.js";

/**
 * Analyse one pull request: fetch the PR diff, run the deterministic analysis
 * pipeline (secrets, dependencies, SAST), persist findings, then apply the
 * decision (Slack, remediation issues, GitHub check + comment) — cahier §5,
 * §6.2. Shared by the BullMQ worker and the inline (serverless) mode.
 */
export async function processPrAnalysis(config: AppConfig, data: PrAnalysisJob): Promise<void> {
  const { pullRequestId } = data;

  const pr = await prisma.pullRequest.findUnique({
    where: { id: pullRequestId },
    include: { repository: true },
  });
  if (!pr) return; // PR deleted between enqueue and processing.

  await prisma.pullRequest.update({
    where: { id: pr.id },
    data: { status: "analyzing" },
  });

  // Fetch the diff from the SCM (GitHub App, or GitLab API token); without
  // access, run on an empty diff (local dev / unconfigured) → clean result.
  let diff = "";
  const gitlab =
    pr.repository.provider === "gitlab"
      ? await gitlabForOrg(pr.repository.organizationId, config.ENCRYPTION_KEY)
      : null;
  if (gitlab) {
    diff = await fetchMrDiff(gitlab, pr.repository.externalId, pr.number);
  } else if (pr.repository.installationId != null) {
    const fetched = await fetchPrDiff(
      config,
      Number(pr.repository.installationId),
      pr.repository.name,
      pr.number,
    );
    if (fetched) diff = fetched;
  }

  const suppressions = await prisma.findingSuppression.findMany({
    where: { repositoryId: pr.repository.id },
    select: { fingerprint: true },
  });
  const base = analyzeDiff(diff, new Set(suppressions.map((s) => s.fingerprint)));
  // Network enrichment (OSV, npm registry) — best effort, then re-decide.
  const dependencies = await enrichDependencies(base.dependencies);
  const result = {
    ...base,
    dependencies,
    ...decide({ findings: base.findings, secrets: base.secrets, dependencies }),
  };

  // Replace previous findings for this PR (idempotent re-analysis), then
  // persist the new set and the decision — atomically, with retry on a
  // transient connection drop.
  await withDbRetry(() =>
    prisma.$transaction([
      prisma.finding.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.dependency.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.secretFinding.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.finding.createMany({
        data: [
          ...result.findings.map((f) => ({ f, status: "open" as const })),
          // Human-confirmed false positives: kept for the record, not scored.
          ...result.suppressed.map((f) => ({ f, status: "false_positive" as const })),
        ].map(({ f, status }) => ({
          pullRequestId: pr.id,
          type: f.type,
          severity: f.severity,
          title: f.title,
          description: f.description,
          filePath: f.filePath ?? null,
          line: f.line ?? null,
          ruleId: f.ruleId ?? null,
          remediation: f.remediation ?? null,
          status,
        })),
      }),
      prisma.dependency.createMany({
        data: result.dependencies.map((d) => ({
          pullRequestId: pr.id,
          ecosystem: d.ecosystem,
          name: d.name,
          version: d.version,
          trustScore: d.trustScore,
          riskLevel: d.riskLevel,
          reason: d.reason ?? null,
        })),
      }),
      prisma.secretFinding.createMany({
        data: result.secrets.map((s) => ({
          pullRequestId: pr.id,
          secretType: s.secretType,
          location: s.location,
          maskedPreview: s.maskedPreview,
          severity: s.severity,
        })),
      }),
      prisma.pullRequest.update({
        where: { id: pr.id },
        data: { riskScore: result.riskScore, status: result.status },
      }),
    ]),
  );

  // Vulnerability Hub (extension plateforme §4.6): index this PR's findings.
  await syncSafely(undefined, async () => {
    const asset = await repositoryAsset(pr.repository);
    await syncVulnerabilities({
      assetId: asset.id,
      source: "pr",
      scopeKey: pr.id,
      items: fromCodeAnalysis(result, { pullRequestId: pr.id, repositoryId: pr.repository.id, number: pr.number }),
    });
  });

  await recordAudit({
    organizationId: pr.repository.organizationId,
    actorType: "system",
    action: "pr.analyzed",
    resourceType: "pull_request",
    resourceId: pr.id,
    metadata: {
      riskScore: result.riskScore,
      decision: result.decision,
      status: result.status,
      engine: result.engine,
      counts: {
        findings: result.findings.length,
        secrets: result.secrets.length,
        dependencies: result.dependencies.length,
      },
      reason: data.reason,
    },
  });

  // §10.5: log every detected prompt injection attempt.
  const injections = result.findings.filter((f) => f.type === "prompt_injection");
  if (injections.length) {
    await recordAudit({
      organizationId: pr.repository.organizationId,
      actorType: "system",
      action: "security.prompt_injection_detected",
      resourceType: "pull_request",
      resourceId: pr.id,
      metadata: {
        rules: [...new Set(injections.map((f) => f.ruleId ?? "unknown"))],
        files: [...new Set(injections.map((f) => f.filePath ?? ""))].slice(0, 20),
      },
    });
  }

  // ── Slack : alerte d'incident si la PR est bloquée ou expose un secret ──
  if (result.decision === "block" || result.secrets.length > 0) {
    await notifySlack(pr.repository.organizationId, config.ENCRYPTION_KEY, {
      title: result.secrets.length ? "Secret détecté dans une PR" : "Pull request bloquée",
      severity: "critical",
      repository: pr.repository.name,
      detail: `PR #${pr.number} « ${pr.title} » — risque ${result.riskScore}/100, décision ${result.decision}.`,
    });
  }

  // ── Linear : issue de remédiation (cahier §5.7), idempotente ──
  if (shouldCreateRemediation(result)) {
    const linear = await prisma.linearConnection.findUnique({
      where: { organizationId: pr.repository.organizationId },
    });
    const existing = await prisma.remediationIssue.findUnique({
      where: { pullRequestId_provider: { pullRequestId: pr.id, provider: "linear" } },
    });
    if (linear && !existing) {
      try {
        const apiKey = decrypt(linear.apiKeyEncrypted, config.ENCRYPTION_KEY);
        const issue = buildRemediationIssue({
          repository: pr.repository.name,
          prNumber: pr.number,
          prTitle: pr.title,
          result,
        });
        const ref = await createLinearIssue(apiKey, linear.teamId, issue);
        await prisma.remediationIssue.create({
          data: {
            pullRequestId: pr.id,
            provider: "linear",
            externalId: ref.id,
            identifier: ref.identifier,
            url: ref.url,
          },
        });
        await recordAudit({
          organizationId: pr.repository.organizationId,
          actorType: "system",
          action: "remediation.created",
          resourceType: "pull_request",
          resourceId: pr.id,
          metadata: { provider: "linear", identifier: ref.identifier, url: ref.url },
        });
      } catch (err) {
        await recordAudit({
          organizationId: pr.repository.organizationId,
          actorType: "system",
          action: "remediation.failed",
          resourceType: "pull_request",
          resourceId: pr.id,
          metadata: { provider: "linear", error: err instanceof Error ? err.message : "unknown" },
        });
      }
    }
  }

  // ── Jira : issue de remédiation (cahier §12.2 P3), idempotente ──
  if (shouldCreateRemediation(result)) {
    const jira = await prisma.jiraConnection.findUnique({
      where: { organizationId: pr.repository.organizationId },
    });
    const existing = await prisma.remediationIssue.findUnique({
      where: { pullRequestId_provider: { pullRequestId: pr.id, provider: "jira" } },
    });
    if (jira && !existing) {
      try {
        const issue = buildJiraIssue({
          repository: pr.repository.name,
          prNumber: pr.number,
          prTitle: pr.title,
          result,
        });
        const ref = await createJiraIssue(
          {
            baseUrl: jira.baseUrl,
            email: jira.email,
            apiToken: decrypt(jira.apiTokenEncrypted, config.ENCRYPTION_KEY),
            projectKey: jira.projectKey,
          },
          issue,
        );
        await prisma.remediationIssue.create({
          data: {
            pullRequestId: pr.id,
            provider: "jira",
            externalId: ref.key,
            identifier: ref.key,
            url: ref.url,
          },
        });
        await recordAudit({
          organizationId: pr.repository.organizationId,
          actorType: "system",
          action: "remediation.created",
          resourceType: "pull_request",
          resourceId: pr.id,
          metadata: { provider: "jira", identifier: ref.key, url: ref.url },
        });
      } catch (err) {
        await recordAudit({
          organizationId: pr.repository.organizationId,
          actorType: "system",
          action: "remediation.failed",
          resourceType: "pull_request",
          resourceId: pr.id,
          metadata: { provider: "jira", error: err instanceof Error ? err.message : "unknown" },
        });
      }
    }
  }

  // ── Feedback SCM (GitHub check run / GitLab commit status + commentaire) ──
  if (pr.headSha == null) return;
  if (!gitlab && pr.repository.installationId == null) return;

  const policies = await prisma.policy.findMany({
    where: {
      organizationId: pr.repository.organizationId,
      OR: [{ repositoryId: pr.repository.id }, { repositoryId: null }],
    },
    select: { action: true, severityThreshold: true },
  });

  const enforcement = resolveEnforcement(
    result,
    pr.repository.protectionLevel,
    policies,
  );
  const comment = buildPrComment(result);
  const installationId = Number(pr.repository.installationId);

  try {
    if (gitlab) {
      const state = enforcement.conclusion === "success" || enforcement.conclusion === "neutral" ? "success" : "failed";
      await setCommitStatus(gitlab, pr.repository.externalId, pr.headSha, state, enforcement.title);
      await upsertMrNote(gitlab, pr.repository.externalId, pr.number, comment);
    } else {
      await createCheckRun(config, installationId, pr.repository.name, pr.headSha, {
        conclusion: enforcement.conclusion,
        title: enforcement.title,
        summary: comment,
      });
      await upsertPrComment(
        config,
        installationId,
        pr.repository.name,
        pr.number,
        comment,
      );
    }
    await recordAudit({
      organizationId: pr.repository.organizationId,
      actorType: "system",
      action: "pr.feedback_posted",
      resourceType: "pull_request",
      resourceId: pr.id,
      metadata: {
        conclusion: enforcement.conclusion,
        blocked: enforcement.blocked,
        protectionLevel: pr.repository.protectionLevel,
      },
    });
  } catch (err) {
    // Posting failed (token, rate limit…) — analysis is already saved.
    await recordAudit({
      organizationId: pr.repository.organizationId,
      actorType: "system",
      action: "pr.feedback_failed",
      resourceType: "pull_request",
      resourceId: pr.id,
      metadata: { error: err instanceof Error ? err.message : "unknown" },
    });
    throw err; // let the caller (BullMQ) retry the posting
  }
}
