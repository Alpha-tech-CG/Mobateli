import { prisma, withDbRetry } from "@codegate/db";
import { recordAudit } from "../lib/audit.js";
import { fetchDefaultBranchFile, fetchPrDiff } from "../lib/github-diff.js";
import { judgementFor } from "../lib/exceptions.js";
import { dependencyRow, findingRow } from "../lib/finding-rows.js";
import { decisionTrace } from "../analysis/decision-trace.js";
import { IGNORE_FILE, parseIgnoreFile } from "../analysis/ignore.js";
import { resolveAnalysisSettings } from "@codegate/shared";
import { runAnalysis } from "../analysis/engines/pipeline.js";
import { buildPrComment } from "../analysis/explainer.js";
import { resolveEnforcement } from "../analysis/policy.js";
import { createCheckRun, upsertPrComment } from "../lib/github-feedback.js";
import {
  buildRemediationIssue,
  createLinearIssue,
  shouldCreateRemediation,
} from "../lib/linear.js";
import { buildJiraIssue, createJiraIssue } from "../lib/jira.js";
import { openSecret } from "../lib/crypto.js";
import { notifySlack } from "../lib/notify.js";
import { scmClientFor } from "../lib/scm.js";
import type { PrAnalysisJob } from "../queues/pr-analysis.js";
import type { AppConfig } from "../config.js";
import { repositoryAsset } from "../lib/assets.js";
import { syncSafely, syncVulnerabilities } from "../lib/vuln-hub.js";
import { fromCodeAnalysis } from "../analysis/vuln-sources.js";
import pino from "pino";
import { enrichFindings } from "../lib/ai-explainer.js";
import { captureError } from "../lib/telemetry/index.js";
import { withSpan, withTraceContext } from "../lib/telemetry/tracing.js";
import {
  countPrOutcome,
  observePrFirstResult,
  observePrFull,
  observePrStage,
} from "../lib/telemetry/prometheus.js";

type Outcome = "completed" | "escalated" | "skipped";

/** One pipeline stage: a child span plus its duration in the stage histogram. */
async function stage<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const start = performance.now();
  try {
    return await withSpan(`pr.analysis.${name}`, { "codegate.stage": name }, () => fn());
  } finally {
    observePrStage(name, (performance.now() - start) / 1000);
  }
}

const aiLog = pino({ name: "ai-explainer", level: process.env.NODE_ENV === "test" ? "silent" : "info" });

/**
 * Analyse one pull request: fetch the PR diff, run the deterministic analysis
 * pipeline (secrets, dependencies, SAST), persist findings, then apply the
 * decision (Slack, remediation issues, GitHub check + comment) — cahier §5,
 * §6.2. Shared by the BullMQ worker and the inline (serverless) mode.
 */
export async function processPrAnalysis(
  config: AppConfig,
  data: PrAnalysisJob,
  /** False while BullMQ will retry (queue mode); inline mode has no retry. */
  attempt: { last: boolean } = { last: true },
): Promise<void> {
  // §13.1 latency clock: from the webhook's arrival (queue wait included —
  // that is what the developer waits for), or from now for an old job.
  const clockStart = data.receivedAt ?? Date.now();
  const mode = config.ANALYSIS_MODE;
  const elapsed = () => (Date.now() - clockStart) / 1000;
  const { trace: carrier, ...job } = data;
  return withTraceContext(carrier, () =>
    withSpan(
      "pr.analysis",
      { "codegate.pull_request.id": data.pullRequestId, "codegate.analysis.reason": data.reason, "codegate.analysis.mode": mode },
      async (span) => {
        try {
          const outcome = await analyzePullRequest(config, job, attempt, () => observePrFirstResult(mode, elapsed()));
          span.setAttribute("codegate.analysis.outcome", outcome);
          if (outcome !== "skipped") {
            observePrFull(mode, elapsed());
            countPrOutcome(outcome);
          }
        } catch (err) {
          // BullMQ retries: count and report only the final failure, not each
          // attempt. Inline mode reports from jobs.ts (its only attempt).
          if (attempt.last) {
            countPrOutcome("failed");
            if (mode === "queue") {
              captureError(err, { area: "pr-analysis", tags: { pullRequestId: data.pullRequestId, mode } });
            }
          }
          throw err;
        }
      },
    ),
  );
}

async function analyzePullRequest(
  config: AppConfig,
  data: PrAnalysisJob,
  attempt: { last: boolean },
  onFirstResult: () => void,
): Promise<Outcome> {
  const { pullRequestId } = data;

  const pr = await prisma.pullRequest.findUnique({
    where: { id: pullRequestId },
    include: { repository: { include: { organization: { select: { analysisSettings: true } } } } },
  });
  if (!pr) return "skipped"; // PR deleted between enqueue and processing.

  await prisma.pullRequest.update({
    where: { id: pr.id },
    data: { status: "analyzing" },
  });

  // Fetch the diff from the SCM: GitHub App, or the organization's GitLab /
  // Bitbucket / Azure DevOps connection.
  const isGithub = pr.repository.provider === "github";
  const scm = isGithub ? null : await scmClientFor(config, pr.repository, pr);
  if (isGithub ? pr.repository.installationId == null : !scm) {
    // No way to read this PR's code (SCM not connected, GitHub repo without
    // an App installation). Analyzing an empty diff would show it "passed" —
    // say instead that nothing was checked and a human must review it.
    await prisma.pullRequest.update({
      where: { id: pr.id },
      data: { status: "escalated", riskScore: null },
    });
    await recordAudit({
      organizationId: pr.repository.organizationId,
      actorType: "system",
      action: "pr.analysis_unavailable",
      resourceType: "pull_request",
      resourceId: pr.id,
      metadata: { reason: "no_diff_source", provider: pr.repository.provider },
    });
    return "escalated";
  }

  let diff: string | null = null;
  try {
    diff = await stage("fetch_diff", () =>
      scm
        ? scm.fetchDiff()
        : fetchPrDiff(config, Number(pr.repository.installationId), pr.repository.name, pr.number),
    );
  } catch {
    diff = null;
  }
  if (diff == null) {
    // Fail closed: an unreadable diff must never become a green check. While
    // retries remain, give it back to the queue; then flag it for a human.
    await prisma.pullRequest.update({
      where: { id: pr.id },
      data: { status: attempt.last ? "escalated" : "pending" },
    });
    if (attempt.last) {
      await recordAudit({
        organizationId: pr.repository.organizationId,
        actorType: "system",
        action: "pr.analysis_failed",
        resourceType: "pull_request",
        resourceId: pr.id,
        metadata: { reason: "diff_unavailable" },
      });
    }
    throw new Error("diff_unavailable");
  }

  // The team's verdicts on this repository (false positive / confirmed),
  // keyed by alert fingerprint: they survive a re-analysis.
  // A verdict lapses at its expiry date: the alert then comes back.
  const now = new Date();
  const verdicts = await prisma.findingFeedback.findMany({
    where: { repositoryId: pr.repository.id, OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] },
    select: { fingerprint: true, verdict: true },
  });
  const verdictOf = new Map(verdicts.map((v) => [v.fingerprint, v.verdict]));
  // False positives and accepted risks are kept for the record, not scored.
  const dismissed = new Set(verdicts.filter((v) => v.verdict !== "confirmed").map((v) => v.fingerprint));
  // Approved exceptions and rules in observation (noisy or set by a reviewer).
  const judge = await judgementFor(pr.repository.organizationId, pr.repository.id, pr.baseBranch, now);
  // .codegateignore is read from the default branch, never from the PR head:
  // a PR must not be able to exempt itself (see ignore.ts).
  let ignoreFile: string | null = null;
  if (isGithub) {
    try {
      ignoreFile = await fetchDefaultBranchFile(
        config,
        Number(pr.repository.installationId),
        pr.repository.name,
        IGNORE_FILE,
      );
    } catch {
      ignoreFile = null;
    }
  }
  // The analysis pipeline (docs/ARCHITECTURE-ANALYSE.md): every engine with
  // its status, the organization/repository parameters, the human
  // false-positive verdicts. Binary engines (Semgrep, Trivy, native taint
  // engine) only run with a worker — reported as skipped in serverless mode.
  const prDiff = diff;
  const result = await stage("analyze", () => runAnalysis(prDiff, {
    settings: resolveAnalysisSettings(
      pr.repository.organization.analysisSettings,
      pr.repository.analysisSettings,
    ),
    suppressed: dismissed,
    judge,
    ...(ignoreFile ? { isIgnored: parseIgnoreFile(ignoreFile) } : {}),
    runtime: { worker: config.ANALYSIS_MODE === "queue" },
  }));
  // Plain-language explanation of the main alerts (cahier §5.6, §9.4). After
  // the verdict, which it cannot change: it only fills details.ai. No key or
  // any failure: the deterministic explanation stands alone.
  result.findings = await stage("explain", () => enrichFindings(config, result.findings, { log: aiLog }));

  // Replace previous findings for this PR (idempotent re-analysis), then
  // persist the new set and the decision — atomically, with retry on a
  // transient connection drop.
  await stage("persist", () => withDbRetry(() =>
    prisma.$transaction([
      prisma.finding.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.dependency.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.secretFinding.deleteMany({ where: { pullRequestId: pr.id } }),
      prisma.finding.createMany({
        data: [
          ...result.findings.map((f) =>
            findingRow(pr.id, f, verdictOf.get(f.fingerprint ?? "") === "confirmed" ? "acknowledged" : "open"),
          ),
          // Team verdicts (false positive, accepted risk) and approved
          // exceptions: kept for the record and the metrics, not scored.
          ...result.suppressed.map((f) =>
            findingRow(pr.id, f, verdictOf.get(f.fingerprint ?? "") === "accepted_risk" ? "accepted_risk" : "false_positive"),
          ),
          ...result.excepted.map((f) => findingRow(pr.id, f, "suppressed")),
        ],
      }),
      prisma.dependency.createMany({
        data: [...result.dependencies, ...result.exceptedDependencies].map((d) => dependencyRow(pr.id, d)),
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
  ));
  // The decision is on the PR page from here: the §13.1 "first result".
  onFirstResult();

  // Vulnerability Hub (extension plateforme §4.6): index this PR's findings.
  await syncSafely(undefined, async () => {
    const asset = await repositoryAsset(pr.repository);
    await syncVulnerabilities({
      assetId: asset.id,
      source: "pr",
      scopeKey: pr.id,
      items: fromCodeAnalysis(
        result,
        { pullRequestId: pr.id, repositoryId: pr.repository.id, number: pr.number },
        (fp) => verdictOf.get(fp ?? ""),
      ),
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
      // Traceability of a block: which proven alert decided it (rule, place,
      // proof level, fingerprint). The policy applied is recorded with the
      // GitHub/GitLab feedback (pr.feedback_posted).
      decidedBy: JSON.parse(JSON.stringify(decisionTrace(result))),
      inObservation: result.findings.filter((f) => f.details?.observationReason).length,
      excepted: result.excepted.length + result.exceptedDependencies.length,
      // Which engines ran / were skipped / failed — shown on the PR page.
      engines: JSON.parse(JSON.stringify(result.engines ?? {})),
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
        const apiKey = await openSecret(linear.apiKeyEncrypted, config.ENCRYPTION_KEY);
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
            apiToken: await openSecret(jira.apiTokenEncrypted, config.ENCRYPTION_KEY),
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

  // ── Feedback SCM (GitHub check run / statut + commentaire unique ailleurs) ──
  if (pr.headSha == null) return "completed";
  if (!scm && pr.repository.installationId == null) return "completed";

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
  const comment = buildPrComment(result, { suppressed: result.suppressed.length });
  const installationId = Number(pr.repository.installationId);

  const headSha = pr.headSha;
  try {
    await stage("feedback", async () => {
    if (scm) {
      const verdict = enforcement.conclusion === "success" || enforcement.conclusion === "neutral" ? "success" : "failed";
      await scm.setStatus(verdict, enforcement.title);
      await scm.upsertComment(comment);
    } else {
      await createCheckRun(config, installationId, pr.repository.name, headSha, {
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
    });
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
        provider: pr.repository.provider,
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
  return "completed";
}
