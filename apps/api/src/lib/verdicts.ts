import { prisma } from "@codegate/db";
import type { FindingFeedbackInput } from "@codegate/shared";
import { rescorePullRequest } from "./rescore.js";

/**
 * A team's verdict on one alert of a repository (anti-noise rules), keyed by
 * the alert fingerprint so it survives re-analysis. Shared by the findings
 * triage and the Vulnerability Hub, so both stay in step:
 *  - stores (or clears, with `input: null`) the FindingFeedback;
 *  - applies it to the same alert in every PR of the repository and rescores them;
 *  - mirrors it on the hub entries of that alert (PRs and repository scans).
 */

const DEFAULT_FP_DAYS = 90;

const STATUS_OF = {
  false_positive: "false_positive",
  accepted_risk: "accepted_risk",
  confirmed: "acknowledged",
} as const;

const HUB_STATUS_OF = {
  false_positive: "false_positive",
  accepted_risk: "accepted",
  confirmed: "open",
} as const;

export interface AlertRef {
  repositoryId: string;
  fingerprint: string;
  ruleId: string | null;
  filePath: string | null;
}

export async function applyRepositoryVerdict(
  alert: AlertRef,
  input: FindingFeedbackInput | null,
  userId: string,
): Promise<{ rescored: Map<string, Awaited<ReturnType<typeof rescorePullRequest>>>; expiresAt: Date | null }> {
  const { repositoryId, fingerprint } = alert;
  const sameAlert = { fingerprint, pullRequest: { repositoryId } };
  const affected = await prisma.finding.findMany({ where: sameAlert, select: { pullRequestId: true } });
  const expiresAt = input?.expiresAt
    ? new Date(input.expiresAt)
    : input?.verdict === "false_positive"
      ? new Date(Date.now() + DEFAULT_FP_DAYS * 86_400_000)
      : null;
  const data = input
    ? {
        verdict: input.verdict,
        note: input.note ?? null,
        category: input.verdict === "false_positive" ? (input.category ?? null) : null,
        expiresAt,
        userId,
      }
    : null;

  await prisma.$transaction([
    data
      ? prisma.findingFeedback.upsert({
          where: { repositoryId_fingerprint: { repositoryId, fingerprint } },
          create: { repositoryId, fingerprint, ruleId: alert.ruleId, filePath: alert.filePath, ...data },
          update: data,
        })
      : prisma.findingFeedback.deleteMany({ where: { repositoryId, fingerprint } }),
    prisma.finding.updateMany({ where: sameAlert, data: { status: input ? STATUS_OF[input.verdict] : "open" } }),
    prisma.vulnerability.updateMany({
      where: {
        source: { in: ["pr", "repo_scan"] },
        AND: [
          { sourceRef: { path: ["repositoryId"], equals: repositoryId } },
          { sourceRef: { path: ["findingFingerprint"], equals: fingerprint } },
        ],
      },
      data: {
        status: input ? HUB_STATUS_OF[input.verdict] : "open",
        statusReason: input?.note ?? null,
        resolvedAt: null,
      },
    }),
  ]);

  const rescored = new Map<string, Awaited<ReturnType<typeof rescorePullRequest>>>();
  for (const pullRequestId of new Set(affected.map((a) => a.pullRequestId))) {
    rescored.set(pullRequestId, await rescorePullRequest(pullRequestId));
  }
  return { rescored, expiresAt };
}
