/**
 * Webhook payloads of Bitbucket Cloud and Azure DevOps mapped to one shape,
 * so both enter the same ingestion path as GitLab merge requests. Pure
 * functions: tested on the vendors' documented sample payloads.
 */

export interface ScmPrEvent {
  kind: "upsert";
  reason: "opened" | "synchronize" | "reopened";
  repository: { externalId: string; name: string; defaultBranch: string | null };
  pullRequest: {
    externalId: string;
    number: number;
    title: string;
    body: string;
    author: string;
    headSha: string | null;
    baseBranch: string | null;
  };
  /** When the provider says the event happened (replay window). */
  eventDate: string | null;
}

export interface ScmCloseEvent {
  kind: "close";
  repositoryExternalId: string;
  pullRequestExternalId: string;
  eventDate: string | null;
}

export type ScmEvent = ScmPrEvent | ScmCloseEvent | { kind: "ignore"; eventDate: string | null };

/* eslint-disable @typescript-eslint/no-explicit-any */

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const refName = (v: unknown): string | null => str(v)?.replace(/^refs\/heads\//, "") ?? null;

/**
 * Bitbucket Cloud, event key in `X-Event-Key`. The repository's identity is
 * its uuid (stable across renames); `full_name` is kept as the display name
 * and to build API paths.
 */
export function mapBitbucketEvent(eventKey: string | undefined, payload: any): ScmEvent {
  const pr = payload?.pullrequest;
  const repo = payload?.repository;
  const eventDate = str(pr?.updated_on) ?? str(pr?.created_on);
  if (!pr || !repo || typeof pr.id !== "number" || !str(repo.uuid) || !str(repo.full_name)) {
    return { kind: "ignore", eventDate };
  }
  if (eventKey === "pullrequest:fulfilled" || eventKey === "pullrequest:rejected") {
    return { kind: "close", repositoryExternalId: repo.uuid, pullRequestExternalId: String(pr.id), eventDate };
  }
  if (eventKey !== "pullrequest:created" && eventKey !== "pullrequest:updated") return { kind: "ignore", eventDate };
  if (pr.state && pr.state !== "OPEN") return { kind: "ignore", eventDate };
  return {
    kind: "upsert",
    reason: eventKey === "pullrequest:created" ? "opened" : "synchronize",
    repository: {
      externalId: repo.uuid,
      name: repo.full_name,
      defaultBranch: str(repo.mainbranch?.name),
    },
    pullRequest: {
      externalId: String(pr.id),
      number: pr.id,
      title: str(pr.title) ?? "",
      body: str(pr.description) ?? "",
      author: str(pr.author?.nickname) ?? str(pr.author?.display_name) ?? str(payload.actor?.nickname) ?? "unknown",
      headSha: str(pr.source?.commit?.hash),
      baseBranch: str(pr.destination?.branch?.name),
    },
    eventDate,
  };
}

/**
 * Azure DevOps service hook ("Web Hooks" consumer), resource version 1.0.
 * The repository id is a GUID unique in Azure DevOps; the display name is
 * "project/repository".
 */
export function mapAzureDevopsEvent(payload: any): ScmEvent {
  const eventDate = str(payload?.createdDate);
  const res = payload?.resource;
  const repo = res?.repository;
  if (!res || !repo || typeof res.pullRequestId !== "number" || !str(repo.id) || !str(repo.name)) {
    return { kind: "ignore", eventDate };
  }
  const type: string = payload.eventType ?? "";
  if (!type.startsWith("git.pullrequest.")) return { kind: "ignore", eventDate };
  if (res.status === "completed" || res.status === "abandoned") {
    return { kind: "close", repositoryExternalId: repo.id, pullRequestExternalId: String(res.pullRequestId), eventDate };
  }
  if (type !== "git.pullrequest.created" && type !== "git.pullrequest.updated") return { kind: "ignore", eventDate };
  if (res.status && res.status !== "active") return { kind: "ignore", eventDate };
  const project = str(repo.project?.name);
  return {
    kind: "upsert",
    reason: type === "git.pullrequest.created" ? "opened" : "synchronize",
    repository: {
      externalId: repo.id,
      name: project ? `${project}/${repo.name}` : repo.name,
      defaultBranch: refName(repo.defaultBranch),
    },
    pullRequest: {
      externalId: String(res.pullRequestId),
      number: res.pullRequestId,
      title: str(res.title) ?? "",
      body: str(res.description) ?? "",
      author: str(res.createdBy?.displayName) ?? str(res.createdBy?.uniqueName) ?? "unknown",
      headSha: str(res.lastMergeSourceCommit?.commitId),
      baseBranch: refName(res.targetRefName),
    },
    eventDate,
  };
}
/* eslint-enable @typescript-eslint/no-explicit-any */
