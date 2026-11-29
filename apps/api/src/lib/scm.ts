import type { AppConfig } from "../config.js";
import { fetchMrDiff, gitlabForOrg, setCommitStatus, upsertMrNote } from "./gitlab.js";
import {
  bitbucketForOrg,
  fetchBitbucketDiff,
  setBitbucketBuildStatus,
  upsertBitbucketComment,
} from "./bitbucket.js";
import { azureForOrg, fetchAzurePrDiff, setAzurePrStatus, upsertAzureComment } from "./azure-devops.js";

/**
 * Token-based SCMs (GitLab, Bitbucket Cloud, Azure DevOps) seen from the
 * analysis worker: read the PR diff, then post one status and one comment.
 * GitHub stays on its App-installation path (check runs). Each verdict maps
 * to the provider's own vocabulary, but the meaning is identical everywhere:
 * "success" lets the merge through, "failed" blocks it where a branch rule
 * requires the status.
 */
export type ScmVerdict = "success" | "failed";

export interface ScmClient {
  provider: "gitlab" | "bitbucket" | "azure_devops";
  fetchDiff(): Promise<string>;
  setStatus(verdict: ScmVerdict, description: string): Promise<void>;
  upsertComment(body: string): Promise<void>;
}

interface RepoRef {
  provider: string;
  organizationId: string;
  externalId: string;
  name: string;
}

interface PrRef {
  id: string;
  number: number;
  headSha: string | null;
}

/** Client for the PR's repository, or null when its SCM is not connected. */
export async function scmClientFor(config: AppConfig, repo: RepoRef, pr: PrRef): Promise<ScmClient | null> {
  // Where the status links to: the PR's page in CodeGate (Bitbucket requires a URL).
  const detailsUrl = `${config.WEB_ORIGIN.replace(/\/+$/, "")}/pull-requests/${pr.id}`;
  const needSha = () => {
    if (!pr.headSha) throw new Error("head_sha_unknown");
    return pr.headSha;
  };

  switch (repo.provider) {
    case "gitlab": {
      const api = await gitlabForOrg(repo.organizationId, config.ENCRYPTION_KEY);
      if (!api) return null;
      return {
        provider: "gitlab",
        fetchDiff: () => fetchMrDiff(api, repo.externalId, pr.number),
        setStatus: (v, d) => setCommitStatus(api, repo.externalId, needSha(), v === "success" ? "success" : "failed", d),
        upsertComment: (body) => upsertMrNote(api, repo.externalId, pr.number, body),
      };
    }
    case "bitbucket": {
      const api = await bitbucketForOrg(repo.organizationId, config.ENCRYPTION_KEY);
      if (!api) return null;
      return {
        provider: "bitbucket",
        // API paths use workspace/slug (repo.name); the uuid is the stable identity.
        fetchDiff: () => fetchBitbucketDiff(api, repo.name, pr.number),
        setStatus: (v, d) =>
          setBitbucketBuildStatus(api, repo.name, needSha(), v === "success" ? "SUCCESSFUL" : "FAILED", d, detailsUrl),
        upsertComment: (body) => upsertBitbucketComment(api, repo.name, pr.number, body),
      };
    }
    case "azure_devops": {
      const api = await azureForOrg(repo.organizationId, config.ENCRYPTION_KEY);
      if (!api) return null;
      return {
        provider: "azure_devops",
        fetchDiff: () => fetchAzurePrDiff(api, repo.externalId, pr.number),
        setStatus: (v, d) =>
          setAzurePrStatus(api, repo.externalId, pr.number, v === "success" ? "succeeded" : "failed", d, detailsUrl),
        upsertComment: (body) => upsertAzureComment(api, repo.externalId, pr.number, body),
      };
    }
    default:
      return null;
  }
}
