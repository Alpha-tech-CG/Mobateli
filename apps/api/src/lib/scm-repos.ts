import { prisma } from "@codegate/db";
import { repositoryAsset } from "./assets.js";
import { listBitbucketRepos, type BitbucketApi } from "./bitbucket.js";
import { listAzureRepos, shortRef, type AzureApi } from "./azure-devops.js";

/**
 * Import the repositories a Bitbucket / Azure DevOps connection can see, so
 * they appear in the repository list and the Asset Inventory before their
 * first pull request. A repository already owned by another CodeGate
 * organization is skipped, never re-assigned.
 */
async function upsertAll(
  organizationId: string,
  provider: "bitbucket" | "azure_devops",
  repos: { externalId: string; name: string; defaultBranch: string | null }[],
): Promise<{ imported: number; skipped: number }> {
  let imported = 0;
  let skipped = 0;
  for (const r of repos) {
    const where = { provider_externalId: { provider, externalId: r.externalId } };
    const owned = await prisma.repository.findUnique({ where, select: { organizationId: true } });
    if (owned && owned.organizationId !== organizationId) {
      skipped++;
      continue;
    }
    const row = await prisma.repository.upsert({
      where,
      create: { organizationId, provider, externalId: r.externalId, name: r.name, defaultBranch: r.defaultBranch ?? "main" },
      update: { name: r.name, ...(r.defaultBranch ? { defaultBranch: r.defaultBranch } : {}) },
    });
    await repositoryAsset(row);
    imported++;
  }
  return { imported, skipped };
}

export async function syncBitbucketRepositories(organizationId: string, api: BitbucketApi, workspace: string) {
  const repos = await listBitbucketRepos(api, workspace);
  return upsertAll(
    organizationId,
    "bitbucket",
    repos.map((r) => ({ externalId: r.uuid, name: r.full_name, defaultBranch: r.mainbranch?.name ?? null })),
  );
}

export async function syncAzureRepositories(organizationId: string, api: AzureApi) {
  const repos = await listAzureRepos(api);
  return upsertAll(
    organizationId,
    "azure_devops",
    repos.map((r) => ({
      externalId: r.id,
      name: r.project?.name ? `${r.project.name}/${r.name}` : r.name,
      defaultBranch: shortRef(r.defaultBranch),
    })),
  );
}
