import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { fixBranchName } from "../analysis/remediation.js";
import {
  isManifestFor,
  lockfileHints,
  MAX_MANIFESTS,
  normalizeEcosystem,
  planManifestEdits,
  sortManifestPaths,
  type Ecosystem,
  type ManifestEdit,
} from "../analysis/manifest-edit.js";
import { recordAudit } from "./audit.js";
import { getInstallationOctokit } from "./github.js";

/**
 * Remediation pull request for a vulnerable dependency (phase D): npm, PyPI
 * (requirements*.txt, pyproject.toml PEP 621 / Poetry), Maven (pom.xml) and
 * Go (go.mod), in any manifest of the repository (monorepos, workspaces). A
 * user asks, a second decision (owner / admin / security manager,
 * Approbations) allows it, then CodeGate opens a DRAFT pull request that
 * raises the version in every manifest that declares the dependency — one PR
 * per vulnerability. It never merges, never pushes to the default branch and
 * never touches lockfiles: regenerating them means running the package
 * manager (code from the registry), which is the team's tooling's job.
 *
 * Needs the GitHub App permission « Contents: write », which CodeGate does not
 * request by default (least privilege): without it GitHub answers 403 and the
 * request ends with `github_permission_missing`.
 */

export class FixPrError extends Error {}

const ACTIVE = ["open", "in_progress"];

export interface FixPlan {
  vulnerabilityId: string;
  repositoryId: string;
  repository: string;
  installationId: number;
  defaultBranch: string;
  ecosystem: Ecosystem;
  name: string;
  current: string;
  fixedVersion: string;
  branch: string;
}

/** Can CodeGate propose a fix PR for this vulnerability? Throws the reason. */
export async function planFixPr(organizationId: string, vulnerabilityId: string): Promise<FixPlan> {
  const v = await prisma.vulnerability.findFirst({
    where: { id: vulnerabilityId, organizationId },
    include: { asset: { select: { repositoryId: true } } },
  });
  if (!v) throw new FixPrError("not_found");
  if (!ACTIVE.includes(v.status)) throw new FixPrError("not_active");
  if (v.fixPrUrl) throw new FixPrError("fix_pr_exists");
  const ref = v.sourceRef as { ecosystem?: string; name?: string; version?: string; fixedVersion?: string | null };
  if (v.category !== "dependency" || v.ruleId !== "DEPENDENCY_VULNERABLE") throw new FixPrError("not_a_vulnerable_dependency");
  const ecosystem = normalizeEcosystem(ref.ecosystem);
  if (!ecosystem || !ref.name) throw new FixPrError("ecosystem_not_supported");
  if (!ref.fixedVersion) throw new FixPrError("no_fixed_version");
  const repo = v.asset.repositoryId ? await prisma.repository.findUnique({ where: { id: v.asset.repositoryId } }) : null;
  if (!repo || repo.provider !== "github" || repo.installationId == null) throw new FixPrError("github_repository_required");
  return {
    vulnerabilityId: v.id,
    repositoryId: repo.id,
    repository: repo.name,
    installationId: Number(repo.installationId),
    defaultBranch: repo.defaultBranch,
    ecosystem,
    name: ref.name,
    current: ref.version ?? "?",
    fixedVersion: ref.fixedVersion,
    branch: fixBranchName(ref.name, ref.fixedVersion),
  };
}

const status = (e: unknown) => (typeof e === "object" && e !== null && "status" in e ? Number((e as { status: unknown }).status) : 0);

/** The slice of Octokit this module uses: injectable so tests mock GitHub. */
export interface GithubRequester {
  request(route: string, params: Record<string, unknown>): Promise<{ data: unknown }>;
}

export type FixPrOutcome = { code: "fix_pr_opened"; url: string; edits: ManifestEdit[] } | { code: string };

const ECOSYSTEM_LABEL: Record<Ecosystem, string> = { npm: "npm", PyPI: "PyPI", Maven: "Maven", Go: "Go" };

const REFUSAL_LABEL: Record<string, string> = {
  unsupported_range: "plage de version non modifiable automatiquement",
  version_from_parent: "version héritée d'un POM parent",
  version_managed_elsewhere: "version gérée ailleurs (POM parent ou BOM)",
  hashes_pinned: "versions épinglées par empreinte (--hash) : à régénérer avec l'outil de résolution",
  major_version_change: "le correctif est dans une autre version majeure (autre chemin de module)",
  replaced_module: "module remplacé par une directive replace",
  invalid_manifest: "manifeste illisible",
};

/** French PR body: what changed where, and what the team still has to do. */
export function fixPrBody(plan: Pick<FixPlan, "name" | "ecosystem" | "fixedVersion">, edits: ManifestEdit[], skipped: { path: string; reason: string }[], locks: string[]): string {
  const out = [
    `CodeGate propose de passer **${plan.name}** (${ECOSYSTEM_LABEL[plan.ecosystem]}) à \`${plan.fixedVersion}\`, la plus petite version qui corrige les avis connus.`,
    "",
    "Fichiers modifiés (seule la version change) :",
    ...edits.map((e) => `- \`${e.path}\` (${e.section}) : \`${e.from}\` → \`${e.to}\``),
  ];
  const notes = [...new Set(edits.flatMap((e) => e.notes))];
  if (notes.length) out.push("", ...notes.map((n) => `> ${n}`));
  if (skipped.length) {
    out.push("", "Déclarations non modifiées, à corriger à la main :", ...skipped.map((s) => `- \`${s.path}\` : ${REFUSAL_LABEL[s.reason] ?? s.reason}`));
  }
  out.push("", "À faire avant de fusionner :");
  if (locks.length) out.push(`- régénérer les fichiers de verrouillage et les committer sur cette branche — ${locks.join(" ; ")} ;`);
  else if (plan.ecosystem === "Maven") out.push("- pas de fichier de verrouillage Maven : vérifiez l'arbre résolu (`mvn dependency:tree`) ;");
  else out.push("- régénérer le fichier de verrouillage s'il y en a un, et le committer sur cette branche ;");
  out.push(
    "- lancer les tests : une montée de version peut changer un comportement.",
    "",
    "_CodeGate ne régénère pas les fichiers de verrouillage : cela exécute le gestionnaire de paquets. Pull request en brouillon ouverte par CodeGate après approbation humaine ; CodeGate l'analyse comme toute autre PR._",
  );
  return out.join("\n");
}

/**
 * Find the manifests, edit them, open the draft PR. Pure of the database so it
 * can run against a mocked GitHub. Reads everything at one commit (the head of
 * the default branch) so the edits and the branch agree.
 */
export async function executeFixPlan(gh: GithubRequester, plan: FixPlan): Promise<FixPrOutcome> {
  const [owner, repo] = plan.repository.split("/") as [string, string];
  try {
    const head = (await gh.request("GET /repos/{owner}/{repo}/git/ref/{ref}", { owner, repo, ref: `heads/${plan.defaultBranch}` })).data as { object: { sha: string } };
    const sha = head.object.sha;
    const tree = (await gh.request("GET /repos/{owner}/{repo}/git/trees/{tree_sha}", { owner, repo, tree_sha: sha, recursive: "1" })).data as {
      tree?: { path?: string; type?: string }[];
    };
    const allPaths = (tree.tree ?? []).filter((e) => e.type === "blob" && e.path).map((e) => e.path!);
    const candidates = sortManifestPaths(allPaths.filter((p) => isManifestFor(plan.ecosystem, p))).slice(0, MAX_MANIFESTS);
    if (!candidates.length) return { code: "manifest_not_found" };

    const files: { path: string; text: string; sha: string }[] = [];
    for (const path of candidates) {
      const data = (await gh.request("GET /repos/{owner}/{repo}/contents/{path}", { owner, repo, path, ref: sha })).data as { content?: string; sha?: string; encoding?: string };
      if (!data.content || !data.sha) continue;
      files.push({ path, sha: data.sha, text: Buffer.from(data.content, (data.encoding as BufferEncoding) ?? "base64").toString("utf8") });
    }
    const result = planManifestEdits(plan.ecosystem, files, plan.name, plan.fixedVersion);
    if (!result.ok) return { code: result.reason };

    try {
      await gh.request("POST /repos/{owner}/{repo}/git/refs", { owner, repo, ref: `refs/heads/${plan.branch}`, sha });
    } catch (e) {
      if (status(e) === 422) return { code: "branch_exists" };
      throw e;
    }
    const blobSha = new Map(files.map((f) => [f.path, f.sha]));
    for (const edit of result.edits) {
      await gh.request("PUT /repos/{owner}/{repo}/contents/{path}", {
        owner,
        repo,
        path: edit.path,
        branch: plan.branch,
        sha: blobSha.get(edit.path),
        message: `fix(deps): ${plan.name} ${edit.from} → ${edit.to}${result.edits.length > 1 ? ` (${edit.path})` : ""}`,
        content: Buffer.from(edit.text, "utf8").toString("base64"),
      });
    }
    const first = result.edits[0]!;
    const pr = (await gh.request("POST /repos/{owner}/{repo}/pulls", {
      owner,
      repo,
      head: plan.branch,
      base: plan.defaultBranch,
      draft: true,
      title: `fix(deps): ${plan.name} ${first.from} → ${first.to} (correctif de sécurité)`,
      body: fixPrBody(plan, result.edits, result.skipped, lockfileHints(plan.ecosystem, result.edits.map((e) => e.path), allPaths)),
    })).data as { html_url: string };
    return { code: "fix_pr_opened", url: pr.html_url, edits: result.edits };
  } catch (e) {
    const code = status(e);
    return { code: code === 403 ? "github_permission_missing" : code === 404 ? "repository_not_found" : "github_error" };
  }
}

/** Open the draft PR (after approval). Returns the outcome code. */
export async function openFixPr(config: AppConfig, organizationId: string, vulnerabilityId: string, decidedById: string): Promise<string> {
  let plan: FixPlan;
  try {
    plan = await planFixPr(organizationId, vulnerabilityId);
  } catch (e) {
    return e instanceof FixPrError ? e.message : "plan_failed";
  }
  let outcome: FixPrOutcome;
  try {
    const octokit = await getInstallationOctokit(config, plan.installationId);
    outcome = await executeFixPlan(octokit as unknown as GithubRequester, plan);
  } catch (e) {
    const code = status(e);
    return code === 403 ? "github_permission_missing" : code === 404 ? "repository_not_found" : "github_error";
  }
  if (!("url" in outcome)) return outcome.code;
  const url = outcome.url;

  await prisma.vulnerability.updateMany({
    where: { id: plan.vulnerabilityId, organizationId },
    data: { fixPrUrl: url },
  });
  await prisma.vulnerability.updateMany({ where: { id: plan.vulnerabilityId, organizationId, status: "open" }, data: { status: "in_progress" } });
  await recordAudit({
    organizationId,
    actorType: "user",
    actorId: decidedById,
    action: "vulnerability.fix_pr_opened",
    resourceType: "vulnerability",
    resourceId: plan.vulnerabilityId,
    metadata: { repository: plan.repository, ecosystem: plan.ecosystem, package: plan.name, to: plan.fixedVersion, manifests: outcome.edits.map((e) => e.path), url },
  });
  return "fix_pr_opened";
}
