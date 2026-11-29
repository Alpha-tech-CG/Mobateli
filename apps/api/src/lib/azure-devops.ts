import { prisma } from "@codegate/db";
import { CODEGATE_COMMENT_MARKER } from "../analysis/explainer.js";
import { decrypt } from "./crypto.js";
import { fileDiff } from "./line-diff.js";

/**
 * Azure DevOps Services REST 7.1 client for pull request analysis (extension
 * plateforme, Phase D): rebuild the PR diff, then report back as a PR status
 * (what branch policies "Require a successful status" evaluate) + one PR
 * comment thread edited in place — like GitLab's commit status and MR note.
 *
 * Minimal permissions:
 * - PAT: "Code (Read & write)" — read the changes and blobs, write the comment
 *   thread — and "Code (Status)" — post the PR status. Nothing else.
 * - Service principal (Entra app added to the Azure DevOps organization as a
 *   user with Basic access): Contributor on the repositories to analyse.
 */

const API_VERSION = "api-version=7.1";
/** Azure DevOps' Entra resource id, the audience of its access tokens. */
const AZURE_DEVOPS_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798/.default";

export type AzureCredentials =
  | { authType: "pat"; pat: string }
  | { authType: "service_principal"; tenantId: string; clientId: string; clientSecret: string };

/** Only dev.azure.com: a fixed host keeps every request off internal networks. */
export function azureOrganizationUrl(organization: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/.test(organization)) throw new Error("azure_bad_organization");
  return `https://dev.azure.com/${organization}`;
}

export interface AzureApi {
  readonly baseUrl: string;
  request<T>(path: string, init?: RequestInit): Promise<T>;
  text(path: string): Promise<string>;
}

type Fetch = typeof fetch;
const defaultFetch: Fetch = (...args) => globalThis.fetch(...args);

const entraCache = new Map<string, { token: string; expiresAt: number }>();

async function entraToken(c: Extract<AzureCredentials, { authType: "service_principal" }>, fetchImpl: Fetch): Promise<string> {
  const key = `${c.tenantId}:${c.clientId}`;
  const cached = entraCache.get(key);
  if (cached && cached.expiresAt > Date.now() + 60_000) return cached.token;
  const res = await fetchImpl(`https://login.microsoftonline.com/${encodeURIComponent(c.tenantId)}/oauth2/v2.0/token`, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: c.clientId,
      client_secret: c.clientSecret,
      scope: AZURE_DEVOPS_RESOURCE,
    }).toString(),
  });
  if (!res.ok) throw new Error(`azure_entra_${res.status}`);
  const body = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new Error("azure_entra_no_token");
  entraCache.set(key, { token: body.access_token, expiresAt: Date.now() + (body.expires_in ?? 3600) * 1000 });
  return body.access_token;
}

export function azureApi(organizationUrl: string, creds: AzureCredentials, fetchImpl: Fetch = defaultFetch): AzureApi {
  const authorization = async () =>
    creds.authType === "pat"
      ? "Basic " + Buffer.from(`:${creds.pat}`).toString("base64")
      : `Bearer ${await entraToken(creds, fetchImpl)}`;

  async function call(path: string, init: RequestInit | undefined, accept: string): Promise<Response> {
    const sep = path.includes("?") ? "&" : "?";
    const res = await fetchImpl(`${organizationUrl}${path}${sep}${API_VERSION}`, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
      headers: {
        authorization: await authorization(),
        accept,
        ...(init?.body ? { "content-type": "application/json" } : {}),
      },
    });
    // A rejected PAT can come back as 203 + an HTML sign-in page: not a success.
    if (!res.ok || res.status === 203) throw new Error(`azure_${res.status}`);
    return res;
  }

  return {
    baseUrl: organizationUrl,
    async request<T>(path: string, init?: RequestInit): Promise<T> {
      return (await (await call(path, init, "application/json")).json()) as T;
    },
    async text(path: string): Promise<string> {
      return (await call(path, undefined, "application/octet-stream")).text();
    },
  };
}

export function parseAzureCredentials(json: string): AzureCredentials {
  const c = JSON.parse(json) as AzureCredentials;
  if (c.authType !== "pat" && c.authType !== "service_principal") throw new Error("azure_bad_credentials");
  return c;
}

export async function azureForOrg(organizationId: string, encryptionKey: string): Promise<AzureApi | null> {
  const conn = await prisma.azureDevopsConnection.findUnique({
    where: { organizationId },
    select: { organizationUrl: true, credentialsEncrypted: true },
  });
  if (!conn) return null;
  return azureApi(conn.organizationUrl, parseAzureCredentials(decrypt(conn.credentialsEncrypted, encryptionKey)));
}

const repoPath = (repoId: string) => `/_apis/git/repositories/${encodeURIComponent(repoId)}`;

interface Iteration {
  id: number;
}
interface ChangeEntry {
  changeType: string;
  originalPath?: string;
  sourceServerItem?: string;
  item?: { path?: string; objectId?: string; originalObjectId?: string; isFolder?: boolean; gitObjectType?: string };
}

const MAX_FILES = 300;
const MAX_BLOB_BYTES = 1_000_000;

/**
 * Azure DevOps has no patch endpoint: take the latest iteration's changes
 * against the merge base ($compareTo=0), read both blob versions and diff them
 * here. Binary and oversized files are left out, as in a git diff.
 */
export async function fetchAzurePrDiff(api: AzureApi, repoId: string, prId: number): Promise<string> {
  const base = `${repoPath(repoId)}/pullRequests/${prId}`;
  const iterations = await api.request<{ value: Iteration[] }>(`${base}/iterations`);
  const last = iterations.value.reduce<number>((max, it) => Math.max(max, it.id), 0);
  if (!last) return "";
  const changes = await api.request<{ changeEntries: ChangeEntry[] }>(
    `${base}/iterations/${last}/changes?$top=${MAX_FILES}&$compareTo=0`,
  );

  const blob = async (objectId: string | undefined): Promise<string | null> => {
    if (!objectId) return "";
    const text = await api.text(`${repoPath(repoId)}/blobs/${encodeURIComponent(objectId)}?$format=octetstream`);
    if (text.length > MAX_BLOB_BYTES || text.includes("\u0000")) return null;
    return text;
  };

  const parts: string[] = [];
  for (const c of changes.changeEntries.slice(0, MAX_FILES)) {
    const item = c.item ?? {};
    if (item.isFolder || (item.gitObjectType && item.gitObjectType !== "blob") || !item.path) continue;
    const kinds = c.changeType.toLowerCase();
    const added = kinds.includes("add");
    const deleted = kinds.includes("delete");
    const newPath = deleted ? null : item.path.replace(/^\//, "");
    const oldPath = added ? null : (c.originalPath ?? c.sourceServerItem ?? item.path).replace(/^\//, "");
    const [oldText, newText] = await Promise.all([
      added ? Promise.resolve("") : blob(item.originalObjectId),
      deleted ? Promise.resolve("") : blob(item.objectId),
    ]);
    if (oldText === null || newText === null) continue; // binary or oversized
    if (oldText === newText && oldPath === newPath) continue;
    parts.push(fileDiff(oldPath, newPath, oldText, newText));
  }
  return parts.join("");
}

export type AzureState = "succeeded" | "failed" | "pending" | "error";

export async function setAzurePrStatus(
  api: AzureApi,
  repoId: string,
  prId: number,
  state: AzureState,
  description: string,
  targetUrl: string,
): Promise<void> {
  // Same context (genre/name) every time: the latest status replaces the
  // previous one in the PR and in branch policies.
  await api.request(`${repoPath(repoId)}/pullRequests/${prId}/statuses`, {
    method: "POST",
    body: JSON.stringify({
      state,
      description: description.slice(0, 255),
      targetUrl,
      context: { genre: "security", name: "codegate" },
    }),
  });
}

interface Thread {
  id: number;
  isDeleted?: boolean;
  comments?: { id: number; content?: string; isDeleted?: boolean }[];
}

/** Create or update CodeGate's single comment thread on the pull request. */
export async function upsertAzureComment(api: AzureApi, repoId: string, prId: number, body: string): Promise<void> {
  const base = `${repoPath(repoId)}/pullRequests/${prId}/threads`;
  const threads = await api.request<{ value: Thread[] }>(base);
  for (const t of threads.value) {
    if (t.isDeleted) continue;
    const first = t.comments?.[0];
    if (first && !first.isDeleted && (first.content ?? "").includes(CODEGATE_COMMENT_MARKER)) {
      await api.request(`${base}/${t.id}/comments/${first.id}`, { method: "PATCH", body: JSON.stringify({ content: body }) });
      return;
    }
  }
  await api.request(base, {
    method: "POST",
    body: JSON.stringify({ comments: [{ parentCommentId: 0, content: body, commentType: 1 }], status: "active" }),
  });
}

export interface AzureRepo {
  id: string;
  name: string;
  project?: { name?: string };
  defaultBranch?: string;
  isDisabled?: boolean;
}

export async function listAzureRepos(api: AzureApi): Promise<AzureRepo[]> {
  const res = await api.request<{ value: AzureRepo[] }>(`/_apis/git/repositories`);
  return res.value.filter((r) => !r.isDisabled);
}

export interface AzureOpenPr {
  pullRequestId: number;
  title: string;
  description?: string;
  createdBy?: { uniqueName?: string; displayName?: string };
  lastMergeSourceCommit?: { commitId?: string };
  targetRefName?: string;
  creationDate: string;
}

export async function listAzureOpenPrs(api: AzureApi, repoId: string): Promise<AzureOpenPr[]> {
  const res = await api.request<{ value: AzureOpenPr[] }>(
    `${repoPath(repoId)}/pullrequests?searchCriteria.status=active&$top=50`,
  );
  return res.value;
}

/** "refs/heads/main" → "main". */
export function shortRef(ref: string | undefined | null): string | null {
  if (!ref) return null;
  return ref.replace(/^refs\/heads\//, "");
}
