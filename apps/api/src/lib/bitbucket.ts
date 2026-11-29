import { prisma } from "@codegate/db";
import { CODEGATE_COMMENT_MARKER } from "../analysis/explainer.js";
import { decrypt } from "./crypto.js";

/**
 * Bitbucket Cloud REST 2.0 client for pull request analysis (extension
 * plateforme, Phase D): read the PR diff, then report back as a commit build
 * status + one PR comment that is edited in place — the Bitbucket equivalent
 * of GitLab's commit status and MR note.
 *
 * Minimal permissions:
 * - workspace access token: `repository` (read the diff) and
 *   `pullrequest:write` (post / edit the comment). Build statuses are written
 *   with the `repository` scope per Bitbucket's API reference; if a workspace
 *   refuses it, `repository:write` is the next scope to grant.
 * - OAuth consumer (client credentials): the same permissions, "Repositories:
 *   Read" and "Pull requests: Write".
 */

/** Fixed host: no user-supplied URL is ever fetched (no SSRF surface). */
export const BITBUCKET_API = "https://api.bitbucket.org/2.0";
const BITBUCKET_TOKEN_URL = "https://bitbucket.org/site/oauth2/access_token";

export type BitbucketCredentials =
  | { authType: "access_token"; accessToken: string }
  | { authType: "oauth_consumer"; consumerKey: string; consumerSecret: string };

export interface BitbucketApi {
  request<T>(path: string, init?: RequestInit): Promise<T>;
  text(path: string): Promise<string>;
}

type Fetch = typeof fetch;
// Resolved at call time so tests can stub globalThis.fetch.
const defaultFetch: Fetch = (...args) => globalThis.fetch(...args);

// OAuth access tokens last two hours; reuse them instead of one exchange per call.
const oauthCache = new Map<string, { token: string; expiresAt: number }>();

async function oauthToken(key: string, secret: string, fetchImpl: Fetch): Promise<string> {
  const cached = oauthCache.get(key);
  if (cached && cached.expiresAt > Date.now() + 60_000) return cached.token;
  const res = await fetchImpl(BITBUCKET_TOKEN_URL, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: {
      authorization: "Basic " + Buffer.from(`${key}:${secret}`).toString("base64"),
      "content-type": "application/x-www-form-urlencoded",
    },
    body: "grant_type=client_credentials",
  });
  if (!res.ok) throw new Error(`bitbucket_oauth_${res.status}`);
  const body = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new Error("bitbucket_oauth_no_token");
  oauthCache.set(key, { token: body.access_token, expiresAt: Date.now() + (body.expires_in ?? 3600) * 1000 });
  return body.access_token;
}

export function bitbucketApi(creds: BitbucketCredentials, fetchImpl: Fetch = defaultFetch): BitbucketApi {
  const bearer = () =>
    creds.authType === "access_token"
      ? Promise.resolve(creds.accessToken)
      : oauthToken(creds.consumerKey, creds.consumerSecret, fetchImpl);

  async function call(path: string, init: RequestInit | undefined, accept: string): Promise<Response> {
    const res = await fetchImpl(BITBUCKET_API + path, {
      ...init,
      // The PR diff endpoint answers with a redirect to /diff/{spec} on the
      // same host; following it is safe because the host is fixed.
      redirect: "follow",
      signal: AbortSignal.timeout(20_000),
      headers: {
        authorization: `Bearer ${await bearer()}`,
        accept,
        ...(init?.body ? { "content-type": "application/json" } : {}),
      },
    });
    if (!res.ok) throw new Error(`bitbucket_${res.status}`);
    return res;
  }

  return {
    async request<T>(path: string, init?: RequestInit): Promise<T> {
      const res = await call(path, init, "application/json");
      return (await res.json()) as T;
    },
    async text(path: string): Promise<string> {
      return (await call(path, undefined, "text/plain")).text();
    },
  };
}

export function parseBitbucketCredentials(json: string): BitbucketCredentials {
  const c = JSON.parse(json) as BitbucketCredentials;
  if (c.authType !== "access_token" && c.authType !== "oauth_consumer") throw new Error("bitbucket_bad_credentials");
  return c;
}

/** API client for an organization's Bitbucket connection, or null. */
export async function bitbucketForOrg(organizationId: string, encryptionKey: string): Promise<BitbucketApi | null> {
  const conn = await prisma.bitbucketConnection.findUnique({
    where: { organizationId },
    select: { credentialsEncrypted: true },
  });
  if (!conn) return null;
  return bitbucketApi(parseBitbucketCredentials(decrypt(conn.credentialsEncrypted, encryptionKey)));
}

/** "workspace/repo_slug" → URL path segment, each part encoded. */
export function bitbucketRepoPath(fullName: string): string {
  const [workspace, slug] = fullName.split("/");
  if (!workspace || !slug) throw new Error("bitbucket_bad_repository_name");
  return `/repositories/${encodeURIComponent(workspace)}/${encodeURIComponent(slug)}`;
}

/** Bitbucket already serves a git-style unified diff (with file headers). */
export async function fetchBitbucketDiff(api: BitbucketApi, fullName: string, prId: number): Promise<string> {
  return api.text(`${bitbucketRepoPath(fullName)}/pullrequests/${prId}/diff`);
}

export type BitbucketState = "SUCCESSFUL" | "FAILED" | "INPROGRESS" | "STOPPED";

export async function setBitbucketBuildStatus(
  api: BitbucketApi,
  fullName: string,
  sha: string,
  state: BitbucketState,
  description: string,
  url: string,
): Promise<void> {
  // A stable `key` makes Bitbucket replace CodeGate's previous status on this
  // commit instead of stacking a new one per analysis.
  await api.request(`${bitbucketRepoPath(fullName)}/commit/${encodeURIComponent(sha)}/statuses/build`, {
    method: "POST",
    body: JSON.stringify({ key: "CODEGATE", name: "CodeGate", state, description: description.slice(0, 255), url }),
  });
}

interface BitbucketComment {
  id: number;
  content?: { raw?: string };
  deleted?: boolean;
}

/** Create or update CodeGate's single comment on the pull request. */
export async function upsertBitbucketComment(api: BitbucketApi, fullName: string, prId: number, body: string): Promise<void> {
  const base = `${bitbucketRepoPath(fullName)}/pullrequests/${prId}/comments`;
  let mine: BitbucketComment | undefined;
  let next: string | undefined = `${base}?pagelen=100`;
  for (let page = 0; next && page < 10 && !mine; page++) {
    const res: { values: BitbucketComment[]; next?: string } = await api.request(next);
    mine = res.values.find((c) => !c.deleted && (c.content?.raw ?? "").includes(CODEGATE_COMMENT_MARKER));
    // `next` is an absolute URL on the API host; keep only its path.
    next = res.next?.startsWith(BITBUCKET_API) ? res.next.slice(BITBUCKET_API.length) : undefined;
  }
  const payload = JSON.stringify({ content: { raw: body } });
  if (mine) {
    await api.request(`${base}/${mine.id}`, { method: "PUT", body: payload });
  } else {
    await api.request(base, { method: "POST", body: payload });
  }
}

export interface BitbucketRepo {
  uuid: string;
  full_name: string;
  mainbranch?: { name?: string } | null;
}

/** Repositories of the workspace (capped: 500), for the repository list. */
export async function listBitbucketRepos(api: BitbucketApi, workspace: string): Promise<BitbucketRepo[]> {
  const out: BitbucketRepo[] = [];
  let next: string | undefined = `/repositories/${encodeURIComponent(workspace)}?pagelen=100`;
  for (let page = 0; next && page < 5; page++) {
    const res: { values: BitbucketRepo[]; next?: string } = await api.request(next);
    out.push(...res.values);
    next = res.next?.startsWith(BITBUCKET_API) ? res.next.slice(BITBUCKET_API.length) : undefined;
  }
  return out;
}

export interface BitbucketOpenPr {
  id: number;
  title: string;
  description?: string;
  author?: { nickname?: string; display_name?: string };
  source?: { commit?: { hash?: string } };
  destination?: { branch?: { name?: string } };
  links?: { html?: { href?: string } };
  updated_on: string;
}

export async function listBitbucketOpenPrs(api: BitbucketApi, fullName: string): Promise<BitbucketOpenPr[]> {
  const res = await api.request<{ values: BitbucketOpenPr[] }>(
    `${bitbucketRepoPath(fullName)}/pullrequests?state=OPEN&pagelen=50&sort=-updated_on`,
  );
  return res.values;
}
