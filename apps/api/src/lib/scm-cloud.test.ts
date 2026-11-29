import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { CODEGATE_COMMENT_MARKER } from "../analysis/explainer.js";
import { parseUnifiedDiff } from "../analysis/diff.js";
import { isStaleEvent, verifyBasicAuth, verifyBitbucketSignature } from "./webhook-verify.js";
import { mapAzureDevopsEvent, mapBitbucketEvent } from "./scm-events.js";
import {
  bitbucketApi,
  fetchBitbucketDiff,
  setBitbucketBuildStatus,
  upsertBitbucketComment,
} from "./bitbucket.js";
import { azureApi, azureOrganizationUrl, fetchAzurePrDiff, setAzurePrStatus, upsertAzureComment } from "./azure-devops.js";
import { unifiedHunks } from "./line-diff.js";

const fixture = (name: string) =>
  JSON.parse(readFileSync(new URL(`../__tests__/fixtures/scm/${name}`, import.meta.url), "utf8"));

/** Mock HTTP client: answers by "METHOD path" prefix and records every call. */
function mockFetch(routes: Record<string, (body: string | undefined) => { status?: number; body: unknown }>) {
  const calls: { method: string; url: string; headers: Record<string, string>; body?: string }[] = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : undefined;
    calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string>, ...(body ? { body } : {}) });
    const key = Object.keys(routes)
      .filter((k) => `${method} ${url}`.startsWith(k))
      .sort((a, b) => b.length - a.length)[0];
    if (!key) return new Response("not found", { status: 404 });
    const r = routes[key]!(body);
    const payload = typeof r.body === "string" ? r.body : JSON.stringify(r.body);
    return new Response(payload, { status: r.status ?? 200 });
  }) as typeof fetch;
  return { impl, calls };
}

// ─── Webhook verification ─────────────────────────────

test("bitbucket signature: good, tampered, missing", () => {
  const body = Buffer.from('{"pullrequest":{"id":1}}');
  const sig = "sha256=" + createHmac("sha256", "s3cret").update(body).digest("hex");
  assert.equal(verifyBitbucketSignature(body, sig, "s3cret"), true);
  assert.equal(verifyBitbucketSignature(Buffer.from('{"pullrequest":{"id":2}}'), sig, "s3cret"), false);
  assert.equal(verifyBitbucketSignature(body, sig, "other"), false);
  assert.equal(verifyBitbucketSignature(body, undefined, "s3cret"), false);
  assert.equal(verifyBitbucketSignature(body, sig.replace("sha256=", ""), "s3cret"), false);
});

test("azure devops basic auth: good, wrong password, wrong user, malformed", () => {
  const hash = createHash("sha256").update("p@ss-word").digest("hex");
  const basic = (u: string, p: string) => "Basic " + Buffer.from(`${u}:${p}`).toString("base64");
  assert.equal(verifyBasicAuth(basic("codegate", "p@ss-word"), "codegate", hash), true);
  assert.equal(verifyBasicAuth(basic("codegate", "nope"), "codegate", hash), false);
  assert.equal(verifyBasicAuth(basic("admin", "p@ss-word"), "codegate", hash), false);
  assert.equal(verifyBasicAuth("Bearer abc", "codegate", hash), false);
  assert.equal(verifyBasicAuth(undefined, "codegate", hash), false);
  assert.equal(verifyBasicAuth("Basic " + Buffer.from("nocolon").toString("base64"), "codegate", hash), false);
});

test("replay window: old or future events are stale, fresh ones are not", () => {
  const now = Date.parse("2026-11-29T12:00:00Z");
  assert.equal(isStaleEvent("2026-11-29T11:59:00Z", now), false);
  assert.equal(isStaleEvent("2026-11-27T12:00:00Z", now), true);
  assert.equal(isStaleEvent("2026-11-29T13:00:00Z", now), true);
  assert.equal(isStaleEvent(undefined, now), false);
});

// ─── Payload mapping (vendors' documented samples) ────

test("bitbucket pullrequest:created sample maps to a PR upsert", () => {
  const ev = mapBitbucketEvent("pullrequest:created", fixture("bitbucket-pullrequest-created.json"));
  assert.equal(ev.kind, "upsert");
  if (ev.kind !== "upsert") return;
  assert.equal(ev.reason, "opened");
  assert.deepEqual(ev.repository, {
    externalId: "{673a6070-3421-46c9-9d48-90745f7bfe8e}",
    name: "team_name/repo_name",
    defaultBranch: null,
  });
  assert.equal(ev.pullRequest.number, 1);
  assert.equal(ev.pullRequest.externalId, "1");
  assert.equal(ev.pullRequest.author, "emmap1");
  assert.equal(ev.pullRequest.headSha, "d3c84f3c1a50");
  assert.equal(ev.pullRequest.baseBranch, "master");
  assert.equal(ev.eventDate, "2015-04-06T15:23:38.205705+00:00");
});

test("bitbucket: updated → synchronize, fulfilled/rejected → close, others ignored", () => {
  const p = fixture("bitbucket-pullrequest-created.json");
  const up = mapBitbucketEvent("pullrequest:updated", p);
  assert.equal(up.kind === "upsert" && up.reason, "synchronize");
  for (const key of ["pullrequest:fulfilled", "pullrequest:rejected"]) {
    const ev = mapBitbucketEvent(key, { ...p, pullrequest: { ...p.pullrequest, state: "MERGED" } });
    assert.deepEqual(ev.kind === "close" && [ev.repositoryExternalId, ev.pullRequestExternalId], [
      "{673a6070-3421-46c9-9d48-90745f7bfe8e}",
      "1",
    ]);
  }
  assert.equal(mapBitbucketEvent("repo:push", p).kind, "ignore");
  assert.equal(mapBitbucketEvent("pullrequest:created", {}).kind, "ignore");
});

test("azure devops git.pullrequest.created sample maps to a PR upsert", () => {
  const ev = mapAzureDevopsEvent(fixture("azure-devops-pullrequest-created.json"));
  assert.equal(ev.kind, "upsert");
  if (ev.kind !== "upsert") return;
  assert.equal(ev.reason, "opened");
  assert.deepEqual(ev.repository, {
    externalId: "4bc14d40-c903-45e2-872e-0462c7748079",
    name: "Fabrikam/Fabrikam",
    defaultBranch: "master",
  });
  assert.equal(ev.pullRequest.number, 1);
  assert.equal(ev.pullRequest.author, "Jamal Hartnett");
  assert.equal(ev.pullRequest.headSha, "53d54ac915144006c2c9e90d2c7d3880920db49c");
  assert.equal(ev.pullRequest.baseBranch, "master");
  assert.equal(ev.eventDate, "2016-09-19T13:03:27.0379153Z");
});

test("azure devops: updated → synchronize, completed/abandoned → close", () => {
  const p = fixture("azure-devops-pullrequest-created.json");
  const up = mapAzureDevopsEvent({ ...p, eventType: "git.pullrequest.updated" });
  assert.equal(up.kind === "upsert" && up.reason, "synchronize");
  for (const status of ["completed", "abandoned"]) {
    const ev = mapAzureDevopsEvent({ ...p, eventType: "git.pullrequest.updated", resource: { ...p.resource, status } });
    assert.equal(ev.kind, "close");
  }
  assert.equal(mapAzureDevopsEvent({ ...p, eventType: "git.push" }).kind, "ignore");
  assert.equal(mapAzureDevopsEvent({ eventType: "git.pullrequest.created" }).kind, "ignore");
});

// ─── Bitbucket client (mocked HTTP) ───────────────────

const BB = "https://api.bitbucket.org/2.0/repositories/team_name/repo_name";

test("bitbucket: diff fetched with the bearer token and parsed", async () => {
  const diff = "diff --git a/app.js b/app.js\n--- a/app.js\n+++ b/app.js\n@@ -1,1 +1,2 @@\n const a = 1;\n+eval(input);\n";
  const { impl, calls } = mockFetch({ [`GET ${BB}/pullrequests/1/diff`]: () => ({ body: diff }) });
  const api = bitbucketApi({ authType: "access_token", accessToken: "bb-test-token-123" }, impl);
  const got = await fetchBitbucketDiff(api, "team_name/repo_name", 1);
  assert.equal(got, diff);
  assert.equal(calls[0]!.headers.authorization, "Bearer bb-test-token-123");
  const parsed = parseUnifiedDiff(got);
  assert.deepEqual(parsed.addedLines, [{ file: "app.js", line: 2, content: "eval(input);" }]);
});

test("bitbucket: build status keyed CODEGATE, with link", async () => {
  const { impl, calls } = mockFetch({ [`POST ${BB}/commit/d3c84f3c1a50/statuses/build`]: () => ({ body: {} }) });
  const api = bitbucketApi({ authType: "access_token", accessToken: "bb-test-token-123" }, impl);
  await setBitbucketBuildStatus(api, "team_name/repo_name", "d3c84f3c1a50", "FAILED", "Bloqué", "https://app.test/pr/1");
  assert.deepEqual(JSON.parse(calls[0]!.body!), {
    key: "CODEGATE",
    name: "CodeGate",
    state: "FAILED",
    description: "Bloqué",
    url: "https://app.test/pr/1",
  });
});

test("bitbucket: one comment — created, then edited in place", async () => {
  let stored: { id: number; content: { raw: string } }[] = [{ id: 5, content: { raw: "LGTM" } }];
  const { impl, calls } = mockFetch({
    [`GET ${BB}/pullrequests/1/comments`]: () => ({ body: { values: stored } }),
    [`POST ${BB}/pullrequests/1/comments`]: (b) => {
      stored = [...stored, { id: 9, content: JSON.parse(b!).content }];
      return { status: 201, body: {} };
    },
    [`PUT ${BB}/pullrequests/1/comments/9`]: () => ({ body: {} }),
  });
  const api = bitbucketApi({ authType: "access_token", accessToken: "bb-test-token-123" }, impl);
  await upsertBitbucketComment(api, "team_name/repo_name", 1, `${CODEGATE_COMMENT_MARKER}\nv1`);
  await upsertBitbucketComment(api, "team_name/repo_name", 1, `${CODEGATE_COMMENT_MARKER}\nv2`);
  const writes = calls.filter((c) => c.method !== "GET").map((c) => `${c.method} ${c.url.slice(BB.length)}`);
  assert.deepEqual(writes, ["POST /pullrequests/1/comments", "PUT /pullrequests/1/comments/9"]);
  assert.match(calls.at(-1)!.body!, /v2/);
});

test("bitbucket oauth consumer: client credentials exchanged once, then reused", async () => {
  const { impl, calls } = mockFetch({
    "POST https://bitbucket.org/site/oauth2/access_token": () => ({ body: { access_token: "oauth-at", expires_in: 7200 } }),
    [`GET ${BB}/pullrequests/2/diff`]: () => ({ body: "" }),
  });
  const api = bitbucketApi({ authType: "oauth_consumer", consumerKey: "key-unit-1", consumerSecret: "secret-unit-1" }, impl);
  await fetchBitbucketDiff(api, "team_name/repo_name", 2);
  await fetchBitbucketDiff(api, "team_name/repo_name", 2);
  assert.equal(calls.filter((c) => c.url.includes("oauth2")).length, 1);
  assert.equal(calls[0]!.headers.authorization, "Basic " + Buffer.from("key-unit-1:secret-unit-1").toString("base64"));
  assert.equal(calls.at(-1)!.headers.authorization, "Bearer oauth-at");
});

// ─── Azure DevOps client (mocked HTTP) ────────────────

const AZ = "https://dev.azure.com/fabrikam/_apis/git/repositories/repo-1";

test("azure: only dev.azure.com organizations", () => {
  assert.equal(azureOrganizationUrl("fabrikam"), "https://dev.azure.com/fabrikam");
  assert.throws(() => azureOrganizationUrl("evil.com/x"));
  assert.throws(() => azureOrganizationUrl("../x"));
});

test("azure: PR diff rebuilt from iteration changes and blobs", async () => {
  const { impl, calls } = mockFetch({
    [`GET ${AZ}/pullRequests/7/iterations?`]: () => ({ body: { value: [{ id: 1 }, { id: 2 }] } }),
    [`GET ${AZ}/pullRequests/7/iterations/2/changes`]: () => ({
      body: {
        changeEntries: [
          { changeType: "edit", item: { path: "/src/app.js", objectId: "new1", originalObjectId: "old1", gitObjectType: "blob" } },
          { changeType: "add", item: { path: "/.env", objectId: "new2", gitObjectType: "blob" } },
          { changeType: "delete", item: { path: "/old.txt", originalObjectId: "old3", gitObjectType: "blob" } },
          { changeType: "edit", item: { path: "/src", isFolder: true } },
          { changeType: "add", item: { path: "/logo.png", objectId: "bin", gitObjectType: "blob" } },
        ],
      },
    }),
    [`GET ${AZ}/blobs/old1`]: () => ({ body: "a\nb\nc\n" }),
    [`GET ${AZ}/blobs/new1`]: () => ({ body: "a\nb\nexec(req.query.cmd)\nc\n" }),
    [`GET ${AZ}/blobs/new2`]: () => ({ body: "AWS_SECRET_ACCESS_KEY=abc\n" }),
    [`GET ${AZ}/blobs/old3`]: () => ({ body: "gone\n" }),
    [`GET ${AZ}/blobs/bin`]: () => ({ body: "PNG\u0000\u0001" }),
  });
  const api = azureApi("https://dev.azure.com/fabrikam", { authType: "pat", pat: "azure-test-pat-0123456789" }, impl);
  const diff = await fetchAzurePrDiff(api, "repo-1", 7);
  assert.equal(calls[0]!.headers.authorization, "Basic " + Buffer.from(":azure-test-pat-0123456789").toString("base64"));
  assert.ok(calls.every((c) => c.url.includes("api-version=7.1")));
  assert.ok(calls.some((c) => c.url.includes("$compareTo=0")), "diff against the merge base");
  const parsed = parseUnifiedDiff(diff);
  assert.deepEqual(parsed.files, ["src/app.js", ".env"]);
  assert.deepEqual(parsed.addedLines, [
    { file: "src/app.js", line: 3, content: "exec(req.query.cmd)" },
    { file: ".env", line: 1, content: "AWS_SECRET_ACCESS_KEY=abc" },
  ]);
  assert.match(diff, /\+\+\+ \/dev\/null/); // the deletion is present, with no new side
  assert.doesNotMatch(diff, /logo\.png/); // binary left out
});

test("azure: rejected PAT answered with 203 + HTML is a failure", async () => {
  const { impl } = mockFetch({ "GET https://dev.azure.com/fabrikam/_apis/projects": () => ({ status: 203, body: "<html>" }) });
  const api = azureApi("https://dev.azure.com/fabrikam", { authType: "pat", pat: "azure-test-pat-0123456789" }, impl);
  await assert.rejects(api.request("/_apis/projects?$top=1"), /azure_203/);
});

test("azure: PR status with a stable context", async () => {
  const { impl, calls } = mockFetch({ [`POST ${AZ}/pullRequests/7/statuses`]: () => ({ body: {} }) });
  const api = azureApi("https://dev.azure.com/fabrikam", { authType: "pat", pat: "azure-test-pat-0123456789" }, impl);
  await setAzurePrStatus(api, "repo-1", 7, "succeeded", "Aucun risque bloquant", "https://app.test/pr/7");
  assert.deepEqual(JSON.parse(calls[0]!.body!), {
    state: "succeeded",
    description: "Aucun risque bloquant",
    targetUrl: "https://app.test/pr/7",
    context: { genre: "security", name: "codegate" },
  });
});

test("azure: one comment thread — created, then its comment edited", async () => {
  let threads: { id: number; comments: { id: number; content: string }[] }[] = [
    { id: 1, comments: [{ id: 1, content: "Please rename" }] },
  ];
  const { impl, calls } = mockFetch({
    [`GET ${AZ}/pullRequests/7/threads`]: () => ({ body: { value: threads } }),
    [`POST ${AZ}/pullRequests/7/threads`]: (b) => {
      threads = [...threads, { id: 4, comments: [{ id: 1, content: JSON.parse(b!).comments[0].content }] }];
      return { body: {} };
    },
    [`PATCH ${AZ}/pullRequests/7/threads/4/comments/1`]: () => ({ body: {} }),
  });
  const api = azureApi("https://dev.azure.com/fabrikam", { authType: "pat", pat: "azure-test-pat-0123456789" }, impl);
  await upsertAzureComment(api, "repo-1", 7, `${CODEGATE_COMMENT_MARKER}\nv1`);
  await upsertAzureComment(api, "repo-1", 7, `${CODEGATE_COMMENT_MARKER}\nv2`);
  const writes = calls.filter((c) => c.method !== "GET").map((c) => `${c.method} ${c.url.slice(AZ.length).split("?")[0]}`);
  assert.deepEqual(writes, ["POST /pullRequests/7/threads", "PATCH /pullRequests/7/threads/4/comments/1"]);
});

test("azure service principal: Entra token for the Azure DevOps resource", async () => {
  const { impl, calls } = mockFetch({
    "POST https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token": () => ({
      body: { access_token: "entra-at", expires_in: 3600 },
    }),
    "GET https://dev.azure.com/fabrikam/_apis/projects": () => ({ body: { value: [] } }),
  });
  const api = azureApi(
    "https://dev.azure.com/fabrikam",
    {
      authType: "service_principal",
      tenantId: "11111111-1111-1111-1111-111111111111",
      clientId: "22222222-2222-2222-2222-222222222222",
      clientSecret: "sp-secret-unit",
    },
    impl,
  );
  await api.request("/_apis/projects?$top=1");
  assert.match(calls[0]!.body!, /scope=499b84ac-1321-427f-aa17-267ca6975798%2F\.default/);
  assert.equal(calls[1]!.headers.authorization, "Bearer entra-at");
});

// ─── Line diff ────────────────────────────────────────

test("line diff: hunks carry correct line numbers and context", () => {
  const old = Array.from({ length: 20 }, (_, i) => `l${i + 1}`).join("\n") + "\n";
  const next = old.replace("l5\n", "l5\nNEW\n").replace("l18\n", "");
  const parsed = parseUnifiedDiff("+++ b/f\n" + unifiedHunks(old, next));
  assert.deepEqual(parsed.addedLines, [{ file: "f", line: 6, content: "NEW" }]);
  assert.equal(unifiedHunks(old, old), "");
  assert.match(unifiedHunks("", "x\n"), /^@@ -0,0 \+1,1 @@\n\+x\n$/);
});
