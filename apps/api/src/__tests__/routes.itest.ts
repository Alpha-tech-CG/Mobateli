/**
 * End-to-end integration tests. Boots the real Fastify app and drives it with
 * app.inject() (no network) against a dedicated test database.
 *
 * Prereq: `node scripts/setup-test-db.mjs` (recreates codegate_test), Postgres
 * and Redis running. Run with `pnpm --filter @codegate/api test:integration`.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";

// Env must be set before the app/db modules load their config.
process.env.NODE_ENV = "test";
process.env.DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  "postgresql://codegate:codegate@127.0.0.1:5434/codegate_test";
process.env.REDIS_URL = process.env.REDIS_URL ?? "redis://127.0.0.1:6380";
process.env.JWT_SECRET = "integration_test_jwt_secret_0123456789abcd";
process.env.ENCRYPTION_KEY = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64");
process.env.GITHUB_WEBHOOK_SECRET = "it_gh_secret";
process.env.VERCEL_WEBHOOK_SECRET = "it_vercel_secret";
// The suite drives admin routes with a fresh owner; MFA enforcement is unit-tested.
process.env.MFA_REQUIRED_FOR_ADMINS = "false";
process.env.CRON_SECRET = "it_cron_secret_0123456789abcdef";
// The whole suite runs from 127.0.0.1 in a few seconds on CI.
process.env.RATE_LIMIT_PER_MINUTE = "100000";
process.env.GITHUB_APP_SLUG = "codegate-it";
process.env.GITHUB_CLIENT_ID = "Iv1.it_client";
process.env.GITHUB_CLIENT_SECRET = "it_client_secret";
process.env.WEB_ORIGIN = "http://localhost:3000";

const { buildApp } = await import("../app.js");
const { loadConfig } = await import("../config.js");
const { prisma, startDbKeepAlive } = await import("@codegate/db");
const { getRedis } = await import("../lib/redis.js");

type App = Awaited<ReturnType<typeof buildApp>>;
let app: App;
let token = "";
let repoId = "";

const auth = () => ({ authorization: `Bearer ${token}` });
const ghSig = (body: string) =>
  "sha256=" + createHmac("sha256", process.env.GITHUB_WEBHOOK_SECRET!).update(body).digest("hex");
const vercelSig = (body: string) =>
  createHmac("sha1", process.env.VERCEL_WEBHOOK_SECRET!).update(body).digest("hex");

let stopKeepAlive: (() => void) | undefined;

before(async () => {
  app = await buildApp(loadConfig());
  await app.ready();
  // Keep the DB connection warm so the suite doesn't thrash on reconnects.
  stopKeepAlive = startDbKeepAlive(10_000);
  // Fresh state (idempotent across reruns).
  await prisma.$executeRawUnsafe(
    `TRUNCATE TABLE organizations RESTART IDENTITY CASCADE;`,
  );
  await prisma.$executeRawUnsafe(`TRUNCATE TABLE auth_throttles, webhook_deliveries;`);
});

after(async () => {
  stopKeepAlive?.();
  await app.close();
  getRedis(process.env.REDIS_URL!).disconnect();
  // An open Prisma pool can keep the runner alive after the last test.
  await prisma.$disconnect();
});

test("signup bootstraps org + owner and returns a token", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: {
      email: "owner@acme.test",
      password: "supersecret-password",
      name: "Owner",
      organizationName: "Acme",
      acceptTerms: true,
    },
  });
  assert.equal(res.statusCode, 201);
  token = res.json().token;
  assert.ok(token.length > 20);
});

test("protected route needs auth", async () => {
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/organization" })).statusCode, 401);
  const ok = await app.inject({ method: "GET", url: "/api/v1/organization", headers: auth() });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.json().name, "Acme");
});

test("login enforces credentials", async () => {
  const bad = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "owner@acme.test", password: "wrong" },
  });
  assert.equal(bad.statusCode, 401);
  const good = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "owner@acme.test", password: "supersecret-password" },
  });
  assert.equal(good.statusCode, 200);
});

test("validation errors are 400 with field info", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { email: "x@y.test", password: "short", name: "X", organizationName: "Y", acceptTerms: true },
  });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, "validation_error");
});

test("policies: create + list (RBAC owner allowed)", async () => {
  const create = await app.inject({
    method: "POST",
    url: "/api/v1/policies",
    headers: auth(),
    payload: { rule: "Bloquer les secrets", action: "block", severityThreshold: "high" },
  });
  assert.equal(create.statusCode, 201);
  const list = await app.inject({ method: "GET", url: "/api/v1/policies", headers: auth() });
  assert.equal(list.json().policies.length, 1);
});

test("linear integration: connect, status hides the key", async () => {
  const con = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/linear",
    headers: auth(),
    payload: { apiKey: ["lin_api", "secret_key_value"].join("_"), teamId: "TEAM-X" },
  });
  assert.equal(con.statusCode, 201);
  const status = await app.inject({
    method: "GET",
    url: "/api/v1/integrations/linear",
    headers: auth(),
  });
  const body = status.json();
  assert.equal(body.connected, true);
  assert.equal(body.teamId, "TEAM-X");
  assert.ok(!("apiKey" in body));
});

test("github webhook: bad signature 401, signed PR 202 and persisted", async () => {
  const org = await prisma.organization.findFirstOrThrow();
  await prisma.githubInstallation.create({
    data: { organizationId: org.id, installationId: 999n, accountLogin: "acme" },
  });

  const payload = JSON.stringify({
    action: "opened",
    installation: { id: 999 },
    repository: { id: 555, full_name: "acme/app", default_branch: "main" },
    pull_request: {
      id: 5001,
      number: 3,
      title: "Add feature via Copilot",
      user: { login: "copilot[bot]" },
      body: "Generated with Copilot",
      head: { sha: "deadbeef" },
    },
  });

  const bad = await app.inject({
    method: "POST",
    url: "/webhooks/github",
    headers: { "content-type": "application/json", "x-github-event": "pull_request", "x-github-delivery": "d1", "x-hub-signature-256": "sha256=bad" },
    payload,
  });
  assert.equal(bad.statusCode, 401);

  const ok = await app.inject({
    method: "POST",
    url: "/webhooks/github",
    headers: { "content-type": "application/json", "x-github-event": "pull_request", "x-github-delivery": randomUUID(), "x-hub-signature-256": ghSig(payload) },
    payload,
  });
  assert.equal(ok.statusCode, 202);

  const prs = await app.inject({ method: "GET", url: "/api/v1/pull-requests", headers: auth() });
  const list = prs.json().pullRequests;
  assert.equal(list.length, 1);
  assert.equal(list[0].repository, "acme/app");
  assert.equal(list[0].aiGenerated, true);

  const repos = await app.inject({ method: "GET", url: "/api/v1/repositories", headers: auth() });
  repoId = repos.json().repositories[0].id;
  assert.ok(repoId);
});

test("finding feedback: mark false positive, propagate by fingerprint, metrics, clear", async () => {
  const mkPr = (n: number) =>
    prisma.pullRequest.create({
      data: { repositoryId: repoId, externalId: `fb-${n}`, number: 900 + n, title: "t", author: "a" },
    });
  const [pr1, pr2] = [await mkPr(1), await mkPr(2)];
  const base = { type: "sast" as const, severity: "medium" as const, title: "Hash", description: "d", ruleId: "WEAK_HASH" };
  const f1 = await prisma.finding.create({ data: { ...base, pullRequestId: pr1.id, filePath: "a.ts", line: 3, fingerprint: "fp-hash" } });
  const f2 = await prisma.finding.create({ data: { ...base, pullRequestId: pr2.id, filePath: "a.ts", line: 9, fingerprint: "fp-hash" } });
  const legacy = await prisma.finding.create({ data: { ...base, pullRequestId: pr1.id, fingerprint: null } });

  const bad = await app.inject({ method: "PUT", url: `/api/v1/findings/${f1.id}/feedback`, headers: auth(), payload: { verdict: "maybe" } });
  assert.equal(bad.statusCode, 400);
  const noCat = await app.inject({ method: "PUT", url: `/api/v1/findings/${f1.id}/feedback`, headers: auth(), payload: { verdict: "false_positive", note: "checksum" } });
  assert.equal(noCat.statusCode, 400, "a false positive needs a category");
  const okPayload = { verdict: "false_positive", note: "checksum, not a password", category: "wrong_context" };
  const noFp = await app.inject({ method: "PUT", url: `/api/v1/findings/${legacy.id}/feedback`, headers: auth(), payload: okPayload });
  assert.equal(noFp.statusCode, 409);
  const unknown = await app.inject({ method: "PUT", url: `/api/v1/findings/${randomUUID()}/feedback`, headers: auth(), payload: okPayload });
  assert.equal(unknown.statusCode, 404);

  const ok = await app.inject({
    method: "PUT",
    url: `/api/v1/findings/${f1.id}/feedback`,
    headers: auth(),
    payload: okPayload,
  });
  assert.equal(ok.statusCode, 200);
  // Same fingerprint in another PR of the repo gets the verdict too.
  assert.equal((await prisma.finding.findUnique({ where: { id: f2.id } }))!.status, "false_positive");
  const stored = await prisma.findingFeedback.findMany({ where: { repositoryId: repoId } });
  assert.equal(stored.length, 1);
  assert.equal(stored[0]!.note, "checksum, not a password");

  const metrics = await app.inject({ method: "GET", url: "/api/v1/metrics/rule-quality?days=30", headers: auth() });
  assert.equal(metrics.statusCode, 200);
  const weak = metrics.json().rules.find((r: { ruleId: string }) => r.ruleId === "WEAK_HASH");
  assert.equal(weak.falsePositives, 2);
  assert.equal(weak.falsePositiveRate, 1);

  const audit = await prisma.auditEvent.findFirst({ where: { action: "finding.feedback" } });
  assert.ok(audit, "verdict audited");

  const cleared = await app.inject({ method: "DELETE", url: `/api/v1/findings/${f1.id}/feedback`, headers: auth() });
  assert.equal(cleared.statusCode, 204);
  assert.equal((await prisma.finding.findUnique({ where: { id: f2.id } }))!.status, "open");
  assert.equal(await prisma.findingFeedback.count({ where: { repositoryId: repoId } }), 0);
});

test("agent guard: secrets locked, allowlist governs network", async () => {
  const secret = await app.inject({
    method: "POST",
    url: "/api/v1/agent/guard",
    headers: auth(),
    payload: { repositoryId: repoId, permission: "modify_secrets", target: "DATABASE_URL" },
  });
  assert.equal(secret.json().decision, "deny");

  await app.inject({
    method: "PUT",
    url: `/api/v1/repositories/${repoId}/agent-policies`,
    headers: auth(),
    payload: { permission: "network_access", decision: "deny", allowlist: ["api.github.com"] },
  });
  const allowed = await app.inject({
    method: "POST",
    url: "/api/v1/agent/guard",
    headers: auth(),
    payload: { repositoryId: repoId, permission: "network_access", target: "api.github.com" },
  });
  assert.equal(allowed.json().decision, "allow");
  const denied = await app.inject({
    method: "POST",
    url: "/api/v1/agent/guard",
    headers: auth(),
    payload: { repositoryId: repoId, permission: "network_access", target: "evil.com" },
  });
  assert.equal(denied.json().decision, "deny");
});

test("vercel deploy gate: signed deployment 202 and recorded", async () => {
  const payload = JSON.stringify({
    type: "deployment.created",
    payload: {
      deployment: {
        id: "dpl_it_1",
        target: "production",
        meta: { githubCommitOrg: "acme", githubCommitRepo: "app", githubCommitRef: "main", githubCommitSha: "c0ffee" },
      },
    },
  });
  const res = await app.inject({
    method: "POST",
    url: "/webhooks/vercel",
    headers: { "content-type": "application/json", "x-vercel-signature": vercelSig(payload), "x-vercel-id": randomUUID() },
    payload,
  });
  assert.equal(res.statusCode, 202);

  const checks = await app.inject({ method: "GET", url: "/api/v1/deploy-checks", headers: auth() });
  const list = checks.json().deployChecks;
  assert.equal(list.length, 1);
  assert.ok(["authorized", "warning", "blocked", "requires_approval"].includes(list[0].decision));
});

test("gitlab: connect token governs the MR webhook", async () => {
  const con = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/gitlab",
    headers: auth(),
  });
  assert.equal(con.statusCode, 201);
  const gitlabToken: string = con.json().webhookToken;
  assert.ok(gitlabToken.length > 10);

  const payload = JSON.stringify({
    object_kind: "merge_request",
    user: { username: "cursor-bot" },
    project: { id: 42, path_with_namespace: "acme/infra", default_branch: "main" },
    object_attributes: {
      iid: 9,
      title: "Harden config",
      description: "Generated with Cursor",
      action: "open",
      last_commit: { id: "abcdef1" },
    },
  });

  // Wrong token → 401.
  const bad = await app.inject({
    method: "POST",
    url: "/webhooks/gitlab",
    headers: { "content-type": "application/json", "x-gitlab-token": "nope", "x-gitlab-event": "Merge Request Hook" },
    payload,
  });
  assert.equal(bad.statusCode, 401);

  // Valid token → 202 and the MR is persisted as a PR.
  const ok = await app.inject({
    method: "POST",
    url: "/webhooks/gitlab",
    headers: { "content-type": "application/json", "x-gitlab-token": gitlabToken, "x-gitlab-event": "Merge Request Hook" },
    payload,
  });
  assert.equal(ok.statusCode, 202);

  const prs = await app.inject({ method: "GET", url: "/api/v1/pull-requests", headers: auth() });
  const gl = prs.json().pullRequests.find((p: { repository: string }) => p.repository === "acme/infra");
  assert.ok(gl, "GitLab MR should appear as a pull request");
  assert.equal(gl.number, 9);
  assert.equal(gl.aiGenerated, true);

  // Another org's GitLab token can't inject MRs into acme's project.
  const other = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: {
      email: "intruder@other.test",
      password: "intruder-password-123",
      name: "Intruder",
      organizationName: "Other",
      acceptTerms: true,
    },
  });
  const otherCon = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/gitlab",
    headers: { authorization: `Bearer ${other.json().token}` },
  });
  const hijack = await app.inject({
    method: "POST",
    url: "/webhooks/gitlab",
    headers: {
      "content-type": "application/json",
      "x-gitlab-token": otherCon.json().webhookToken,
      "x-gitlab-event": "Merge Request Hook",
    },
    payload: payload.replace('"iid":9', '"iid":10'),
  });
  assert.equal(hijack.statusCode, 403);
});

/**
 * Bitbucket Cloud / Azure DevOps, end to end with the vendors' HTTP APIs
 * mocked (globalThis.fetch): connect → repositories imported (list + Asset
 * Inventory) → signed webhook (bad signature, replay, stale) → PR stored →
 * analysis run → status + single comment posted back.
 */
type FetchCall = { method: string; url: string; body?: string };
function stubFetch(routes: Record<string, (body?: string) => unknown>): { calls: FetchCall[]; restore: () => void } {
  const original = globalThis.fetch;
  const calls: FetchCall[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : undefined;
    if (!url.includes("bitbucket.org") && !url.includes("dev.azure.com") && !url.includes("microsoftonline")) {
      return original(input as never, init);
    }
    calls.push({ method, url, ...(body ? { body } : {}) });
    const key = Object.keys(routes)
      .filter((k) => `${method} ${url}`.startsWith(k))
      .sort((a, b) => b.length - a.length)[0];
    if (!key) return new Response("{}", { status: 404 });
    const out = routes[key]!(body);
    return new Response(typeof out === "string" ? out : JSON.stringify(out), { status: 200 });
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = original) };
}

const SCM_DIFF =
  "diff --git a/src/db.js b/src/db.js\n--- a/src/db.js\n+++ b/src/db.js\n@@ -1,1 +1,3 @@\n const db = require('db');\n" +
  '+const AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";\n' +
  '+db.query("SELECT * FROM users WHERE id = " + req.query.id);\n';

test("bitbucket: connect, signed webhook, analysis fed back as status + one comment", async () => {
  const { processPrAnalysis } = await import("../workers/pr-analysis.processor.js");
  const BB = "https://api.bitbucket.org/2.0";
  const repoUuid = "{11111111-2222-3333-4444-555555555555}";
  let comments: { id: number; content: { raw: string } }[] = [];
  const http = stubFetch({
    [`GET ${BB}/repositories/acme-ws?pagelen=1`]: () => ({ values: [] }),
    [`GET ${BB}/repositories/acme-ws?pagelen=100`]: () => ({
      values: [{ uuid: repoUuid, full_name: "acme-ws/payments", mainbranch: { name: "main" } }],
    }),
    [`GET ${BB}/repositories/acme-ws/payments/pullrequests/3/diff`]: () => SCM_DIFF,
    [`POST ${BB}/repositories/acme-ws/payments/commit/`]: () => ({}),
    [`GET ${BB}/repositories/acme-ws/payments/pullrequests/3/comments`]: () => ({ values: comments }),
    [`POST ${BB}/repositories/acme-ws/payments/pullrequests/3/comments`]: (b) => {
      comments = [{ id: 77, content: JSON.parse(b!).content }];
      return {};
    },
    [`PUT ${BB}/repositories/acme-ws/payments/pullrequests/3/comments/77`]: () => ({}),
  });
  try {
    const con = await app.inject({
      method: "POST",
      url: "/api/v1/integrations/bitbucket",
      headers: auth(),
      payload: { authType: "access_token", workspace: "acme-ws", accessToken: "bb-it-token-0123456789" },
    });
    assert.equal(con.statusCode, 201, con.body);
    const { webhookSecret, webhookUrl, imported } = con.json();
    assert.equal(imported, 1);
    const storedConn = JSON.stringify(await prisma.bitbucketConnection.findFirst());
    assert.ok(!storedConn.includes("bb-it-token") && !storedConn.includes(webhookSecret), "credentials encrypted");

    // Imported repository: in the repo list and the Asset Inventory.
    const repos = (await app.inject({ method: "GET", url: "/api/v1/repositories", headers: auth() })).json().repositories;
    const repo = repos.find((r: { name: string }) => r.name === "acme-ws/payments");
    assert.equal(repo?.provider, "bitbucket");
    assert.equal(repo.scannable, false);
    const assets = (await app.inject({ method: "GET", url: "/api/v1/assets", headers: auth() })).json().assets;
    assert.ok(assets.some((a: { name: string; type: string }) => a.type === "repository" && a.name === "acme-ws/payments"));

    const path = new URL(webhookUrl).pathname;
    const payload = JSON.stringify({
      actor: { nickname: "dev1" },
      repository: { uuid: repoUuid, full_name: "acme-ws/payments", name: "payments" },
      pullrequest: {
        id: 3,
        title: "Add user lookup",
        description: "",
        state: "OPEN",
        author: { nickname: "dev1" },
        source: { branch: { name: "feat" }, commit: { hash: "abc123def456" } },
        destination: { branch: { name: "main" }, commit: { hash: "0000aaaa1111" } },
        updated_on: new Date().toISOString(),
      },
    });
    const sig = (body: string, secret: string = webhookSecret) =>
      "sha256=" + createHmac("sha256", secret).update(body).digest("hex");
    const send = (body: string, signature: string) =>
      app.inject({
        method: "POST",
        url: path,
        headers: { "content-type": "application/json", "x-event-key": "pullrequest:created", "x-hub-signature": signature },
        payload: body,
      });

    assert.equal((await send(payload, sig(payload, "wrong-secret"))).statusCode, 401);
    assert.equal((await send(payload, "sha256=deadbeef")).statusCode, 401);
    const ok = await send(payload, sig(payload));
    assert.equal(ok.statusCode, 202, ok.body);
    const replay = await send(payload, sig(payload));
    assert.equal(replay.json().status, "duplicate");
    const old = payload.replace(/"updated_on":"[^"]+"/, '"updated_on":"2020-01-01T00:00:00Z"');
    assert.equal((await send(old, sig(old))).json().error, "stale_delivery");

    const row = await prisma.pullRequest.findFirstOrThrow({
      where: { repository: { provider: "bitbucket" }, number: 3 },
      select: { id: true, headSha: true },
    });
    assert.equal(row.headSha, "abc123def456");

    await processPrAnalysis(loadConfig(), { pullRequestId: row.id, reason: "opened" });
    const detail = (await app.inject({ method: "GET", url: `/api/v1/pull-requests/${row.id}`, headers: auth() })).json();
    assert.ok(["blocked", "warning"].includes(detail.pullRequest.status), detail.pullRequest.status);
    assert.ok(detail.pullRequest.secretFindings.length >= 1, "the secret in the diff was stored");

    const status = http.calls.find((c) => c.url.includes("/statuses/build"));
    assert.ok(status, "build status posted");
    assert.equal(JSON.parse(status.body!).key, "CODEGATE");
    assert.match(status.url, /commit\/abc123def456\/statuses\/build/);

    // Re-analysis edits the same comment instead of adding one.
    await processPrAnalysis(loadConfig(), { pullRequestId: row.id, reason: "manual_rescan" });
    const writes = http.calls.filter((c) => c.url.includes("/comments") && c.method !== "GET").map((c) => c.method);
    assert.deepEqual(writes, ["POST", "PUT"]);
  } finally {
    http.restore();
  }
});

test("azure devops: connect, basic-auth service hook, analysis fed back as PR status + one thread", async () => {
  const { processPrAnalysis } = await import("../workers/pr-analysis.processor.js");
  const AZ = "https://dev.azure.com/acme-ado";
  const repoId = "9a1b2c3d-0000-4000-8000-000000000001";
  const R = `${AZ}/_apis/git/repositories/${repoId}`;
  const http = stubFetch({
    [`GET ${AZ}/_apis/projects`]: () => ({ value: [] }),
    [`GET ${AZ}/_apis/git/repositories?`]: () => ({ value: [] }), // nothing imported up front
    [`GET ${R}?`]: () => ({ id: repoId, name: "web" }), // first-sight access check
    [`GET ${R}/pullRequests/12/iterations?`]: () => ({ value: [{ id: 1 }] }),
    [`GET ${R}/pullRequests/12/iterations/1/changes`]: () => ({
      changeEntries: [{ changeType: "add", item: { path: "/config.js", objectId: "n1", gitObjectType: "blob" } }],
    }),
    [`GET ${R}/blobs/n1`]: () => 'const GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";\n',
    [`POST ${R}/pullRequests/12/statuses`]: () => ({}),
    [`GET ${R}/pullRequests/12/threads`]: () => ({ value: [] }),
    [`POST ${R}/pullRequests/12/threads`]: () => ({}),
  });
  try {
    const con = await app.inject({
      method: "POST",
      url: "/api/v1/integrations/azure-devops",
      headers: auth(),
      payload: { authType: "pat", organization: "acme-ado", pat: "azure-it-pat-0123456789abcdef" },
    });
    assert.equal(con.statusCode, 201, con.body);
    const { webhookUrl, webhookUsername, webhookPassword } = con.json();
    const stored = JSON.stringify(await prisma.azureDevopsConnection.findFirstOrThrow());
    assert.ok(!stored.includes(webhookPassword) && !stored.includes("azure-it-pat"), "secrets not stored in clear");

    const payload = JSON.stringify({
      id: randomUUID(),
      eventType: "git.pullrequest.created",
      resource: {
        repository: { id: repoId, name: "web", project: { name: "Shop" }, defaultBranch: "refs/heads/main" },
        pullRequestId: 12,
        status: "active",
        createdBy: { displayName: "Dev Two", uniqueName: "dev2@acme.test" },
        title: "Wire config",
        description: "",
        targetRefName: "refs/heads/main",
        lastMergeSourceCommit: { commitId: "f00dfeedf00dfeedf00dfeedf00dfeedf00dfeed" },
      },
      createdDate: new Date().toISOString(),
    });
    const send = (user: string, pass: string) =>
      app.inject({
        method: "POST",
        url: new URL(webhookUrl).pathname,
        headers: {
          "content-type": "application/json",
          authorization: "Basic " + Buffer.from(`${user}:${pass}`).toString("base64"),
        },
        payload,
      });
    assert.equal((await send(webhookUsername, "wrong")).statusCode, 401);
    const ok = await send(webhookUsername, webhookPassword);
    assert.equal(ok.statusCode, 202, ok.body);
    assert.equal((await send(webhookUsername, webhookPassword)).json().status, "duplicate");

    const repos = (await app.inject({ method: "GET", url: "/api/v1/repositories", headers: auth() })).json().repositories;
    assert.ok(repos.some((r: { name: string; provider: string }) => r.name === "Shop/web" && r.provider === "azure_devops"));

    const row = await prisma.pullRequest.findFirstOrThrow({
      where: { repository: { provider: "azure_devops" }, number: 12 },
      select: { id: true },
    });
    await processPrAnalysis(loadConfig(), { pullRequestId: row.id, reason: "opened" });
    const pr = await prisma.pullRequest.findUniqueOrThrow({ where: { id: row.id }, include: { secretFindings: true } });
    assert.ok(pr.secretFindings.length >= 1, "the token in the new file was stored");
    const status = http.calls.find((c) => c.method === "POST" && c.url.includes("/statuses"));
    assert.equal(JSON.parse(status!.body!).context.name, "codegate");
    assert.equal(http.calls.filter((c) => c.method === "POST" && c.url.includes("/threads")).length, 1);
  } finally {
    http.restore();
  }
});

test("scm webhooks: unknown organization and malformed ids are 404", async () => {
  for (const url of ["/webhooks/bitbucket/not-a-uuid", `/webhooks/azure-devops/${randomUUID()}`]) {
    const res = await app.inject({ method: "POST", url, headers: { "content-type": "application/json" }, payload: "{}" });
    assert.equal(res.statusCode, 404);
  }
});

test("members: an admin cannot mint an owner", async () => {
  const invite = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: auth(),
    payload: { email: "admin2@acme.test", role: "admin" },
  });
  assert.equal(invite.statusCode, 201);
  const login = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "admin2@acme.test", password: invite.json().tempPassword },
  });
  const adminAuth = { authorization: `Bearer ${login.json().token}` };
  const escalate = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: adminAuth,
    payload: { email: "owner2@acme.test", role: "owner" },
  });
  assert.equal(escalate.statusCode, 403);
});

test("login: email is case- and space-insensitive", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "  Owner@ACME.test ", password: "supersecret-password" },
  });
  assert.equal(res.statusCode, 200);
});

test("session tokens expire after 12h, and an expired token is refused", async () => {
  const claims = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString());
  assert.equal(claims.exp - claims.iat, 12 * 3600);

  const expired = app.jwt.sign(
    { userId: claims.userId, organizationId: claims.organizationId, role: claims.role },
    { expiresIn: -10 },
  );
  const res = await app.inject({
    method: "GET",
    url: "/api/v1/organization",
    headers: { authorization: `Bearer ${expired}` },
  });
  assert.equal(res.statusCode, 401);
});

test("client errors from Fastify stay 4xx (not 500)", async () => {
  // A JSON content-type with an empty body is a client mistake.
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/policies",
    headers: { ...auth(), "content-type": "application/json" },
  });
  assert.equal(res.statusCode, 400);
});

test("passwords: self-service change, admin reset, owner protected", async () => {
  // An admin member (created by the owner) with a known temp password.
  const invite = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: auth(),
    payload: { email: "pw-admin@acme.test", role: "admin" },
  });
  const adminId: string = invite.json().user.id;
  let adminPw: string = invite.json().tempPassword;
  const loginAs = (email: string, password: string) =>
    app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { email, password } });
  const adminAuth = { authorization: `Bearer ${(await loginAs("pw-admin@acme.test", adminPw)).json().token}` };

  // Wrong current password → 401; right one → changed, old one stops working.
  const wrong = await app.inject({
    method: "POST",
    url: "/api/v1/auth/password",
    headers: adminAuth,
    payload: { currentPassword: "not-it-at-all", newPassword: "brand-new-password-42" },
  });
  assert.equal(wrong.statusCode, 401);
  const ok = await app.inject({
    method: "POST",
    url: "/api/v1/auth/password",
    headers: adminAuth,
    payload: { currentPassword: adminPw, newPassword: "brand-new-password-42" },
  });
  assert.equal(ok.statusCode, 200);
  assert.equal((await loginAs("pw-admin@acme.test", adminPw)).statusCode, 401);
  adminPw = "brand-new-password-42";
  assert.equal((await loginAs("pw-admin@acme.test", adminPw)).statusCode, 200);

  // Owner resets the admin → temp password works.
  const reset = await app.inject({
    method: "POST",
    url: `/api/v1/organization/members/${adminId}/reset-password`,
    headers: auth(),
  });
  assert.equal(reset.statusCode, 200);
  assert.equal((await loginAs("pw-admin@acme.test", reset.json().tempPassword)).statusCode, 200);

  // An admin cannot reset the owner.
  const members = await app.inject({ method: "GET", url: "/api/v1/organization/members", headers: auth() });
  const ownerId = members.json().members.find((m: { role: string }) => m.role === "owner").id;
  const freshAdmin = {
    authorization: `Bearer ${(await loginAs("pw-admin@acme.test", reset.json().tempPassword)).json().token}`,
  };
  const denied = await app.inject({
    method: "POST",
    url: `/api/v1/organization/members/${ownerId}/reset-password`,
    headers: freshAdmin,
  });
  assert.equal(denied.statusCode, 403);
});

test("github link: only a GitHub user with access to the installation can link it", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { writePlatformSetting } = await import("../lib/platform.js");
  const { GITHUB_APP_SETTING, resetGithubAppCache } = await import("../lib/github.js");

  // A test App with OAuth credentials, as the one-click flow stores it.
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const owner = await prisma.user.findFirstOrThrow({ where: { email: "owner@acme.test" } });
  await writePlatformSetting(
    GITHUB_APP_SETTING,
    { appId: "123", slug: "codegate-test", privateKey, webhookSecret: "whsec", clientId: "Iv1.test", clientSecret: "s", owner: null },
    process.env.ENCRYPTION_KEY!,
    owner.id,
  );
  resetGithubAppCache();

  // Fake GitHub: OAuth code → user token → installations that user can see;
  // the App can read installation 5001; repository import is not needed here.
  const users: Record<string, { token: string; installations: number[] }> = {
    "code-alice": { token: "tok-alice", installations: [5001] },
    "code-mallory": { token: "tok-mallory", installations: [9999] },
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (u === "https://github.com/login/oauth/access_token") {
      const { code } = JSON.parse(String(init?.body));
      const user = users[code];
      return new Response(JSON.stringify(user ? { access_token: user.token } : { error: "bad_verification_code" }));
    }
    if (u.startsWith("https://api.github.com/user/installations")) {
      const headers = new Headers(init?.headers);
      const tok = (headers.get("authorization") ?? "").replace("Bearer ", "");
      const user = Object.values(users).find((x) => x.token === tok);
      return new Response(
        JSON.stringify({ installations: (user?.installations ?? []).map((id) => ({ id, account: { login: "acme-gh" } })) }),
      );
    }
    if (u.startsWith("https://api.github.com/app/installations/5001")) {
      if (u.endsWith("/access_tokens")) return new Response("{}", { status: 403 });
      return new Response(JSON.stringify({ id: 5001, account: { login: "acme-gh" } }), {
        headers: { "content-type": "application/json" },
      });
    }
    return realFetch(input, init);
  }) as typeof fetch;

  try {
    const installUrl = await app.inject({ method: "GET", url: "/api/v1/github/install-url", headers: auth() });
    assert.equal(installUrl.statusCode, 200);
    const state = new URL(installUrl.json().url).searchParams.get("state")!;
    const link = (payload: Record<string, unknown>, headers = auth()) =>
      app.inject({ method: "POST", url: "/api/v1/github/link", headers, payload });

    // OAuth configured: the code is mandatory.
    assert.equal((await link({ installationId: 5001, state })).json().error, "oauth_code_required");
    // A valid state is not enough: this GitHub user cannot see installation 5001.
    const refused = await link({ installationId: 5001, state, code: "code-mallory" });
    assert.equal(refused.statusCode, 403);
    assert.equal(refused.json().error, "installation_not_authorized");
    assert.equal(await prisma.githubInstallation.count({ where: { installationId: 5001n } }), 0);

    // GitHub confirms access → linked.
    const ok = await link({ installationId: 5001, state, code: "code-alice" });
    assert.ok(ok.statusCode === 200 || ok.statusCode === 201, ok.body);
    assert.equal((await prisma.githubInstallation.findUniqueOrThrow({ where: { installationId: 5001n } })).accountLogin, "acme-gh");

    // The same return link replayed (spent code): still fine for its org.
    assert.ok((await link({ installationId: 5001, state, code: "code-spent" })).statusCode < 300);

    // Another organization can't take it over, even with a GitHub user who sees it.
    const other = await app.inject({
      method: "POST",
      url: "/api/v1/auth/signup",
      payload: { email: "gh-link-other@other.test", password: "other-password-1234", name: "O", organizationName: "Other GH", acceptTerms: true },
    });
    const otherAuth = { authorization: `Bearer ${other.json().token}` };
    const otherState = new URL(
      (await app.inject({ method: "GET", url: "/api/v1/github/install-url", headers: otherAuth })).json().url,
    ).searchParams.get("state")!;
    const takeover = await link({ installationId: 5001, state: otherState, code: "code-alice" }, otherAuth);
    assert.equal(takeover.statusCode, 409);
  } finally {
    globalThis.fetch = realFetch;
    await prisma.githubInstallation.deleteMany({ where: { installationId: 5001n } });
    await prisma.platformSetting.deleteMany({});
    resetGithubAppCache();
  }
});

test("analysis settings: org defaults, repo overrides, protection level", async () => {
  // Defaults + engine catalog.
  const get0 = await app.inject({ method: "GET", url: "/api/v1/settings/analysis", headers: auth() });
  assert.equal(get0.statusCode, 200);
  assert.equal(get0.json().effective.engines.semgrep, true);
  assert.ok(get0.json().engines.some((e: { id: string }) => e.id === "rust"));

  // Invalid parameters are rejected with the failing field.
  const bad = await app.inject({
    method: "PUT",
    url: "/api/v1/settings/analysis",
    headers: auth(),
    payload: { engines: { notAnEngine: true } },
  });
  assert.equal(bad.statusCode, 400);

  const put = await app.inject({
    method: "PUT",
    url: "/api/v1/settings/analysis",
    headers: auth(),
    payload: { engines: { semgrep: false }, ignorePaths: ["vendor/**"], minSeverity: "low" },
  });
  assert.equal(put.statusCode, 200);

  // Repository: block mode + an override re-enabling Semgrep for this repo.
  const repoPut = await app.inject({
    method: "PUT",
    url: `/api/v1/repositories/${repoId}/settings`,
    headers: auth(),
    payload: { protectionLevel: "block", analysisSettings: { engines: { semgrep: true }, ignorePaths: ["**/*.snap"] } },
  });
  assert.equal(repoPut.statusCode, 200);
  assert.equal(repoPut.json().protectionLevel, "block");
  const eff = repoPut.json().effective;
  assert.equal(eff.engines.semgrep, true); // repo override wins
  assert.deepEqual(eff.ignorePaths, ["vendor/**", "**/*.snap"]); // exclusions accumulate
  assert.equal(eff.minSeverity, "low"); // inherited from the org

  // Clearing the overrides returns to the organization settings.
  const cleared = await app.inject({
    method: "PUT",
    url: `/api/v1/repositories/${repoId}/settings`,
    headers: auth(),
    payload: { analysisSettings: null },
  });
  assert.equal(cleared.json().effective.engines.semgrep, false);
  assert.equal(cleared.json().protectionLevel, "block"); // untouched

  // A developer can read but not change the settings.
  const dev = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: auth(),
    payload: { email: "settings-dev@acme.test", role: "developer" },
  });
  const devToken = (
    await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "settings-dev@acme.test", password: dev.json().tempPassword },
    })
  ).json().token;
  const devPut = await app.inject({
    method: "PUT",
    url: `/api/v1/repositories/${repoId}/settings`,
    headers: { authorization: `Bearer ${devToken}` },
    payload: { protectionLevel: "observe" },
  });
  assert.equal(devPut.statusCode, 403);

  // Another organization cannot see or change this repository.
  const other = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { email: "settings-other@other.test", password: "other-password-1234", name: "O", organizationName: "Other S", acceptTerms: true },
  });
  const foreign = await app.inject({
    method: "PUT",
    url: `/api/v1/repositories/${repoId}/settings`,
    headers: { authorization: `Bearer ${other.json().token}` },
    payload: { protectionLevel: "observe" },
  });
  assert.equal(foreign.statusCode, 404);
});

test("integrations: Slack webhook URL must point at Slack (no SSRF)", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/slack",
    headers: auth(),
    payload: { webhookUrl: "http://169.254.169.254/latest/meta-data/" },
  });
  assert.equal(res.statusCode, 400);
});

test("jira integration: connect, status hides the token", async () => {
  const con = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/jira",
    headers: auth(),
    payload: {
      baseUrl: "https://acme.atlassian.net",
      email: "sec@acme.test",
      apiToken: "jira_api_token_secret_value",
      projectKey: "SEC",
    },
  });
  assert.equal(con.statusCode, 201);
  const status = await app.inject({
    method: "GET",
    url: "/api/v1/integrations/jira",
    headers: auth(),
  });
  const body = status.json();
  assert.equal(body.connected, true);
  assert.equal(body.projectKey, "SEC");
  assert.ok(!("apiToken" in body));
});

test("scim: provision, list, deactivate; deactivated user can't log in", async () => {
  // Generate a SCIM bearer token (as owner).
  const gen = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/scim",
    headers: auth(),
  });
  assert.equal(gen.statusCode, 201);
  const scimToken: string = gen.json().token;
  const scim = () => ({ authorization: `Bearer ${scimToken}` });

  // Wrong token → 401.
  const unauth = await app.inject({
    method: "GET",
    url: "/scim/v2/Users",
    headers: { authorization: "Bearer nope" },
  });
  assert.equal(unauth.statusCode, 401);

  // Provision a user.
  const create = await app.inject({
    method: "POST",
    url: "/scim/v2/Users",
    headers: scim(),
    payload: { userName: "dev@acme.test", displayName: "Dev One", active: true },
  });
  assert.equal(create.statusCode, 201);
  const scimId: string = create.json().id;
  assert.equal(create.json().userName, "dev@acme.test");
  assert.equal(create.json().active, true);

  // List with filter.
  const list = await app.inject({
    method: "GET",
    url: `/scim/v2/Users?filter=${encodeURIComponent('userName eq "dev@acme.test"')}`,
    headers: scim(),
  });
  assert.equal(list.json().totalResults, 1);
  assert.equal(list.json().Resources[0].id, scimId);

  // Deactivate the provisioned user via PATCH.
  const patch = await app.inject({
    method: "PATCH",
    url: `/scim/v2/Users/${scimId}`,
    headers: scim(),
    payload: { Operations: [{ op: "replace", path: "active", value: false }] },
  });
  assert.equal(patch.json().active, false);

  // Deprovision→login-block path, with a known password: deactivate the owner
  // via SCIM, confirm login is refused (403), then reactivate.
  const ownerList = await app.inject({
    method: "GET",
    url: `/scim/v2/Users?filter=${encodeURIComponent('userName eq "owner@acme.test"')}`,
    headers: scim(),
  });
  const ownerId: string = ownerList.json().Resources[0].id;

  await app.inject({
    method: "PATCH",
    url: `/scim/v2/Users/${ownerId}`,
    headers: scim(),
    payload: { Operations: [{ op: "replace", path: "active", value: false }] },
  });
  const blocked = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "owner@acme.test", password: "supersecret-password" },
  });
  assert.equal(blocked.statusCode, 403);
  assert.equal(blocked.json().error, "account_disabled");

  // A token issued before deprovisioning stops working immediately.
  const stale = await app.inject({ method: "GET", url: "/api/v1/organization", headers: auth() });
  assert.equal(stale.statusCode, 401);

  // Reactivate so later tests / the session keep working.
  await app.inject({
    method: "PATCH",
    url: `/scim/v2/Users/${ownerId}`,
    headers: scim(),
    payload: { Operations: [{ op: "replace", path: "active", value: true }] },
  });
});

test("saml: configure, metadata endpoint, ACS rejects invalid assertions", async () => {
  const org = await app.inject({ method: "GET", url: "/api/v1/organization", headers: auth() });
  const orgId: string = org.json().id;

  // A placeholder IdP cert (metadata generation doesn't validate it).
  const dummyCert =
    "MIIByDummyCertBodyForTestingPurposesOnly0123456789abcdefABCDEF0123456789==";

  const con = await app.inject({
    method: "POST",
    url: "/api/v1/integrations/saml",
    headers: auth(),
    payload: {
      idpEntityId: "https://idp.acme.test/entity",
      idpSsoUrl: "https://idp.acme.test/sso",
      idpCert: dummyCert,
    },
  });
  assert.equal(con.statusCode, 201);

  const status = await app.inject({
    method: "GET",
    url: "/api/v1/integrations/saml",
    headers: auth(),
  });
  assert.equal(status.json().connected, true);
  assert.match(status.json().metadataUrl, /\/saml\/.+\/metadata$/);

  // SP metadata is public XML containing our ACS endpoint.
  const meta = await app.inject({ method: "GET", url: `/saml/${orgId}/metadata` });
  assert.equal(meta.statusCode, 200);
  assert.match(meta.headers["content-type"] as string, /xml/);
  assert.match(meta.body, /EntityDescriptor/);
  assert.match(meta.body, new RegExp(`/saml/${orgId}/acs`));

  // ACS input validation.
  const noResp = await app.inject({
    method: "POST",
    url: `/saml/${orgId}/acs`,
    payload: {},
  });
  assert.equal(noResp.statusCode, 400);

  const garbage = await app.inject({
    method: "POST",
    url: `/saml/${orgId}/acs`,
    payload: { SAMLResponse: Buffer.from("not-a-saml-response").toString("base64") },
  });
  assert.equal(garbage.statusCode, 401);

  // Real IdPs use the HTTP-POST binding (form-encoded), not JSON.
  const form = await app.inject({
    method: "POST",
    url: `/saml/${orgId}/acs`,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      SAMLResponse: Buffer.from("not-a-saml-response").toString("base64"),
    }).toString(),
  });
  assert.equal(form.statusCode, 401);
});

test("audit export returns a JSON evidence pack", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/audit/export",
    headers: auth(),
    payload: { format: "json" },
  });
  assert.equal(res.statusCode, 200);
  assert.match(res.headers["content-type"] as string, /application\/json/);
  const pack = res.json();
  assert.equal(pack.organization.name, "Acme");
  assert.ok(pack.summary.auditEvents > 0);
});

test("signed PDF report is registered and verifiable publicly", async () => {
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/audit/export",
    headers: auth(),
    payload: { format: "pdf" },
  });
  assert.equal(res.statusCode, 200);
  assert.match(res.headers["content-type"] as string, /application\/pdf/);
  const reportId = res.headers["x-report-id"] as string;
  assert.ok(reportId);
  const sha = createHash("sha256").update(res.rawPayload).digest("hex");

  // No account needed to verify, and the stored fingerprint matches the file.
  const ok = await app.inject({ method: "GET", url: `/api/v1/reports/${reportId}/verify?sha256=${sha}` });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.json().matches, true);
  assert.equal(ok.json().report.organization, "Acme");
  const bad = await app.inject({ method: "GET", url: `/api/v1/reports/${reportId}/verify?sha256=${"0".repeat(64)}` });
  assert.equal(bad.json().matches, false);
  const unknown = await app.inject({ method: "GET", url: "/api/v1/reports/00000000-0000-4000-8000-000000000000/verify" });
  assert.equal(unknown.statusCode, 404);

  const list = await app.inject({ method: "GET", url: "/api/v1/reports", headers: auth() });
  assert.ok(list.json().reports.some((r: { id: string }) => r.id === reportId));
});

test("every feature has its own signed report, scoped to the org", async () => {
  const pr = await prisma.pullRequest.findFirst({ where: { repository: { organization: { name: "Acme" } } } });
  assert.ok(pr, "a pull request exists from earlier tests");
  const res = await app.inject({ method: "POST", url: `/api/v1/reports/pull-request/${pr.id}`, headers: auth() });
  assert.equal(res.statusCode, 200);
  assert.match(res.headers["content-type"] as string, /application\/pdf/);
  const reportId = res.headers["x-report-id"] as string;
  const v = await app.inject({ method: "GET", url: `/api/v1/reports/${reportId}/verify` });
  assert.equal(v.json().report.kind, "pull_request");
  assert.match(v.json().report.subject, new RegExp(`#${pr.number}$`));
  const forPr = await app.inject({ method: "GET", url: `/api/v1/reports?subjectId=${pr.id}`, headers: auth() });
  assert.deepEqual(forPr.json().reports.map((r: { id: string }) => r.id), [reportId]);

  // Unknown type or a subject from nowhere: 404, nothing issued.
  const bad = await app.inject({ method: "POST", url: `/api/v1/reports/nope/${pr.id}`, headers: auth() });
  assert.equal(bad.statusCode, 404);
  const missing = await app.inject({ method: "POST", url: `/api/v1/reports/server/${randomUUID()}`, headers: auth() });
  assert.equal(missing.statusCode, 404);
});

test("infra shield: connect server, agent report scored, token required", async () => {
  const con = await app.inject({
    method: "POST",
    url: "/api/v1/servers/connect",
    headers: auth(),
    payload: { name: "vps-prod", environment: "production" },
  });
  assert.equal(con.statusCode, 201);
  const { server, agentToken } = con.json();
  assert.ok(agentToken.startsWith("cg_srv_"));

  const report = {
    agentVersion: "1.0.0",
    hostname: "vps-prod",
    os: "Ubuntu 24.04",
    listening: [
      { proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" },
      { proto: "tcp", address: "0.0.0.0", port: 6379, process: "redis-server" },
    ],
    ssh: { permitRootLogin: "yes", passwordAuthentication: true, pubkeyAuthentication: true, maxAuthTries: 3 },
    firewall: { ufw: "active", nftablesRules: null, iptablesRules: null },
    bruteforce: { fail2ban: true, crowdsec: false },
    docker: null,
    updates: { manager: "apt", pendingSecurity: 0, autoUpdates: true },
  };

  const denied = await app.inject({
    method: "POST",
    url: "/api/v1/agent/report",
    headers: { authorization: "Bearer cg_srv_wrong" },
    payload: report,
  });
  assert.equal(denied.statusCode, 401);

  const ok = await app.inject({
    method: "POST",
    url: "/api/v1/agent/report",
    headers: { authorization: `Bearer ${agentToken}` },
    payload: report,
  });
  assert.equal(ok.statusCode, 202);
  // Redis public (critical 25) + root login (10) + password auth (10): 100 × 60 / (60 + 45)
  assert.equal(ok.json().score, 57);

  const detail = await app.inject({ method: "GET", url: `/api/v1/servers/${server.id}`, headers: auth() });
  assert.equal(detail.statusCode, 200);
  const s = detail.json().server;
  assert.equal(s.securityScore, 57);
  assert.equal(s.findings[0].checkId, "port.public.6379");
  assert.equal(JSON.stringify(detail.json()).includes("agentTokenHash"), false);

  const rotated = await app.inject({
    method: "POST",
    url: `/api/v1/servers/${server.id}/rotate-token`,
    headers: auth(),
  });
  const stale = await app.inject({
    method: "POST",
    url: "/api/v1/agent/report",
    headers: { authorization: `Bearer ${agentToken}` },
    payload: report,
  });
  assert.equal(stale.statusCode, 401, "old token is revoked after rotation");
  assert.ok(rotated.json().agentToken.startsWith("cg_srv_"));
});

test("infra shield v2: delta, accepted risk, re-audit on demand", async () => {
  const con = await app.inject({
    method: "POST",
    url: "/api/v1/servers/connect",
    headers: auth(),
    payload: { name: "vps-v2", environment: "production" },
  });
  const { server, agentToken } = con.json();
  const agent = { authorization: `Bearer ${agentToken}` };
  const report = {
    agentVersion: "2.0.0",
    hostname: "vps-v2",
    os: "Ubuntu 24.04",
    listening: [{ proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" }],
    ssh: { permitRootLogin: "no", passwordAuthentication: true, pubkeyAuthentication: true, maxAuthTries: 3 },
    firewall: { ufw: "inactive", ufwAllowed: [], nftablesRules: 0, iptablesRules: 0 },
    bruteforce: { fail2ban: true, crowdsec: false },
    docker: null,
    updates: { manager: "apt", pendingSecurity: 0, autoUpdates: true },
  };

  // Never audited: the agent's frequent cron is told to run.
  const due = await app.inject({ method: "GET", url: "/api/v1/agent/pending", headers: agent });
  assert.equal(due.json().run, true);

  const first = await app.inject({ method: "POST", url: "/api/v1/agent/report", headers: agent, payload: report });
  assert.equal(first.statusCode, 202);
  const before = first.json().score as number;

  // Fresh report: nothing pending until a re-audit is requested from the dashboard.
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/agent/pending", headers: agent })).json().run, false);
  assert.equal((await app.inject({ method: "POST", url: `/api/v1/servers/${server.id}/rescan`, headers: auth() })).statusCode, 202);
  const asked = await app.inject({ method: "GET", url: "/api/v1/agent/pending", headers: agent });
  assert.deepEqual(asked.json(), { run: true, reason: "requested" });

  // The firewall is accepted as a known risk: it leaves the score at once, stays listed.
  const short = await app.inject({
    method: "PUT",
    url: `/api/v1/servers/${server.id}/acceptances/firewall.inactive`,
    headers: auth(),
    payload: { kind: "accepted", justification: "court" },
  });
  assert.equal(short.statusCode, 400, "a justification is required");
  const acc = await app.inject({
    method: "PUT",
    url: `/api/v1/servers/${server.id}/acceptances/firewall.inactive`,
    headers: auth(),
    payload: { kind: "mitigated", justification: "Filtrage assuré par le pare-feu de l'hébergeur (security group)." },
  });
  assert.equal(acc.statusCode, 200);
  assert.ok(acc.json().score > before);

  // Fixing SSH password auth is confirmed by the next report, with the delta.
  const fixed = await app.inject({
    method: "POST",
    url: "/api/v1/agent/report",
    headers: agent,
    payload: { ...report, ssh: { ...report.ssh, passwordAuthentication: false } },
  });
  assert.equal(fixed.json().resolved, 1);
  assert.equal(fixed.json().previousScore, acc.json().score);
  assert.ok(fixed.json().score > fixed.json().previousScore);

  const detail = (await app.inject({ method: "GET", url: `/api/v1/servers/${server.id}`, headers: auth() })).json().server;
  const fw = detail.findings.find((f: { checkId: string }) => f.checkId === "firewall.inactive");
  assert.equal(fw.acceptance.kind, "mitigated");
  assert.ok(fw.verifyCommand, "findings carry a verification command");
  assert.equal(detail.scans.length, 2);
  assert.deepEqual(detail.scans[0].resolved, ["ssh.password_auth"]);

  const events = await prisma.auditEvent.findMany({ where: { resourceId: server.id, action: "server.risk_mitigated" } });
  assert.equal(events.length, 1);

  // Reopening counts it again.
  const reopened = await app.inject({ method: "DELETE", url: `/api/v1/servers/${server.id}/acceptances/firewall.inactive`, headers: auth() });
  assert.ok(reopened.json().score < fixed.json().score);
});

test("bruteforce shield: CodeGate login locks an account after 5 failures", async () => {
  const attempt = () =>
    app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "ghost@acme.test", password: ["wrong", "password", "123"].join("-") },
    });
  for (let i = 1; i <= 5; i++) {
    const r = await attempt();
    assert.equal(r.statusCode, 401);
    assert.equal(r.json().error, "invalid_credentials");
  }
  const locked = await attempt();
  assert.equal(locked.statusCode, 429);
  assert.equal(locked.json().error, "too_many_attempts");
  assert.ok(Number(locked.headers["retry-after"]) > 0);
  // Another account from the same IP is not locked (per-account counter).
  const other = await app.inject({
    method: "POST",
    url: "/api/v1/auth/login",
    payload: { email: "owner@acme.test", password: "supersecret-password" },
  });
  assert.equal(other.statusCode, 200);
});

test("bruteforce shield: policies, target ownership and test guard rails", async () => {
  const pol = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/policies",
    headers: auth(),
    payload: { endpoint: "/api/auth/login", maxAttempts: 5, windowSeconds: 600, lockoutSeconds: 300 },
  });
  assert.equal(pol.statusCode, 201);
  const list = await app.inject({ method: "GET", url: "/api/v1/bruteforce/policies", headers: auth() });
  assert.equal(list.json().policies.length, 1);

  const httpTarget = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/targets",
    headers: auth(),
    payload: { name: "insecure", origin: "http://example.com" },
  });
  assert.equal(httpTarget.statusCode, 400, "HTTPS is mandatory");

  const tgt = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/targets",
    headers: auth(),
    payload: { name: "staging", origin: "https://staging.example.com/some/path" },
  });
  assert.equal(tgt.statusCode, 201);
  const target = tgt.json().target;
  assert.equal(target.origin, "https://staging.example.com");
  assert.ok(target.verificationToken.startsWith("cg-verify-"));

  const run = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/tests",
    headers: auth(),
    payload: { targetId: target.id, testType: "login_lockout", endpoint: "/api/auth/login", testAccount: "qa@example.com" },
  });
  assert.equal(run.statusCode, 409);
  assert.equal(run.json().error, "target_not_verified");

  const local = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/targets",
    headers: auth(),
    payload: { name: "local", origin: "https://localhost" },
  });
  const verify = await app.inject({
    method: "POST",
    url: `/api/v1/bruteforce/targets/${local.json().target.id}/verify`,
    headers: auth(),
  });
  assert.equal(verify.statusCode, 400);
  assert.equal(verify.json().error, "private_address");
});

test("bruteforce shield: CodeGate login asks for a Turnstile CAPTCHA after 3 failures", async () => {
  const { TURNSTILE_TEST_KEYS, SITEVERIFY_URL } = await import("../lib/turnstile.js");
  const member = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: auth(),
    payload: { email: "captcha-dev@acme.test", role: "developer" },
  });
  const password = member.json().tempPassword as string;
  // Earlier tests failed logins from 127.0.0.1: start from clean counters so
  // the per-IP CAPTCHA threshold (10) does not kick in here.
  await prisma.authThrottle.deleteMany();
  // A second app with Cloudflare's documented test keys; Cloudflare itself is faked.
  const captchaApp = await buildApp({
    ...loadConfig(),
    TURNSTILE_SITE_KEY: TURNSTILE_TEST_KEYS.siteAlwaysPasses,
    TURNSTILE_SECRET_KEY: TURNSTILE_TEST_KEYS.secretAlwaysPasses,
  });
  await captchaApp.ready();
  const realFetch = globalThis.fetch;
  let cloudflareCalls = 0;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (u === SITEVERIFY_URL) {
      cloudflareCalls++;
      const form = init!.body as URLSearchParams;
      const ok = form.get("secret") === TURNSTILE_TEST_KEYS.secretAlwaysPasses && form.get("response") === TURNSTILE_TEST_KEYS.dummyToken;
      return Response.json({ success: ok, "error-codes": ok ? [] : ["invalid-input-response"] });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  try {
    const login = (payload: Record<string, unknown>) =>
      captchaApp.inject({ method: "POST", url: "/api/v1/auth/login", payload: { email: "captcha-dev@acme.test", ...payload } });
    const wrong = ["not", "the", "password"].join("-");
    assert.equal((await login({ password: wrong })).json().captcha, undefined);
    assert.equal((await login({ password: wrong })).json().captcha, undefined);
    const third = await login({ password: wrong });
    assert.equal(third.json().error, "invalid_credentials");
    assert.deepEqual(third.json().captcha, { provider: "turnstile", siteKey: TURNSTILE_TEST_KEYS.siteAlwaysPasses });

    // Even the right password is refused without a solved challenge…
    const noToken = await login({ password });
    assert.equal(noToken.statusCode, 401);
    assert.equal(noToken.json().error, "captcha_required");
    assert.equal(cloudflareCalls, 0);
    const badToken = await login({ password, captchaToken: "forged-token" });
    assert.equal(badToken.json().error, "captcha_invalid");
    // …and accepted with one; success clears the counter.
    const ok = await login({ password, captchaToken: TURNSTILE_TEST_KEYS.dummyToken });
    assert.equal(ok.statusCode, 200, ok.body);
    assert.equal(cloudflareCalls, 2);
    assert.equal((await login({ password })).statusCode, 200);

    // Without the keys (the main app), no CAPTCHA is ever asked.
    for (let i = 0; i < 3; i++) await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { email: "captcha-dev@acme.test", password: wrong } });
    assert.equal((await app.inject({ method: "POST", url: "/api/v1/auth/login", payload: { email: "captcha-dev@acme.test", password } })).statusCode, 200);
  } finally {
    globalThis.fetch = realFetch;
    await captchaApp.close();
  }
});

test("bruteforce shield: OTP expiry runs in the background and stores no code", async (t) => {
  const { lookup } = await import("node:dns/promises");
  if (!(await lookup("example.com").then(() => true, () => false))) return t.skip("no DNS: the public-origin guard cannot pass");
  const { otpExpiryClock } = await import("../routes/bruteforce.js");
  const tgt = await app.inject({
    method: "POST",
    url: "/api/v1/bruteforce/targets",
    headers: auth(),
    payload: { name: "otp-expiry", origin: "https://example.com" },
  });
  const targetId = tgt.json().target.id as string;
  // Ownership proof is tested elsewhere; here the target is taken as verified.
  await prisma.bruteForceTarget.update({ where: { id: targetId }, data: { verifiedAt: new Date() } });

  const realFetch = globalThis.fetch;
  const realWait = otpExpiryClock.wait;
  const seen: string[] = [];
  let release!: () => void;
  const waited = new Promise<void>((r) => (release = r));
  otpExpiryClock.wait = () => waited; // the test decides when the delay is over
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (u === "https://example.com/api/otp/verify") {
      seen.push(String(init?.body));
      return Response.json({ ok: true }); // still accepted: the code lives too long
    }
    return realFetch(input, init);
  }) as typeof fetch;
  try {
    const payload = {
      targetId,
      testType: "otp_expiry",
      endpoint: "/api/otp/verify",
      testAccount: "qa@example.com",
      validCode: "975310",
      extraFields: { challenge: "ch-secret-77" },
      expiryDelaySeconds: 300,
    };
    const started = await app.inject({ method: "POST", url: "/api/v1/bruteforce/tests", headers: auth(), payload });
    assert.equal(started.statusCode, 202, started.body);
    assert.equal(started.json().test.status, "running");
    const again = await app.inject({ method: "POST", url: "/api/v1/bruteforce/tests", headers: auth(), payload });
    assert.equal(again.json().error, "test_already_running");

    release();
    const id = started.json().test.id as string;
    let row = await prisma.bruteForceTest.findUniqueOrThrow({ where: { id } });
    for (let i = 0; i < 50 && row.status === "running"; i++) {
      await new Promise((r) => setTimeout(r, 100));
      row = await prisma.bruteForceTest.findUniqueOrThrow({ where: { id } });
    }
    assert.equal(row.status, "done");
    assert.equal(row.result, "fail");
    assert.match(row.summary, /encore accepté après 5 min/);
    assert.equal(seen.length, 1);
    assert.match(seen[0]!, /975310/, "the code was sent to the target…");
    const stored = JSON.stringify(row) + JSON.stringify(await prisma.auditEvent.findMany({ where: { resourceId: targetId } }));
    assert.doesNotMatch(stored, /975310|ch-secret-77/, "…but never stored");
  } finally {
    globalThis.fetch = realFetch;
    otpExpiryClock.wait = realWait;
  }
});

test("bruteforce shield: a background test lost with its process is marked interrupted", async () => {
  const target = await prisma.bruteForceTarget.findFirstOrThrow({ where: { name: "staging" } });
  const lost = await prisma.bruteForceTest.create({
    data: {
      targetId: target.id,
      testType: "otp_expiry",
      endpoint: "/otp",
      attempts: 0,
      result: "pending",
      status: "running",
      summary: "Mesure en cours",
      evidence: { dueAt: new Date(Date.now() - 3600_000).toISOString() },
    },
  });
  const res = await app.inject({ method: "GET", url: `/api/v1/bruteforce/tests/${lost.id}`, headers: auth() });
  assert.equal(res.json().test.status, "done");
  assert.equal(res.json().test.result, "warn");
  assert.match(res.json().test.summary, /interrompue/);
});

test("backup shield: job, run report, integrity, restore test, token required", async () => {
  const create = await app.inject({
    method: "POST",
    url: "/api/v1/backups",
    headers: auth(),
    payload: { name: "pg-daily", type: "postgres", frequencyHours: 24 },
  });
  assert.equal(create.statusCode, 201);
  const { backup, reportToken } = create.json();
  assert.ok(reportToken.startsWith("cg_bkp_"));
  const agent = { authorization: `Bearer ${reportToken}` };
  const sha = "b".repeat(64);

  const denied = await app.inject({
    method: "POST",
    url: "/api/v1/backups/agent/run",
    headers: { authorization: "Bearer cg_bkp_nope" },
    payload: {},
  });
  assert.equal(denied.statusCode, 401);

  const run = await app.inject({
    method: "POST",
    url: "/api/v1/backups/agent/run",
    headers: agent,
    payload: {
      finishedAt: new Date().toISOString(),
      status: "success",
      sha256: sha,
      sizeBytes: 5_000_000_000,
      encrypted: true,
      encryptionAlgorithm: "AES-256-GCM",
      inTransit: "tls1.3",
      keyLocation: "external_kms",
      storageLocation: "offsite",
      immutable: true,
      versioning: true,
      separateAccount: true,
      retentionDays: 90,
    },
  });
  assert.equal(run.statusCode, 202);
  assert.equal(run.json().status, "attention", "no integrity re-check nor restore test yet");

  const ok = await app.inject({ method: "POST", url: "/api/v1/backups/agent/verify", headers: agent, payload: { sha256: sha } });
  assert.equal(ok.json().integrityOk, true);

  const now = new Date();
  const restore = await app.inject({
    method: "POST",
    url: "/api/v1/backups/agent/restore-test",
    headers: agent,
    payload: {
      engine: "postgres",
      startedAt: new Date(now.getTime() - 252_000).toISOString(),
      completedAt: now.toISOString(),
      durationSeconds: 252,
      result: "success",
      restoredTables: 30,
      restoredRecords: 1200,
    },
  });
  assert.equal(restore.statusCode, 201);

  const detail = await app.inject({ method: "GET", url: `/api/v1/backups/${backup.id}`, headers: auth() });
  const body = detail.json();
  assert.equal(body.evaluation.score, 100);
  assert.equal(body.evaluation.status, "healthy");
  assert.equal(body.evaluation.ransomwareReady, true);
  assert.equal(body.backup.runs[0].sizeBytes, 5_000_000_000);
  assert.equal(JSON.stringify(body).includes("tokenHash"), false);

  const tampered = await app.inject({
    method: "POST",
    url: "/api/v1/backups/agent/verify",
    headers: agent,
    payload: { sha256: "c".repeat(64) },
  });
  assert.equal(tampered.json().integrityOk, false);
  const report = await app.inject({ method: "GET", url: "/api/v1/reports/backup", headers: auth() });
  assert.equal(report.json().backups[0].status, "critical");
});

test("findings: a verdict is kept per alert, survives re-analysis and rescores", async () => {
  const pr = await prisma.pullRequest.findFirstOrThrow({ where: { repository: { provider: "github" } } });
  const { findingFingerprint } = await import("../analysis/fingerprint.js");
  const code = "const r = eval('1+1');";
  const fingerprint = findingFingerprint({ ruleId: "DANGEROUS_EVAL", title: "", filePath: "src/sandbox.ts" }, code);
  const finding = await prisma.finding.create({
    data: {
      pullRequestId: pr.id,
      type: "sast",
      severity: "high",
      title: "Utilisation de eval / Function dynamique",
      description: "test",
      filePath: "src/sandbox.ts",
      line: 4,
      ruleId: "DANGEROUS_EVAL",
      fingerprint,
    },
  });
  const list = await app.inject({ method: "GET", url: "/api/v1/findings?status=open", headers: auth() });
  assert.ok(list.json().findings.some((f: { id: string }) => f.id === finding.id));

  const fp = await app.inject({
    method: "PATCH",
    url: `/api/v1/findings/${finding.id}`,
    headers: auth(),
    payload: { status: "false_positive", reason: "eval sur une constante de test", category: "wrong_context" },
  });
  assert.equal(fp.statusCode, 200);
  assert.equal(fp.json().pullRequest.riskScore, 0, "a false positive no longer counts");
  const verdict = await prisma.findingFeedback.findFirst({ where: { repositoryId: pr.repositoryId, fingerprint } });
  assert.equal(verdict?.verdict, "false_positive");
  assert.equal(verdict?.note, "eval sur une constante de test");

  const { analyzeDiff } = await import("../analysis/analyzer.js");
  const diffWith = (lines: string[]) =>
    [
      "diff --git a/src/sandbox.ts b/src/sandbox.ts",
      "--- a/src/sandbox.ts",
      "+++ b/src/sandbox.ts",
      `@@ -1,0 +10,${lines.length} @@`,
      ...lines.map((l) => `+${l}`),
    ].join("\n");
  const again = analyzeDiff(diffWith([code]), new Set([fingerprint]));
  assert.equal(again.findings.filter((f) => f.ruleId === "DANGEROUS_EVAL").length, 0, "suppressed even if the line moved");
  assert.equal(again.suppressed.length, 1);
  // A new eval elsewhere in the same file is a different alert: not hidden.
  const other = analyzeDiff(diffWith([code, "const s = eval(userInput);"]), new Set([fingerprint]));
  assert.equal(other.findings.filter((f) => f.ruleId === "DANGEROUS_EVAL").length, 1);

  // Confirmed as real, then the verdict is cleared.
  const confirm = await app.inject({
    method: "PUT",
    url: `/api/v1/findings/${finding.id}/feedback`,
    headers: auth(),
    payload: { verdict: "confirmed" },
  });
  assert.equal(confirm.statusCode, 200);
  assert.equal((await prisma.finding.findUniqueOrThrow({ where: { id: finding.id } })).status, "acknowledged");

  const reopen = await app.inject({
    method: "PATCH",
    url: `/api/v1/findings/${finding.id}`,
    headers: auth(),
    payload: { status: "open" },
  });
  assert.equal(reopen.statusCode, 200);
  const cleared = await app.inject({ method: "DELETE", url: `/api/v1/findings/${finding.id}/feedback`, headers: auth() });
  assert.equal(cleared.statusCode, 204);
  assert.equal(await prisma.findingFeedback.count({ where: { repositoryId: pr.repositoryId, fingerprint } }), 0);

  const quality = await app.inject({ method: "GET", url: "/api/v1/metrics/rule-quality", headers: auth() });
  assert.equal(quality.statusCode, 200);
});

test("linear webhook: signed 'completed' resolves the PR findings", async () => {
  const cfg = await app.inject({ method: "POST", url: "/api/v1/integrations/linear/webhook", headers: auth() });
  assert.equal(cfg.statusCode, 200);
  const { url, secret } = cfg.json();
  const path = new URL(url).pathname;
  const pr = await prisma.pullRequest.findFirstOrThrow({ where: { repository: { provider: "github" } } });
  await prisma.remediationIssue.deleteMany({ where: { pullRequestId: pr.id } });
  await prisma.remediationIssue.create({
    data: { pullRequestId: pr.id, provider: "linear", externalId: "lin-issue-1", identifier: "SEC-1" },
  });
  const open = await prisma.finding.create({
    data: { pullRequestId: pr.id, type: "sast", severity: "medium", title: "x", description: "x", ruleId: "XSS_INNERHTML" },
  });
  const body = JSON.stringify({
    type: "Issue",
    action: "update",
    webhookTimestamp: Date.now(),
    data: { id: "lin-issue-1", state: { type: "completed" } },
  });
  const { createHmac } = await import("node:crypto");
  const sign = (b: string) => createHmac("sha256", secret).update(b).digest("hex");

  const forged = await app.inject({
    method: "POST", url: path, payload: body,
    headers: { "content-type": "application/json", "linear-signature": "0".repeat(64) },
  });
  assert.equal(forged.statusCode, 401);

  const ok = await app.inject({
    method: "POST", url: path, payload: body,
    headers: { "content-type": "application/json", "linear-signature": sign(body) },
  });
  assert.equal(ok.statusCode, 202);
  assert.equal(ok.json().status, "done");
  assert.equal((await prisma.finding.findUniqueOrThrow({ where: { id: open.id } })).status, "resolved");
});

test("maintenance: cron auth, missing backup + silent agent alert once", async () => {
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/cron/maintenance" })).statusCode, 401);
  const ok = await app.inject({
    method: "GET",
    url: "/api/v1/cron/maintenance",
    headers: { authorization: `Bearer ${process.env.CRON_SECRET}` },
  });
  assert.equal(ok.statusCode, 200);

  const { runMaintenance } = await import("../lib/maintenance.js");
  const later = new Date(Date.now() + 3 * 24 * 3600_000);
  const first = await runMaintenance(loadConfig(), later);
  assert.ok(first.alerts.missingBackups >= 1, "backup reported 'now' is late 3 days later");
  assert.ok(first.alerts.silentAgents >= 1, "agent reported 'now' is silent 3 days later");
  const second = await runMaintenance(loadConfig(), later);
  assert.equal(second.alerts.missingBackups + second.alerts.silentAgents, 0, "alerts fire once");
  assert.ok(await prisma.auditEvent.count({ where: { action: "backup.missing" } }));
});

test("approvals: agent action waits for a human, then is allowed", async () => {
  const repo = await prisma.repository.findFirstOrThrow({ where: { provider: "github" } });
  const ask = () =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/guard",
      headers: auth(),
      payload: { repositoryId: repo.id, permission: "run_shell", target: "rm -rf build", agentId: "cursor" },
    });
  const first = await ask();
  assert.equal(first.json().decision, "require_approval");
  const approvalId = first.json().approvalId;
  assert.ok(approvalId);
  assert.equal((await ask()).json().approvalId, approvalId, "a retry reuses the same request");

  const poll = await app.inject({ method: "GET", url: `/api/v1/agent/approvals/${approvalId}`, headers: auth() });
  assert.equal(poll.json().status, "pending");
  const pending = await app.inject({ method: "GET", url: "/api/v1/approvals?status=pending", headers: auth() });
  assert.ok(pending.json().approvals.some((a: { id: string }) => a.id === approvalId));

  const ok = await app.inject({
    method: "POST",
    url: `/api/v1/approvals/${approvalId}/decision`,
    headers: auth(),
    payload: { decision: "approve" },
  });
  assert.equal(ok.json().status, "approved");
  assert.equal((await ask()).json().decision, "allow");
  const again = await app.inject({
    method: "POST",
    url: `/api/v1/approvals/${approvalId}/decision`,
    headers: auth(),
    payload: { decision: "deny" },
  });
  assert.equal(again.statusCode, 409);
});

test("members: role change, deactivation, last-owner and self guards", async () => {
  const inv = await app.inject({
    method: "POST",
    url: "/api/v1/organization/members",
    headers: auth(),
    payload: { email: "dev2@acme.test", role: "developer" },
  });
  assert.equal(inv.statusCode, 201);
  const devId = inv.json().user.id;
  const promote = await app.inject({
    method: "PATCH", url: `/api/v1/organization/members/${devId}`, headers: auth(), payload: { role: "security_manager" },
  });
  assert.equal(promote.json().member.role, "security_manager");
  const off = await app.inject({
    method: "PATCH", url: `/api/v1/organization/members/${devId}`, headers: auth(), payload: { active: false },
  });
  assert.equal(off.json().member.active, false);
  const login = await app.inject({
    method: "POST", url: "/api/v1/auth/login", payload: { email: "dev2@acme.test", password: inv.json().tempPassword },
  });
  assert.equal(login.statusCode, 403, "deactivated member cannot sign in");

  const owner = await prisma.user.findFirstOrThrow({ where: { email: "owner@acme.test" } });
  const self = await app.inject({
    method: "PATCH", url: `/api/v1/organization/members/${owner.id}`, headers: auth(), payload: { role: "viewer" },
  });
  assert.equal(self.statusCode, 409);
});

test("secrets: guided revocation and proof of remediation", async () => {
  const pr = await prisma.pullRequest.findFirstOrThrow({ where: { repository: { provider: "github" } } });
  const secret = await prisma.secretFinding.create({
    data: { pullRequestId: pr.id, secretType: "aws_access_key_id", location: "src/x.ts:3", maskedPreview: "AKIA…WXYZ", severity: "critical" },
  });
  const guide = await app.inject({ method: "GET", url: `/api/v1/secrets/${secret.id}/revocation`, headers: auth() });
  assert.equal(guide.json().guide.provider, "AWS");
  assert.ok(guide.json().guide.steps.length >= 4);
  const revoked = await app.inject({ method: "POST", url: `/api/v1/secrets/${secret.id}/revoked`, headers: auth() });
  assert.equal(revoked.statusCode, 200);
  const row = await prisma.secretFinding.findUniqueOrThrow({ where: { id: secret.id } });
  assert.ok(row.revokedAt);
  assert.notEqual(revoked.json().pullRequest.status, "blocked", "a revoked secret no longer blocks");
});

test("gitlab api: private instance refused", async () => {
  const res = await app.inject({
    method: "PUT",
    url: "/api/v1/integrations/gitlab/api",
    headers: auth(),
    payload: { baseUrl: "https://localhost", accessToken: "glpat-0123456789abcdef" },
  });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, "private_address");
});

test("platform: GitHub App manifest flow is operator-only and stores credentials", async () => {
  const status = await app.inject({ method: "GET", url: "/api/v1/platform/github-app", headers: auth() });
  assert.equal(status.json().configured, false);
  assert.equal(status.json().canConfigure, true, "owner of the first organization operates the platform");

  const start = await app.inject({
    method: "POST",
    url: "/api/v1/platform/github-app/manifest",
    headers: auth(),
    payload: { name: "CodeGate Test App" },
  });
  assert.equal(start.statusCode, 200);
  assert.match(start.json().action, /^https:\/\/github\.com\/settings\/apps\/new\?state=/);
  const manifest = JSON.parse(start.json().manifest);
  assert.match(manifest.hook_attributes.url, /\/webhooks\/github$/);
  assert.deepEqual(manifest.default_permissions, {
    contents: "read", metadata: "read", pull_requests: "write", checks: "write",
    // Remediation tickets from the Vulnerability Hub (GitHub Issues).
    issues: "write",
  });

  // Another organization's owner is not the operator.
  const other = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { email: "other-owner@beta.test", password: "supersecret-password", name: "O", organizationName: "Beta", acceptTerms: true },
  });
  const otherAuth = { authorization: `Bearer ${other.json().token}` };
  const denied = await app.inject({
    method: "POST", url: "/api/v1/platform/github-app/manifest", headers: otherAuth, payload: { name: "Hijack" },
  });
  assert.equal(denied.statusCode, 403);

  const forged = await app.inject({
    method: "POST", url: "/api/v1/platform/github-app/complete", headers: auth(),
    payload: { code: "0123456789abcdef", state: "not-a-valid-state-token-at-all" },
  });
  assert.equal(forged.statusCode, 400);

  // Credentials saved by the flow are read back, encrypted at rest.
  const { writePlatformSetting } = await import("../lib/platform.js");
  const { GITHUB_APP_SETTING, getGithubSettings, resetGithubAppCache } = await import("../lib/github.js");
  await writePlatformSetting(
    GITHUB_APP_SETTING,
    { appId: "123", slug: "codegate-test", privateKey: ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" "), webhookSecret: "whsec", clientId: "c", clientSecret: "s", owner: null },
    process.env.ENCRYPTION_KEY!,
    (await prisma.user.findFirstOrThrow({ where: { email: "owner@acme.test" } })).id,
  );
  resetGithubAppCache();
  const row = await prisma.platformSetting.findUniqueOrThrow({ where: { key: GITHUB_APP_SETTING } });
  assert.equal(row.valueEncrypted.includes("whsec"), false, "stored encrypted");
  const settings = await getGithubSettings(loadConfig());
  assert.equal(settings?.slug, "codegate-test");
  await prisma.platformSetting.deleteMany({});
  resetGithubAppCache();
});

test("repository scans: pick a repo, guard rails, auto-scan toggle", async () => {
  const repo = await prisma.repository.findFirstOrThrow({ where: { provider: "github" } });
  await prisma.repository.update({ where: { id: repo.id }, data: { installationId: null } });
  const blocked = await app.inject({ method: "POST", url: `/api/v1/repositories/${repo.id}/scans`, headers: auth() });
  assert.equal(blocked.statusCode, 409);
  assert.equal(blocked.json().error, "github_not_installed");

  const list = await app.inject({ method: "GET", url: "/api/v1/repositories", headers: auth() });
  const row = list.json().repositories.find((r: { id: string }) => r.id === repo.id);
  assert.equal(row.scannable, false);
  assert.equal(row.autoScan, true);

  const off = await app.inject({
    method: "PATCH", url: `/api/v1/repositories/${repo.id}`, headers: auth(), payload: { autoScan: false },
  });
  assert.equal(off.json().autoScan, false);

  const { createScan } = await import("../lib/repo-scan.js");
  const a = await createScan({ repositoryId: repo.id, organizationId: repo.organizationId, trigger: "manual" });
  const b = await createScan({ repositoryId: repo.id, organizationId: repo.organizationId, trigger: "manual" });
  assert.equal(b.id, a.id, "a scan already queued is reused");
  const scans = await app.inject({ method: "GET", url: "/api/v1/scans", headers: auth() });
  assert.equal(scans.json().scans[0].id, a.id);
  const detail = await app.inject({ method: "GET", url: `/api/v1/scans/${a.id}`, headers: auth() });
  assert.equal(detail.json().scan.status, "queued");
});

test("pull requests: problems counted apart from analysed deps, project filter, open PRs guard", async () => {
  const pr = await prisma.pullRequest.findFirstOrThrow({ where: { repository: { provider: "github" } } });
  await prisma.dependency.createMany({
    data: [
      { pullRequestId: pr.id, ecosystem: "npm", name: "zod", version: "^4.6.7", trustScore: 80, riskLevel: "low" },
      { pullRequestId: pr.id, ecosystem: "npm", name: "fastify", version: "^5.12.8", trustScore: 80, riskLevel: "low" },
    ],
  });
  const list = await app.inject({ method: "GET", url: `/api/v1/pull-requests?repositoryId=${pr.repositoryId}`, headers: auth() });
  const row = list.json().pullRequests.find((p: { id: string }) => p.id === pr.id);
  assert.equal(row.counts.dependencies, 0, "safe dependencies are not problems");
  assert.ok(row.counts.dependenciesAnalyzed >= 2);
  assert.ok(list.json().pullRequests.every((p: { repositoryId: string }) => p.repositoryId === pr.repositoryId));

  const other = await app.inject({ method: "GET", url: "/api/v1/pull-requests?repositoryId=00000000-0000-0000-0000-000000000000", headers: auth() });
  assert.equal(other.json().pullRequests.length, 0);

  await prisma.repository.update({ where: { id: pr.repositoryId }, data: { installationId: null } });
  const open = await app.inject({ method: "GET", url: `/api/v1/repositories/${pr.repositoryId}/open-pull-requests`, headers: auth() });
  assert.equal(open.statusCode, 409);
  assert.equal(open.json().error, "github_not_installed");
});

test("rgpd: export without secrets, then erase the organization", async () => {
  const exp = await app.inject({ method: "GET", url: "/api/v1/organization/export", headers: auth() });
  assert.equal(exp.statusCode, 200);
  const text = exp.body;
  for (const forbidden of ["passwordHash", "mfaSecret", "agentTokenHash", "tokenHash", "apiKeyEncrypted", "webhookSecretEncrypted"]) {
    assert.equal(text.includes(forbidden), false, `${forbidden} must not be exported`);
  }
  assert.ok(exp.json().users.length >= 1);

  const wrong = await app.inject({
    method: "DELETE", url: "/api/v1/organization", headers: auth(), payload: { confirmName: "acme" },
  });
  assert.equal(wrong.statusCode, 400);
  const erased = await app.inject({
    method: "DELETE", url: "/api/v1/organization", headers: auth(), payload: { confirmName: "Acme" },
  });
  assert.equal(erased.statusCode, 204);
  assert.equal(await prisma.organization.count({ where: { name: "Acme" } }), 0);
  assert.equal(await prisma.user.count({ where: { email: "owner@acme.test" } }), 0);
});

test("email: verification, forgotten password (sessions revoked), invitation", async () => {
  const { setMailTransport } = await import("../lib/mailer.js");
  const outbox: { to: string; tag: string; text: string }[] = [];
  setMailTransport(async (m) => {
    outbox.push({ to: m.to, tag: m.tag, text: m.text });
    return { sent: true, id: `it-${outbox.length}` };
  });
  const linkToken = (tag: string, to: string) => {
    const mail = [...outbox].reverse().find((m) => m.tag === tag && m.to === to);
    assert.ok(mail, `a ${tag} email went to ${to}`);
    const m = /#token=([A-Za-z0-9_-]+)/.exec(mail.text);
    assert.ok(m, "the link carries the token in the URL fragment");
    return m[1]!;
  };
  try {
    // 1. Signup sends a verification link; the account starts unverified.
    const signup = await app.inject({
      method: "POST",
      url: "/api/v1/auth/signup",
      payload: { email: "mail@acme-mail.test", password: "first-password-123", name: "Mia", organizationName: "MailCo", acceptTerms: true },
    });
    assert.equal(signup.statusCode, 201);
    assert.equal(signup.json().verificationSent, true);
    const session = signup.json().token as string;
    const me = () => app.inject({ method: "GET", url: "/api/v1/me", headers: { authorization: `Bearer ${session}` } });
    assert.equal((await me()).json().user.emailVerified, false);

    const verifyToken = linkToken("verify_email", "mail@acme-mail.test");
    const bad = await app.inject({ method: "POST", url: "/api/v1/auth/verify-email", payload: { token: "x".repeat(43) } });
    assert.equal(bad.statusCode, 400);
    const ok = await app.inject({ method: "POST", url: "/api/v1/auth/verify-email", payload: { token: verifyToken } });
    assert.equal(ok.statusCode, 200);
    assert.equal((await me()).json().user.emailVerified, true);
    const reused = await app.inject({ method: "POST", url: "/api/v1/auth/verify-email", payload: { token: verifyToken } });
    assert.equal(reused.statusCode, 400, "single use");
    // Only the hash is stored.
    const stored = await prisma.authToken.findMany({ select: { tokenHash: true } });
    assert.ok(stored.every((t) => t.tokenHash !== verifyToken && /^[0-9a-f]{64}$/.test(t.tokenHash)));

    // 2. Forgot password: same answer for unknown addresses, no email sent.
    const before = outbox.length;
    const unknown = await app.inject({ method: "POST", url: "/api/v1/auth/forgot-password", payload: { email: "nobody@acme-mail.test" } });
    assert.equal(unknown.statusCode, 202);
    assert.equal(outbox.length, before, "no email for an unknown address");
    const known = await app.inject({ method: "POST", url: "/api/v1/auth/forgot-password", payload: { email: "MAIL@acme-mail.test " } });
    assert.equal(known.statusCode, 202);
    assert.deepEqual(known.json(), unknown.json(), "indistinguishable answers");
    const resetToken = linkToken("reset_password", "mail@acme-mail.test");

    // Sessions are second-precision: let the current one become "older".
    await new Promise((r) => setTimeout(r, 1100));
    const reset = await app.inject({
      method: "POST",
      url: "/api/v1/auth/reset-password",
      payload: { token: resetToken, password: "second-password-456" },
    });
    assert.equal(reset.statusCode, 200);
    assert.equal((await me()).statusCode, 401, "existing sessions are logged out");
    assert.ok(outbox.some((m) => m.tag === "password_changed" && m.to === "mail@acme-mail.test"));
    const again = await app.inject({
      method: "POST",
      url: "/api/v1/auth/reset-password",
      payload: { token: resetToken, password: "third-password-789" },
    });
    assert.equal(again.statusCode, 400, "reset link is single use");
    const oldLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "mail@acme-mail.test", password: "first-password-123" },
    });
    assert.equal(oldLogin.statusCode, 401);
    const login = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: "mail@acme-mail.test", password: "second-password-456" },
    });
    assert.equal(login.statusCode, 200);
    const owner = login.json().token as string;
    const meNew = await app.inject({ method: "GET", url: "/api/v1/me", headers: { authorization: `Bearer ${owner}` } });
    assert.equal(meNew.statusCode, 200, "a session opened after the reset works");

    // 3. Invitation: an activation link instead of a temporary password.
    const invite = await app.inject({
      method: "POST",
      url: "/api/v1/organization/members",
      headers: { authorization: `Bearer ${owner}` },
      payload: { email: "newdev@acme-mail.test", role: "developer" },
    });
    assert.equal(invite.statusCode, 201);
    assert.equal(invite.json().inviteSent, true);
    assert.equal(invite.json().tempPassword, undefined, "no password travels through the inviter");
    const inviteToken = linkToken("invite", "newdev@acme-mail.test");
    const accept = await app.inject({
      method: "POST",
      url: "/api/v1/auth/accept-invite",
      payload: { token: inviteToken, password: "invitee-password-1", name: "New Dev" },
    });
    assert.equal(accept.statusCode, 200);
    const invitee = await app.inject({
      method: "GET",
      url: "/api/v1/me",
      headers: { authorization: `Bearer ${accept.json().token}` },
    });
    assert.equal(invitee.json().user.name, "New Dev");
    assert.equal(invitee.json().user.emailVerified, true);
    assert.equal(invitee.json().user.role, "developer");
    const replay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/accept-invite",
      payload: { token: inviteToken, password: "attacker-password-1" },
    });
    assert.equal(replay.statusCode, 400, "invite link is single use");
  } finally {
    setMailTransport(null);
  }
});

test("signup requires accepting the terms, and records which version", async () => {
  const base = { email: "terms@acme-terms.test", password: "terms-password-1234", name: "T", organizationName: "Terms Co" };
  const refused = await app.inject({ method: "POST", url: "/api/v1/auth/signup", payload: base });
  assert.equal(refused.statusCode, 400);
  const ok = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { ...base, acceptTerms: true, termsVersion: "2026-11-05" },
  });
  assert.equal(ok.statusCode, 201);
  const user = await prisma.user.findUniqueOrThrow({ where: { email: base.email } });
  assert.equal(user.termsVersion, "2026-11-05");
  assert.ok(user.termsAcceptedAt);
});

// ─── Extension plateforme, phases C et D ─────────────────────────────────

/** A fresh organization and its owner (each test below owns its data). */
async function newOrg(slug: string) {
  // The whole suite signs up from 127.0.0.1: reset the per-address signup
  // throttle (its own behaviour is tested above).
  await prisma.authThrottle.deleteMany({});
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { email: `owner@${slug}.test`, password: "phase-cd-password-123", name: "Owner", organizationName: `Org ${slug}`, acceptTerms: true },
  });
  assert.equal(res.statusCode, 201, res.body);
  const user = await prisma.user.findUniqueOrThrow({ where: { email: `owner@${slug}.test` } });
  return { headers: { authorization: `Bearer ${res.json().token as string}` }, organizationId: user.organizationId, userId: user.id };
}

test("detection: brute force then success opens one incident, a re-run extends it, behaviour rule on a new address", async () => {
  const org = await newOrg("it-detect");
  const now = Date.now();
  const at = (minutesAgo: number) => new Date(now - minutesAgo * 60_000);
  const base = { organizationId: org.organizationId, source: "idp", severity: "info" as const };

  // AUTH-001: 10 failures then a success, same address and account.
  await prisma.securityEvent.createMany({
    data: [
      ...Array.from({ length: 10 }, (_, i) => ({ ...base, eventTime: at(8 - i * 0.5), eventType: "authentication_failed", outcome: "failure", sourceIp: "203.0.113.50", userRef: "ana" })),
      { ...base, eventTime: at(2), eventType: "authentication_success", outcome: "success", sourceIp: "203.0.113.50", userRef: "ana" },
      // BEHAV-001: bob always logs in from one address… then from a new one.
      ...Array.from({ length: 6 }, (_, i) => ({ ...base, eventTime: at(60 * 24 * (i + 1)), eventType: "authentication_success", outcome: "success", sourceIp: "198.51.100.1", userRef: "bob" })),
      { ...base, eventTime: at(5), eventType: "authentication_success", outcome: "success", sourceIp: "192.0.2.77", userRef: "bob" },
    ],
  });
  const run = await app.inject({ method: "POST", url: "/api/v1/detection/run", headers: org.headers });
  assert.equal(run.statusCode, 200);
  const list = async () => (await app.inject({ method: "GET", url: "/api/v1/incidents", headers: org.headers })).json().incidents as { id: string; ruleCode: string; eventCount: number }[];
  let incidents = await list();
  const brute = incidents.filter((i) => i.ruleCode === "AUTH-001");
  assert.equal(brute.length, 1);
  assert.equal(brute[0]!.eventCount, 11);
  assert.equal(incidents.filter((i) => i.ruleCode === "BEHAV-001").length, 1, "new address for bob");

  // Same events again: nothing new.
  const again = (await app.inject({ method: "POST", url: "/api/v1/detection/run", headers: org.headers })).json();
  assert.deepEqual(again, { opened: 0, extended: 0 });

  // Another success for the same group does not open a duplicate.
  await prisma.securityEvent.create({ data: { ...base, eventTime: at(1), eventType: "authentication_success", outcome: "success", sourceIp: "203.0.113.50", userRef: "ana" } });
  assert.equal((await app.inject({ method: "POST", url: "/api/v1/detection/run", headers: org.headers })).json().opened, 0);
  incidents = await list();
  assert.equal(incidents.filter((i) => i.ruleCode === "AUTH-001").length, 1);

  // Closing needs a conclusion.
  const noReason = await app.inject({ method: "PATCH", url: `/api/v1/incidents/${brute[0]!.id}`, headers: org.headers, payload: { status: "closed" } });
  assert.equal(noReason.statusCode, 422);
  const closed = await app.inject({ method: "PATCH", url: `/api/v1/incidents/${brute[0]!.id}`, headers: org.headers, payload: { status: "closed", resolution: "Connexion confirmée par la titulaire." } });
  assert.equal(closed.statusCode, 200);

  // Behavioural rule definitions are accepted for custom rules.
  const custom = await app.inject({
    method: "POST",
    url: "/api/v1/detection-rules",
    headers: org.headers,
    payload: { code: "ITB-1", name: "Hôte nouveau", severity: "low", definition: { kind: "novelty", match: { eventType: "authentication_success" }, field: "hostRef", windowMinutes: 60, baselineDays: 30, minBaseline: 3, groupBy: ["userRef"] } },
  });
  assert.equal(custom.statusCode, 201, custom.body);

  // Ingestion (last: it starts a detection in the background). An event type no
  // rule uses, and an invalid entry reported by index.
  const ingest = await app.inject({
    method: "POST",
    url: "/api/v1/events",
    headers: org.headers,
    payload: { format: "codegate", payload: { events: [{ timestamp: at(1).toISOString(), source: "app", type: "file_read", user: "zoe" }, { type: "missing_source" }] } },
  });
  assert.equal(ingest.statusCode, 202);
  assert.equal(ingest.json().accepted, 1);
  assert.equal(ingest.json().rejectedCount, 1);
});

test("compliance: measured controls cannot be self-attested, organisational ones can, with a bounded review", async () => {
  const org = await newOrg("it-compliance");
  const list = await app.inject({ method: "GET", url: "/api/v1/compliance", headers: org.headers });
  assert.equal(list.statusCode, 200);
  assert.ok((list.json().frameworks as { id: string }[]).some((f) => f.id === "iso27001"));
  const detail = async () =>
    (await app.inject({ method: "GET", url: "/api/v1/compliance/iso27001", headers: org.headers })).json().framework.controls as { code: string; manual?: boolean; status: string }[];
  const controls = await detail();
  const measured = controls.find((c) => !c.manual)!;
  assert.ok(measured);
  assert.equal(controls.find((c) => c.code === "A.6.3")?.status, "not_assessed", "never compliant by default");

  const put = (code: string, payload: Record<string, unknown>) =>
    app.inject({ method: "PUT", url: `/api/v1/compliance/iso27001/controls/${encodeURIComponent(code)}`, headers: org.headers, payload });
  assert.equal((await put(measured.code, { status: "compliant" })).statusCode, 422);
  assert.equal((await put(measured.code, { status: "not_applicable", note: "Hors périmètre" })).statusCode, 200);
  const far = new Date(Date.now() + 3 * 365 * 86_400_000).toISOString();
  assert.equal((await put("A.6.3", { status: "compliant", reviewBy: far })).statusCode, 422);
  assert.equal((await put("A.6.3", { status: "compliant", evidenceUrl: "https://intranet.example.com/formation-2026" })).statusCode, 200);
  const after = await detail();
  assert.equal(after.find((c) => c.code === "A.6.3")?.status, "compliant");
  assert.equal(after.find((c) => c.code === measured.code)?.status, "not_applicable");
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/compliance/nope", headers: org.headers })).statusCode, 404);
});

test("cloud posture: a Prowler report becomes cloud assets and hub entries, replaced by the next import", async () => {
  const org = await newOrg("it-prowler");
  const finding = (code: string, uid: string, status = "FAIL") => ({
    status_code: status,
    severity: "High",
    metadata: { event_code: code },
    finding_info: { title: code },
    resources: [{ uid, type: "AwsS3Bucket", region: "eu-west-3" }],
    cloud: { provider: "aws", account: { uid: "111122223333", name: "it" } },
  });
  const upload = (items: unknown[]) => app.inject({ method: "POST", url: "/api/v1/cloud/prowler-import", headers: org.headers, payload: { report: JSON.stringify(items) } });
  const first = await upload([finding("s3_bucket_public_access", "arn:aws:s3:::it-a"), finding("s3_bucket_default_encryption", "arn:aws:s3:::it-b"), finding("iam_root_mfa_enabled", "root", "PASS")]);
  assert.equal(first.statusCode, 200, first.body);
  assert.equal(first.json().failed, 2);
  assert.equal(first.json().passed, 1);
  const active = async () => (await app.inject({ method: "GET", url: "/api/v1/vulnerabilities?source=cloud", headers: org.headers })).json().total as number;
  assert.equal(await active(), 2);
  const second = await upload([finding("s3_bucket_public_access", "arn:aws:s3:::it-a")]);
  assert.equal(second.statusCode, 200);
  assert.equal(await active(), 1, "what the new report no longer lists is fixed");
  assert.equal((await upload([{ hello: 1 }])).statusCode, 422);
});

test("web shield phase D: active scan guard rails and one-shot approval, ZAP import scoped to the target", async () => {
  const org = await newOrg("it-dast");
  const created = await app.inject({ method: "POST", url: "/api/v1/scan-targets", headers: org.headers, payload: { name: "App", origin: "https://app.it-dast.example.com" } });
  assert.equal(created.statusCode, 201, created.body);
  const id = created.json().target.id as string;
  const active = () => app.inject({ method: "POST", url: `/api/v1/scan-targets/${id}/active-scans`, headers: org.headers });
  assert.equal((await active()).json().error, "target_not_verified");

  // Ownership proven (DNS / file proof is covered elsewhere): production ⇒ approval.
  await prisma.scanTarget.update({ where: { id }, data: { verifiedAt: new Date(), verifiedBy: "dns" } });
  const asked = await active();
  assert.equal(asked.statusCode, 202);
  const approvalId = asked.json().approvalId as string;
  assert.ok(approvalId);
  assert.equal((await active()).json().approvalId, approvalId, "a pending request is reused");
  const pending = (await app.inject({ method: "GET", url: "/api/v1/approvals?status=pending", headers: org.headers })).json().approvals as { id: string; kind: string }[];
  assert.equal(pending.find((a) => a.id === approvalId)?.kind, "active_scan");
  // An approval already used allows nothing more: the next request is a new one.
  await prisma.approvalRequest.update({ where: { id: approvalId }, data: { status: "approved", decidedAt: new Date() } });
  const next = await active();
  assert.notEqual(next.json().approvalId, approvalId);
  const denied = await app.inject({ method: "POST", url: `/api/v1/approvals/${next.json().approvalId}/decision`, headers: org.headers, payload: { decision: "deny", reason: "pas en période de soldes" } });
  assert.equal(denied.json().status, "denied");
  assert.equal(await prisma.webScan.count({ where: { targetId: id, mode: "active" } }), 0, "nothing ran without an approval");

  // Staging starts directly — but still inside its scan window.
  const h = new Date().getUTCHours();
  await app.inject({ method: "PATCH", url: `/api/v1/scan-targets/${id}`, headers: org.headers, payload: { environment: "staging", windowStartHour: (h + 2) % 24, windowEndHour: (h + 3) % 24 } });
  const outside = await active();
  assert.equal(outside.statusCode, 409);
  assert.equal(outside.json().error, "outside_scan_window");

  // ZAP report: only the target's origin counts.
  const zap = (site: string, alerts: unknown[]) =>
    app.inject({ method: "POST", url: `/api/v1/scan-targets/${id}/zap-import`, headers: org.headers, payload: { report: JSON.stringify({ "@version": "2.15.0", site: [{ "@name": site, alerts }] }) } });
  const xss = { pluginid: "40012", alert: "Cross Site Scripting (Reflected)", riskcode: "3", confidence: "2", desc: "<p>XSS</p>", solution: "<p>Encode</p>", cweid: "79", instances: [{ uri: "https://app.it-dast.example.com/search?q=x", method: "GET", param: "q" }] };
  const imported = await zap("https://app.it-dast.example.com", [xss, { ...xss, pluginid: "10021", riskcode: "0" }]);
  assert.equal(imported.statusCode, 200, imported.body);
  assert.equal(imported.json().alerts, 1);
  assert.equal(imported.json().created, 1);
  const webVulns = async () => (await app.inject({ method: "GET", url: "/api/v1/vulnerabilities?source=web", headers: org.headers })).json().total as number;
  assert.equal(await webVulns(), 1);
  const other = await zap("https://elsewhere.example.org", [xss]);
  assert.equal(other.statusCode, 422);
  assert.equal(other.json().error, "origin_mismatch");
  assert.equal(await webVulns(), 1, "a report of another site changes nothing");
  const clean = await zap("https://app.it-dast.example.com", []);
  assert.equal(clean.json().fixed, 1);
  assert.equal(await webVulns(), 0);
  assert.equal((await app.inject({ method: "POST", url: `/api/v1/scan-targets/${id}/zap-import`, headers: org.headers, payload: { report: "{}" } })).statusCode, 422);
});

test("remediation PR: planned for a vulnerable npm dependency on GitHub, one approval per PR", async () => {
  const org = await newOrg("it-fixpr");
  const repo = await prisma.repository.create({ data: { organizationId: org.organizationId, provider: "github", externalId: "it-fixpr-1", name: "it-fixpr/app", installationId: 4242n } });
  const asset = await prisma.asset.create({ data: { organizationId: org.organizationId, type: "repository", name: repo.name, externalKey: `repository:${repo.id}`, repositoryId: repo.id } });
  const vuln = (fingerprint: string, sourceRef: Record<string, unknown>) =>
    prisma.vulnerability.create({
      data: {
        organizationId: org.organizationId,
        assetId: asset.id,
        fingerprint,
        source: "repo_scan",
        scopeKey: repo.id,
        category: "dependency",
        ruleId: "DEPENDENCY_VULNERABLE",
        title: `Dépendance vulnérable : ${String(sourceRef.name)}`,
        severity: "high",
        priorityScore: 70,
        priorityDetail: [],
        sourceRef: sourceRef as never,
      },
    });
  const npm = await vuln("it-fixpr-npm", { repositoryId: repo.id, ecosystem: "npm", name: "lodash", version: "4.17.11", fixedVersion: "4.17.21" });
  const pypi = await vuln("it-fixpr-pypi", { repositoryId: repo.id, ecosystem: "pypi", name: "requests", version: "2.0.0", fixedVersion: "2.31.0" });
  const cargo = await vuln("it-fixpr-cargo", { repositoryId: repo.id, ecosystem: "crates.io", name: "openssl", version: "0.10.0", fixedVersion: "0.10.55" });

  const plan = (await app.inject({ method: "GET", url: `/api/v1/vulnerabilities/${npm.id}/fix-pr`, headers: org.headers })).json();
  assert.equal(plan.available, true);
  assert.deepEqual([plan.plan.package, plan.plan.from, plan.plan.to, plan.plan.branch], ["lodash", "4.17.11", "4.17.21", "codegate/fix-lodash-4.17.21"]);
  // PyPI (any case) is planned too; the manifest is found when the PR is opened.
  const pypiPlan = (await app.inject({ method: "GET", url: `/api/v1/vulnerabilities/${pypi.id}/fix-pr`, headers: org.headers })).json();
  assert.equal(pypiPlan.available, true);
  assert.equal(pypiPlan.plan.to, "2.31.0");
  const refused = (await app.inject({ method: "GET", url: `/api/v1/vulnerabilities/${cargo.id}/fix-pr`, headers: org.headers })).json();
  assert.deepEqual(refused, { available: false, reason: "ecosystem_not_supported" });
  assert.equal((await app.inject({ method: "POST", url: `/api/v1/vulnerabilities/${cargo.id}/fix-pr`, headers: org.headers })).statusCode, 409);

  const ask = () => app.inject({ method: "POST", url: `/api/v1/vulnerabilities/${npm.id}/fix-pr`, headers: org.headers });
  const first = await ask();
  assert.equal(first.statusCode, 202);
  assert.equal((await ask()).json().approvalId, first.json().approvalId, "pending request reused");
  const denied = await app.inject({ method: "POST", url: `/api/v1/approvals/${first.json().approvalId}/decision`, headers: org.headers, payload: { decision: "deny", reason: "montée de version majeure à planifier" } });
  assert.equal(denied.json().status, "denied");
  const second = await ask();
  assert.notEqual(second.json().approvalId, first.json().approvalId, "a denied request does not block a new one");
  const stored = await prisma.approvalRequest.findUniqueOrThrow({ where: { id: second.json().approvalId } });
  assert.equal(stored.kind, "remediation_pr");
  assert.equal((stored.detail as { to?: string }).to, "4.17.21");
  assert.equal((await prisma.vulnerability.findUniqueOrThrow({ where: { id: npm.id } })).fixPrUrl, null, "nothing opened without approval");

  // Another organization sees nothing.
  const other = await newOrg("it-fixpr-other");
  assert.equal((await app.inject({ method: "GET", url: `/api/v1/vulnerabilities/${npm.id}/fix-pr`, headers: other.headers })).statusCode, 404);
});

test("kubernetes admission: Kyverno policies in Audit by default, Enforce on request", async () => {
  const org = await newOrg("it-kyverno");
  const audit = await app.inject({ method: "GET", url: "/api/v1/iac/admission-policies", headers: org.headers });
  assert.equal(audit.statusCode, 200);
  assert.match(audit.headers["content-type"] as string, /yaml/);
  assert.equal(audit.body.match(/^kind: ClusterPolicy$/gm)?.length, 6);
  assert.ok(!audit.body.includes("validationFailureAction: Enforce"));
  const enforce = await app.inject({ method: "GET", url: "/api/v1/iac/admission-policies?mode=enforce", headers: org.headers });
  assert.equal(enforce.body.match(/validationFailureAction: Enforce/g)?.length, 6);
  const json = await app.inject({ method: "GET", url: "/api/v1/iac/admission-policies?format=json", headers: org.headers });
  assert.equal(json.json().policies.length, 6);
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/iac/admission-policies" })).statusCode, 401);
});

test("hub proof: per-source assurance, to-confirm view, human validation, mitigation, replay guards, environments", async () => {
  const { syncVulnerabilities } = await import("../lib/vuln-hub.js");
  const { webVulnItems } = await import("../lib/web-scan.js");
  const org = await newOrg("it-proof");
  const asset = await prisma.asset.create({
    data: { organizationId: org.organizationId, type: "url", name: "dev app", externalKey: "it-proof-url", environment: "development", internetFacing: true },
  });
  const finding = (checkId: string, category: "headers" | "dast", severity: "medium" | "high", subject: string, evidence: string) =>
    ({ checkId, category, severity, title: checkId, detail: "d", recommendation: "r", subject, evidence });
  await syncVulnerabilities({
    assetId: asset.id,
    source: "web",
    scopeKey: "it-proof-target",
    items: webVulnItems(
      [
        finding("web.csp_missing", "headers", "medium", "content-security-policy", "pas d'en-tête CSP"),
        finding("DAST_REFLECTED_XSS", "dast", "high", "/search?q=", "GET /search?q=<marqueur> → 200"),
      ],
      "it-proof-missing-target",
      "scan-1",
    ),
  });
  const list = async (query: string) =>
    (await app.inject({ method: "GET", url: `/api/v1/vulnerabilities?${query}`, headers: org.headers })).json() as { total: number; vulnerabilities: { id: string; ruleId: string; assurance: string; confidence: number; priorityDetail: { factor: string }[] }[] };

  // Observed header: verified; reflected marker: likely, so it waits in "to confirm".
  const all = (await list("status=active")).vulnerabilities;
  const csp = all.find((v) => v.ruleId === "web.csp_missing")!;
  const xss = all.find((v) => v.ruleId === "DAST_REFLECTED_XSS")!;
  assert.equal(csp.assurance, "verified");
  assert.ok(csp.confidence >= 75);
  assert.equal(xss.assurance, "likely");
  assert.deepEqual((await list("assurance=to_confirm")).vulnerabilities.map((v) => v.id), [xss.id]);

  // Development asset: the priority says so, and the environment filter finds it.
  assert.ok(xss.priorityDetail.some((f) => f.factor === "environment"));
  assert.equal((await list("environment=development")).total, 2);
  assert.equal((await list("environment=production")).total, 0);
  const summary = (await app.inject({ method: "GET", url: "/api/v1/vulnerabilities/summary", headers: org.headers })).json();
  assert.equal(summary.toConfirm, 1);
  assert.equal(summary.byEnvironment.development, 2);

  // A person confirms it: verified, 100, and the next sync keeps that decision.
  const validate = (id: string, headers: Record<string, string>, payload: Record<string, unknown>) =>
    app.inject({ method: "POST", url: `/api/v1/vulnerabilities/${id}/validation`, headers, payload });
  assert.equal((await validate(xss.id, org.headers, { decision: "confirmed", note: "" })).statusCode, 400, "a note is required");
  const confirmed = await validate(xss.id, org.headers, { decision: "confirmed", note: "rejouée à la main dans le navigateur" });
  assert.equal(confirmed.statusCode, 200, confirmed.body);
  assert.deepEqual([confirmed.json().vulnerability.assurance, confirmed.json().vulnerability.confidence], ["verified", 100]);
  await syncVulnerabilities({
    assetId: asset.id,
    source: "web",
    scopeKey: "it-proof-target",
    items: webVulnItems([finding("DAST_REFLECTED_XSS", "dast", "high", "/search?q=", "GET /search?q=<marqueur> → 200"), finding("web.csp_missing", "headers", "medium", "content-security-policy", "pas d'en-tête CSP")], "it-proof-missing-target", "scan-2"),
  });
  const after = await prisma.vulnerability.findUniqueOrThrow({ where: { id: xss.id } });
  assert.deepEqual([after.assurance, after.confidence], ["verified", 100]);
  assert.equal((await list("assurance=to_confirm")).total, 0);
  assert.ok(await prisma.auditEvent.findFirst({ where: { organizationId: org.organizationId, action: "vulnerability.confirmed", resourceId: xss.id } }));

  // Replay: only web entries with their target; another organization sees nothing.
  const replay = (id: string, headers: Record<string, string>) => app.inject({ method: "POST", url: `/api/v1/vulnerabilities/${id}/replay`, headers });
  const gone = await replay(csp.id, org.headers);
  assert.equal(gone.statusCode, 404);
  assert.equal(gone.json().error, "target_gone");
  const other = await newOrg("it-proof-other");
  assert.equal((await replay(csp.id, other.headers)).statusCode, 404);
  assert.equal((await validate(csp.id, other.headers, { decision: "confirmed", note: "pas à moi" })).statusCode, 404);

  // Mitigation: a justification, then out of the active list.
  const patch = (payload: Record<string, unknown>) => app.inject({ method: "PATCH", url: `/api/v1/vulnerabilities/${csp.id}`, headers: org.headers, payload });
  assert.equal((await patch({ status: "mitigated" })).statusCode, 422);
  const mitigated = await patch({ status: "mitigated", reason: "CSP posée par le WAF devant l'application" });
  assert.equal(mitigated.statusCode, 200, mitigated.body);
  assert.equal((await list("status=mitigated")).total, 1);
  assert.equal((await list("status=active")).total, 1);
});

test("backup restore test: command per engine for PostgreSQL, MySQL and MongoDB; files refused", async () => {
  const org = await newOrg("it-restore-engines");
  const job = async (type: string) =>
    (await app.inject({ method: "POST", url: "/api/v1/backups", headers: org.headers, payload: { name: `${type}-daily`, type, frequencyHours: 24 } })).json().backup.id as string;
  for (const engine of ["postgres", "mysql", "mongodb"]) {
    const res = await app.inject({ method: "POST", url: `/api/v1/backups/${await job(engine)}/restore-test`, headers: org.headers });
    assert.equal(res.statusCode, 202, res.body);
    assert.match(res.json().command, new RegExp(`restore-test --engine ${engine} `));
  }
  const files = await app.inject({ method: "POST", url: `/api/v1/backups/${await job("files")}/restore-test`, headers: org.headers });
  assert.equal(files.statusCode, 422);
  assert.equal(files.json().error, "restore_engine_unsupported");
});

// ─── Key management (cahier §10.3): versioned keys and rotation ───

test("key rotation: legacy and old-key secrets re-encrypted under the new key, idempotent, resumable, audited", async () => {
  const crypto = await import("../lib/crypto.js");
  const { rotateEncryptedColumns } = await import("../lib/key-rotation.js");
  const K1 = process.env.ENCRYPTION_KEY!;
  const K2 = randomBytesB64();
  // Platform settings are not tied to an organization: clear a previous run's.
  await prisma.platformSetting.deleteMany({ where: { key: { startsWith: "it-rotation-" } } });
  const org = await newOrg("it-keys");

  // Secrets as an older deployment wrote them: legacy format under K1, and v2 under K1.
  const k1Ring = await crypto.buildKeyring({ ENCRYPTION_KEY: K1, ENCRYPTION_KEY_ID: "k1" });
  await prisma.user.update({ where: { id: org.userId }, data: { mfaSecret: crypto.encrypt("JBSWY3DPEHPK3PXP", K1) } });
  await prisma.jiraConnection.create({
    data: { organizationId: org.organizationId, baseUrl: "https://it.atlassian.net", email: "it@it-keys.test", projectKey: "SEC", apiTokenEncrypted: await k1Ring.seal("jira-token-it") },
  });
  await prisma.slackConnection.create({
    data: { organizationId: org.organizationId, webhookUrlEncrypted: crypto.encrypt("https://hooks.slack.test/it", K1) },
  });
  for (let i = 0; i < 5; i++) {
    await prisma.platformSetting.create({ data: { key: `it-rotation-${i}`, valueEncrypted: await k1Ring.seal(JSON.stringify({ i })) } });
  }
  // One corrupted value: reported by id, never blocks the others.
  await prisma.platformSetting.create({ data: { key: "it-rotation-bad", valueEncrypted: "cg2.local-k1.AAAA.AAAA" } });

  // The platform operator is the owner of the oldest organization: make this
  // test's org the oldest for its duration (restored at the end), and use a
  // second org's owner for the refusal case.
  const orgRow = await prisma.organization.findUniqueOrThrow({ where: { id: org.organizationId } });
  await prisma.organization.update({ where: { id: org.organizationId }, data: { createdAt: new Date("2000-01-01") } });
  const operator = org.headers;
  const outsider = await newOrg("it-keys-outsider");

  // The operator adds K2 as the current key and keeps K1 as previous.
  crypto.setKeyring(K1, await crypto.buildKeyring({ ENCRYPTION_KEY: K2, ENCRYPTION_KEY_ID: "k2", ENCRYPTION_KEYS_PREVIOUS: `k1:${K1}` }));

  const inventory = await app.inject({ method: "GET", url: "/api/v1/platform/encryption-keys", headers: operator });
  assert.equal(inventory.statusCode, 200, inventory.body);
  assert.equal(inventory.json().kekRef, "local-k2");
  assert.ok(inventory.json().stale >= 8);
  // Not the platform operator: refused.
  assert.equal((await app.inject({ method: "POST", url: "/api/v1/platform/encryption-keys/rotate", headers: outsider.headers, payload: {} })).statusCode, 403);
  assert.equal((await app.inject({ method: "POST", url: "/api/v1/platform/encryption-keys/rotate", payload: {} })).statusCode, 401);

  // Resumable: a run cut short returns a cursor, the next one continues from it.
  let ticks = 0;
  const partial = await rotateEncryptedColumns(K1, { batchSize: 2, timeBudgetMs: 1, now: () => (ticks++ < 4 ? 0 : 10) });
  assert.equal(partial.done, false);
  assert.ok(partial.cursor);
  const rest = await app.inject({
    method: "POST",
    url: "/api/v1/platform/encryption-keys/rotate",
    headers: operator,
    payload: { batchSize: 2, cursor: partial.cursor },
  });
  assert.equal(rest.statusCode, 200, rest.body);
  const report = rest.json();
  assert.equal(report.done, true);
  assert.equal(report.kekRef, "local-k2");
  assert.equal(report.totals.failed, 1);
  assert.deepEqual(report.columns.find((c: { column: string }) => c.column === "platformSetting.valueEncrypted").failedIds, ["it-rotation-bad"]);
  assert.ok(!rest.body.includes("jira-token-it") && !rest.body.includes("JBSWY3DP"), "no plaintext in the report");

  // Every row is now v2 under k2 and still decrypts to the original secret.
  const user = await prisma.user.findUniqueOrThrow({ where: { id: org.userId } });
  const jira = await prisma.jiraConnection.findUniqueOrThrow({ where: { organizationId: org.organizationId } });
  const slack = await prisma.slackConnection.findUniqueOrThrow({ where: { organizationId: org.organizationId } });
  for (const v of [user.mfaSecret!, jira.apiTokenEncrypted, slack.webhookUrlEncrypted]) assert.ok(v.startsWith("cg2.local-k2."), v.slice(0, 20));
  assert.equal(await crypto.openSecret(user.mfaSecret!, K1), "JBSWY3DPEHPK3PXP");
  assert.equal(await crypto.openSecret(jira.apiTokenEncrypted, K1), "jira-token-it");
  assert.equal(await crypto.openSecret(slack.webhookUrlEncrypted, K1), "https://hooks.slack.test/it");
  const settings = await prisma.platformSetting.findMany({ where: { key: { startsWith: "it-rotation-" }, NOT: { key: "it-rotation-bad" } } });
  assert.equal(settings.length, 5);
  for (const s of settings) assert.ok(s.valueEncrypted.startsWith("cg2.local-k2."));
  // K1 can now be retired: everything readable with K2 alone.
  const k2Only = await crypto.buildKeyring({ ENCRYPTION_KEY: K2, ENCRYPTION_KEY_ID: "k2" });
  assert.equal(await k2Only.open(jira.apiTokenEncrypted), "jira-token-it");

  // Idempotent: a second run rewrites nothing.
  const again = await rotateEncryptedColumns(K1);
  assert.equal(again.totals.rotated, 0);
  assert.equal(again.totals.failed, 1);
  assert.equal(jira.apiTokenEncrypted, (await prisma.jiraConnection.findUniqueOrThrow({ where: { organizationId: org.organizationId } })).apiTokenEncrypted);

  // Audited, with counts only.
  const audit = await prisma.auditEvent.findFirst({ where: { action: "encryption_keys.rotated" }, orderBy: { createdAt: "desc" } });
  assert.ok(audit);
  assert.equal(audit.resourceId, "local-k2");
  assert.ok(!JSON.stringify(audit.metadata).includes("jira-token-it"));

  // Back to K1 as current (rotation in the other direction) for any later test.
  await prisma.platformSetting.deleteMany({ where: { key: { startsWith: "it-rotation-" } } });
  crypto.setKeyring(K1, await crypto.buildKeyring({ ENCRYPTION_KEY: K1, ENCRYPTION_KEY_ID: "k1", ENCRYPTION_KEYS_PREVIOUS: `k2:${K2}` }));
  const back = await rotateEncryptedColumns(K1);
  assert.equal(back.totals.failed, 0);
  assert.ok(back.totals.rotated >= 3);
  crypto.setKeyring(K1, await crypto.buildKeyring({ ENCRYPTION_KEY: K1, ENCRYPTION_KEY_ID: "k1" }));
  await prisma.organization.update({ where: { id: org.organizationId }, data: { createdAt: orgRow.createdAt } });
  assert.equal(await crypto.openSecret((await prisma.jiraConnection.findUniqueOrThrow({ where: { organizationId: org.organizationId } })).apiTokenEncrypted, K1), "jira-token-it");
});

function randomBytesB64(): string {
  return randomBytes(32).toString("base64");
}
// ─── SaaS billing (cahier §9.5) ─────────────────────────────────────────────
// The main app above runs without STRIPE_SECRET_KEY (self-hosted, no limit).
// A second app instance is built with billing on and a mocked Stripe client:
// no network call, no real key — only Stripe's own signing helper is real.

test("billing: self-hosted instance reports billing off and enforces no limit", async () => {
  const org = await newOrg("it-billing-selfhosted");
  const res = await app.inject({ method: "GET", url: "/api/v1/billing", headers: org.headers });
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json().enabled, false);
  assert.equal(res.json().limits, null);
  for (let i = 0; i < 3; i++) {
    const s = await app.inject({ method: "POST", url: "/api/v1/servers/connect", headers: org.headers, payload: { name: `srv-${i}`, environment: "production" } });
    assert.equal(s.statusCode, 201, s.body);
  }
  assert.equal((await app.inject({ method: "POST", url: "/webhooks/stripe", headers: { "content-type": "application/json" }, payload: "{}" })).statusCode, 503);
});

test("billing: limits, Checkout, Portal and an idempotent signed webhook", async () => {
  const Stripe = (await import("stripe")).default;
  const calls: { kind: string; params: unknown; options?: unknown }[] = [];
  const stripeClient = {
    customers: {
      create: async (params: unknown, options?: unknown) => {
        calls.push({ kind: "customer", params, options });
        return { id: "cus_it_billing" };
      },
    },
    checkout: {
      sessions: {
        create: async (params: unknown) => {
          calls.push({ kind: "checkout", params });
          return { id: "cs_it_1", url: "https://checkout.stripe.test/cs_it_1" };
        },
      },
    },
    billingPortal: {
      sessions: {
        create: async (params: unknown) => {
          calls.push({ kind: "portal", params });
          return { url: "https://billing.stripe.test/p_it" };
        },
      },
    },
  };
  const whsec = "whsec_it_billing_secret";
  const billingApp = await buildApp(
    {
      ...loadConfig(),
      STRIPE_SECRET_KEY: "sk_test_itbilling",
      STRIPE_WEBHOOK_SECRET: whsec,
      STRIPE_PRICE_STARTUP: "price_it_startup",
      STRIPE_PRICE_BUSINESS: "price_it_business",
    },
    { stripeClient },
  );
  await billingApp.ready();
  try {
    await prisma.authThrottle.deleteMany({});
    const signup = await billingApp.inject({
      method: "POST",
      url: "/api/v1/auth/signup",
      payload: { email: "owner@it-billing.test", password: "billing-password-123", name: "Owner", organizationName: "Org billing", acceptTerms: true },
    });
    assert.equal(signup.statusCode, 201, signup.body);
    const headers = { authorization: `Bearer ${signup.json().token as string}` };
    const orgId = (await prisma.user.findUniqueOrThrow({ where: { email: "owner@it-billing.test" } })).organizationId;

    const overview = async () => (await billingApp.inject({ method: "GET", url: "/api/v1/billing", headers })).json();
    const connect = (name: string) =>
      billingApp.inject({ method: "POST", url: "/api/v1/servers/connect", headers, payload: { name, environment: "production" } });

    let o = await overview();
    assert.equal(o.enabled, true);
    assert.equal(o.plan, "free");
    assert.equal(o.limits.servers, 1);
    assert.deepEqual(o.plans.filter((p: { purchasable: boolean }) => p.purchasable).map((p: { id: string }) => p.id), ["startup", "business"]);

    // Free plan: one server, the second is refused with a code and a French message.
    assert.equal((await connect("srv-1")).statusCode, 201);
    const refused = await connect("srv-2");
    assert.equal(refused.statusCode, 402);
    assert.equal(refused.json().error, "plan_limit_reached");
    assert.equal(refused.json().resource, "servers");
    assert.match(refused.json().message, /Limite du plan Free atteinte : 1\/1 serveurs/);

    // Members are limited the same way (free: 3 active members).
    for (const email of ["m1@it-billing.test", "m2@it-billing.test"]) {
      const inv = await billingApp.inject({ method: "POST", url: "/api/v1/organization/members", headers, payload: { email, role: "developer" } });
      assert.equal(inv.statusCode, 201, inv.body);
    }
    const fourth = await billingApp.inject({ method: "POST", url: "/api/v1/organization/members", headers, payload: { email: "m3@it-billing.test", role: "developer" } });
    assert.equal(fourth.statusCode, 402);
    assert.equal(fourth.json().resource, "members");

    // Checkout: a Stripe customer is created once, with the org in metadata.
    assert.equal((await billingApp.inject({ method: "POST", url: "/api/v1/billing/checkout", headers, payload: { plan: "enterprise" } })).statusCode, 400);
    const co = await billingApp.inject({ method: "POST", url: "/api/v1/billing/checkout", headers, payload: { plan: "startup" } });
    assert.equal(co.statusCode, 200, co.body);
    assert.equal(co.json().url, "https://checkout.stripe.test/cs_it_1");
    const checkoutCall = calls.find((c) => c.kind === "checkout")!.params as Record<string, unknown>;
    assert.equal(checkoutCall.mode, "subscription");
    assert.equal(checkoutCall.customer, "cus_it_billing");
    assert.equal(checkoutCall.client_reference_id, orgId);
    assert.deepEqual(checkoutCall.line_items, [{ price: "price_it_startup", quantity: 1 }]);
    assert.deepEqual(calls.find((c) => c.kind === "customer")!.options, { idempotencyKey: `codegate-customer-${orgId}` });
    assert.equal((await prisma.organization.findUniqueOrThrow({ where: { id: orgId } })).stripeCustomerId, "cus_it_billing");

    // Webhook: raw body + stripe-signature, verified by the official SDK.
    const send = (event: Record<string, unknown>, secret = whsec) => {
      const payload = JSON.stringify({ object: "event", livemode: false, ...event });
      return billingApp.inject({
        method: "POST",
        url: "/webhooks/stripe",
        headers: { "content-type": "application/json", "stripe-signature": Stripe.webhooks.generateTestHeaderString({ payload, secret }) },
        payload,
      });
    };
    const now = Math.floor(Date.now() / 1000);
    const subscription = (status: string, price: string, extra: Record<string, unknown> = {}) => ({
      id: "sub_it_1",
      object: "subscription",
      customer: "cus_it_billing",
      status,
      cancel_at_period_end: false,
      items: { object: "list", data: [{ id: "si_it", price: { id: price }, current_period_end: now + 30 * 86400 }] },
      ...extra,
    });

    const forged = await send({ id: "evt_it_forged", type: "checkout.session.completed", created: now, data: { object: {} } }, "whsec_attacker");
    assert.equal(forged.statusCode, 401);
    const unsigned = await billingApp.inject({ method: "POST", url: "/webhooks/stripe", headers: { "content-type": "application/json" }, payload: "{}" });
    assert.equal(unsigned.statusCode, 401);

    const completed = {
      id: "evt_it_checkout",
      type: "checkout.session.completed",
      created: now,
      data: {
        object: {
          id: "cs_it_1",
          object: "checkout.session",
          mode: "subscription",
          client_reference_id: orgId,
          customer: "cus_it_billing",
          subscription: "sub_it_1",
          payment_status: "paid",
          metadata: { organizationId: orgId, plan: "startup" },
        },
      },
    };
    const first = await send(completed);
    assert.equal(first.statusCode, 200, first.body);
    assert.equal(first.json().outcome, "processed");
    // Stripe retries: the same event id is a no-op.
    const again = await send(completed);
    assert.equal(again.statusCode, 200);
    assert.equal(again.json().outcome, "duplicate");
    assert.equal(await prisma.stripeEvent.count({ where: { id: "evt_it_checkout" } }), 1);

    o = await overview();
    assert.equal(o.plan, "startup");
    assert.equal(o.limits.servers, 5);
    assert.equal((await connect("srv-2")).statusCode, 201);

    // Subscription update moves to business (plan read from the Price).
    const upd = await send({ id: "evt_it_upd", type: "customer.subscription.updated", created: now + 10, data: { object: subscription("active", "price_it_business") } });
    assert.equal(upd.json().outcome, "processed");
    o = await overview();
    assert.equal(o.plan, "business");
    assert.equal(o.subscriptionStatus, "active");
    assert.ok(o.currentPeriodEnd);

    // An older event delivered late never overwrites a newer state.
    const late = await send({ id: "evt_it_late", type: "customer.subscription.updated", created: now - 100, data: { object: subscription("unpaid", "price_it_startup") } });
    assert.equal(late.json().outcome, "ignored");
    assert.equal((await overview()).plan, "business");

    // A subscription for a customer we do not know changes nothing.
    const foreign = await send({ id: "evt_it_foreign", type: "customer.subscription.updated", created: now + 20, data: { object: subscription("active", "price_it_business", { customer: "cus_someone_else" }) } });
    assert.equal(foreign.json().outcome, "ignored");

    // A live subscription: Checkout again is refused, Portal is the way.
    const twice = await billingApp.inject({ method: "POST", url: "/api/v1/billing/checkout", headers, payload: { plan: "business" } });
    assert.equal(twice.statusCode, 409);
    assert.equal(twice.json().error, "subscription_exists");
    const portal = await billingApp.inject({ method: "POST", url: "/api/v1/billing/portal", headers });
    assert.equal(portal.statusCode, 200, portal.body);
    assert.equal(portal.json().url, "https://billing.stripe.test/p_it");
    assert.deepEqual(calls.find((c) => c.kind === "portal")!.params, { customer: "cus_it_billing", return_url: "http://localhost:3000/settings/billing" });

    // Cancellation: back to free. Existing servers stay, new ones are refused.
    const del = await send({ id: "evt_it_del", type: "customer.subscription.deleted", created: now + 30, data: { object: subscription("canceled", "price_it_business") } });
    assert.equal(del.json().outcome, "processed");
    o = await overview();
    assert.equal(o.plan, "free");
    assert.equal(o.usage.servers, 2);
    assert.equal((await connect("srv-3")).statusCode, 402);

    // Audit trail of the synchronisation, without customer payload.
    const audits = await prisma.auditEvent.findMany({ where: { organizationId: orgId, action: "billing.subscription_synced" } });
    assert.equal(audits.length, 3);
  } finally {
    await billingApp.close();
  }
});

test("server agent 2.1: package versions matched against OSV feed the hub; auth.log events open AUTH-001", async () => {
  const { spawnSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const { osvTransport } = await import("../analysis/infra-packages.js");
  const org = await newOrg("it-agent-logs");
  const con = await app.inject({ method: "POST", url: "/api/v1/servers/connect", headers: org.headers, payload: { name: "web1", environment: "production" } });
  assert.equal(con.statusCode, 201);
  const agent = { authorization: `Bearer ${con.json().agentToken as string}` };

  // ── Phase B: versions read from dpkg, matched with a recorded OSV answer (no network) ──
  const realFetch = osvTransport.fetch;
  osvTransport.fetch = (async (input: string | URL | Request) => {
    const url = String(input);
    if (url.endsWith("/querybatch")) return new Response(JSON.stringify({ results: [{ vulns: [{ id: "DSA-5724-1" }] }] }), { status: 200 });
    if (url.includes("/vulns/DSA-5724-1")) {
      return new Response(JSON.stringify({ id: "DSA-5724-1", aliases: ["CVE-2024-6387"], affected: [{ package: { name: "openssh" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "1:9.2p1-2+deb12u3" }] }] }] }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
  try {
    const report = {
      agentVersion: "2.1.0",
      hostname: "web1",
      os: "Debian GNU/Linux 12",
      listening: [{ proto: "tcp", address: "0.0.0.0", port: 22, process: "sshd" }],
      ssh: null,
      firewall: { ufw: "active", nftablesRules: null, iptablesRules: null },
      bruteforce: { fail2ban: true, crowdsec: false },
      docker: null,
      updates: { manager: "apt", pendingSecurity: 0, autoUpdates: true },
      packages: {
        host: { distro: { id: "debian", versionId: "12" }, manager: "dpkg", items: [{ name: "openssh-server", source: "openssh", version: "1:9.2p1-2+deb12u2" }] },
        containers: [],
      },
    };
    const sent = await app.inject({ method: "POST", url: "/api/v1/agent/report", headers: agent, payload: report });
    assert.equal(sent.statusCode, 202);
    assert.equal(sent.json().packageVulns, 1);
    const vuln = await prisma.vulnerability.findFirstOrThrow({ where: { ruleId: "INFRA_PACKAGE_VULNERABLE", scopeKey: `pkg:${con.json().server.id as string}` } });
    assert.equal(vuln.source, "infra");
    assert.equal(vuln.exposure, "public");
    assert.equal(vuln.assurance, "verified"); // read from the package database, not a banner

    // OSV down on the next report: the open vulnerability is kept, not closed.
    osvTransport.fetch = (async () => new Response("", { status: 503 })) as unknown as typeof fetch;
    assert.equal((await app.inject({ method: "POST", url: "/api/v1/agent/report", headers: agent, payload: report })).statusCode, 202);
    assert.equal((await prisma.vulnerability.findUniqueOrThrow({ where: { id: vuln.id } })).status, "open");
  } finally {
    osvTransport.fetch = realFetch;
  }

  // ── Phase C: the agent's parser on a sample auth.log, shipped to the agent endpoint ──
  const fixtures = fileURLToPath(new URL("./fixtures/", import.meta.url));
  const agentPy = fileURLToPath(new URL("../../../web/public/agent/codegate-agent.py", import.meta.url));
  const python = ["python3", "python"].find((bin) => spawnSync(bin, ["--version"]).status === 0);
  if (!python) return; // the parsing itself is covered by agent_check.py where Python exists
  const out = spawnSync(python, ["-I", fixtures + "auth_events.py", agentPy, fixtures + "auth.log", fixtures + "fail2ban.log", String(Date.UTC(2026, 10, 29) / 1000)], { encoding: "utf8" });
  assert.equal(out.status, 0, out.stderr);
  let events = (JSON.parse(out.stdout) as { events: { timestamp: string; user?: string; host?: string }[] }).events;
  // Shift the sample so its brute force ends a minute ago, inside the detection window
  // (the sample mixes local syslog times and one UTC line: anchor on the success itself).
  const success = events.find((e) => (e as { type?: string }).type === "authentication_success" && e.user === "deploy")!;
  const shift = Date.now() - 60_000 - Date.parse(success.timestamp);
  events = events.map((e) => ({ ...e, timestamp: new Date(Date.parse(e.timestamp) + shift).toISOString(), host: "spoofed" }));

  assert.equal((await app.inject({ method: "POST", url: "/api/v1/agent/events", headers: { authorization: "Bearer cg_srv_nope" }, payload: { events } })).statusCode, 401);
  const ingest = await app.inject({ method: "POST", url: "/api/v1/agent/events", headers: agent, payload: { events } });
  assert.equal(ingest.statusCode, 202, ingest.body);
  assert.equal(ingest.json().accepted, events.length);

  const stored = await prisma.securityEvent.findMany({ where: { organizationId: org.organizationId } });
  assert.ok(stored.every((e) => e.hostRef === "web1"), "host comes from the token, not the payload");
  assert.ok(stored.every((e) => !JSON.stringify(e).includes("Hunter2") && !JSON.stringify(e).includes("S3cret")));
  assert.ok(stored.some((e) => e.source === "fail2ban" && e.eventType === "ip_banned"));

  // Detection runs after the response: wait for the brute-force-then-success incident.
  let brute: { ruleCode: string; eventCount: number }[] = [];
  for (let i = 0; i < 50 && !brute.length; i++) {
    const incidents = (await app.inject({ method: "GET", url: "/api/v1/incidents", headers: org.headers })).json().incidents as { ruleCode: string; eventCount: number }[];
    brute = incidents.filter((x) => x.ruleCode === "AUTH-001");
    if (!brute.length) await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(brute.length, 1);
  assert.equal(brute[0]!.eventCount, 11);
});

test("idp logs: Okta and Entra connections — secrets encrypted, idempotent pull raises AUTH-001 and PRIV-001", async () => {
  const org = await newOrg("it-idp");
  const { pullConnection } = await import("../lib/idp-logs.js");

  const bad = await app.inject({ method: "PUT", url: "/api/v1/integrations/idp-logs/okta", headers: org.headers, payload: { authMode: "api_token", domain: "169.254.169.254", apiToken: "x".repeat(30) } });
  assert.equal(bad.statusCode, 400, "only Okta-hosted domains");
  const token = "00okta-it-token-0123456789abcdef";
  const put = await app.inject({ method: "PUT", url: "/api/v1/integrations/idp-logs/okta", headers: org.headers, payload: { authMode: "api_token", domain: "acme-it.okta.com", apiToken: token } });
  assert.equal(put.statusCode, 201, put.body);
  const listed = await app.inject({ method: "GET", url: "/api/v1/integrations/idp-logs", headers: org.headers });
  assert.equal(listed.body.includes(token), false, "the token is never returned");
  const row = await prisma.idpLogConnection.findFirstOrThrow({ where: { organizationId: org.organizationId, provider: "okta" } });
  assert.equal(row.secretEncrypted.includes(token), false, "encrypted at rest");

  // Recorded-shape System Log page: 10 failures then a success, then an admin grant.
  const now = Date.now();
  const at = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();
  const page = [
    ...Array.from({ length: 10 }, (_, i) => ({ uuid: `it-fail-${i}`, eventType: "user.session.start", published: at(20 - i * 0.5), severity: "WARN", outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" }, actor: { type: "User", alternateId: "Victim@acme.test" }, client: { ipAddress: "203.0.113.66", geographicalContext: { city: "Lagos", country: "Nigeria" } } })),
    { uuid: "it-ok", eventType: "user.session.start", published: at(12), severity: "INFO", outcome: { result: "SUCCESS" }, actor: { type: "User", alternateId: "victim@acme.test" }, client: { ipAddress: "203.0.113.66" } },
    { uuid: "it-grant", eventType: "user.account.privilege.grant", published: at(10), severity: "INFO", outcome: { result: "SUCCESS" }, actor: { type: "User", alternateId: "victim@acme.test" }, client: { ipAddress: "203.0.113.66" }, target: [{ type: "User", alternateId: "victim@acme.test" }] },
  ];
  const calls: string[] = [];
  const fetch = async (url: string, init?: RequestInit) => {
    calls.push(url);
    assert.equal((init?.headers as Record<string, string>).authorization, `SSWS ${token}`);
    return new Response(JSON.stringify(page), { headers: { "content-type": "application/json", link: `<https://acme-it.okta.com/api/v1/logs?limit=1000&after=it-cursor>; rel="next"`, "x-rate-limit-remaining": "500" } });
  };
  const first = await pullConnection(row.id, process.env.ENCRYPTION_KEY!, { fetch });
  assert.equal(first.status, "ok", JSON.stringify(first));
  assert.equal(first.stored, 12);
  assert.equal(calls.length, 1);
  assert.match(calls[0]!, /^https:\/\/acme-it\.okta\.com\/api\/v1\/logs\?since=/);

  const incidents = async () => (await app.inject({ method: "GET", url: "/api/v1/incidents", headers: org.headers })).json().incidents as { ruleCode: string }[];
  let open = await incidents();
  assert.equal(open.filter((i) => i.ruleCode === "AUTH-001").length, 1, JSON.stringify(open));
  assert.equal(open.filter((i) => i.ruleCode === "PRIV-001").length, 1);

  // Same page again (from the stored polling link): nothing stored twice, no duplicate incident.
  const again = await pullConnection(row.id, process.env.ENCRYPTION_KEY!, { fetch });
  assert.equal(again.stored, 0);
  assert.equal(calls[1], "https://acme-it.okta.com/api/v1/logs?limit=1000&after=it-cursor", "resumes from the cursor");
  assert.equal(await prisma.securityEvent.count({ where: { organizationId: org.organizationId, source: "okta" } }), 12);
  open = await incidents();
  assert.equal(open.filter((i) => i.ruleCode === "AUTH-001").length, 1);
  const status = (await app.inject({ method: "GET", url: "/api/v1/integrations/idp-logs", headers: org.headers })).json().connections[0];
  assert.equal(status.lastStatus, "ok");
  assert.equal(status.hasCursor, true);

  // A provider error is recorded on the connection, the cursor is untouched.
  const before = (await prisma.idpLogConnection.findUniqueOrThrow({ where: { id: row.id } })).cursor;
  const failed = await pullConnection(row.id, process.env.ENCRYPTION_KEY!, { fetch: async () => new Response(JSON.stringify({ errorCode: "E0000011" }), { status: 401 }) });
  assert.equal(failed.status, "error");
  const after = await prisma.idpLogConnection.findUniqueOrThrow({ where: { id: row.id } });
  assert.deepEqual(after.cursor, before);
  assert.match(after.lastError ?? "", /auth_failed/);

  // Entra: client credentials app, sign-ins stored with their Graph ids.
  const entra = await app.inject({
    method: "PUT",
    url: "/api/v1/integrations/idp-logs/entra",
    headers: org.headers,
    payload: { tenantId: "11111111-2222-3333-4444-555555555555", clientId: "66666666-7777-8888-9999-000000000000", clientSecret: "entra-it-secret-value" },
  });
  assert.equal(entra.statusCode, 201, entra.body);
  const entraRow = await prisma.idpLogConnection.findFirstOrThrow({ where: { organizationId: org.organizationId, provider: "entra" } });
  const graphToken = `h.${Buffer.from(JSON.stringify({ roles: ["AuditLog.Read.All", "Directory.Read.All"] })).toString("base64url")}.s`;
  const entraFetch = async (url: string) => {
    if (url.startsWith("https://login.microsoftonline.com/")) return new Response(JSON.stringify({ access_token: graphToken }));
    if (url.includes("/signIns")) return new Response(JSON.stringify({ value: [{ id: "it-signin-1", createdDateTime: at(5), userPrincipalName: "victim@acme.test", ipAddress: "203.0.113.66", appDisplayName: "Portal", status: { errorCode: 0 } }] }));
    return new Response(JSON.stringify({ value: [] }));
  };
  const e1 = await pullConnection(entraRow.id, process.env.ENCRYPTION_KEY!, { fetch: entraFetch });
  assert.equal(e1.status, "ok", JSON.stringify(e1));
  assert.equal(e1.stored, 1);
  assert.equal((await pullConnection(entraRow.id, process.env.ENCRYPTION_KEY!, { fetch: entraFetch })).stored, 0, "overlap re-read, dropped by id");

  // Manual sync is throttled; disconnecting removes the connection, not the events.
  const tooSoon = await app.inject({ method: "POST", url: "/api/v1/integrations/idp-logs/okta/pull", headers: org.headers });
  assert.equal(tooSoon.statusCode, 429);
  const del = await app.inject({ method: "DELETE", url: "/api/v1/integrations/idp-logs/okta", headers: org.headers });
  assert.equal(del.statusCode, 200);
  assert.equal(await prisma.idpLogConnection.count({ where: { organizationId: org.organizationId } }), 1);
  assert.equal(await prisma.securityEvent.count({ where: { organizationId: org.organizationId, source: "okta" } }), 12);
});

test("scanner worker: skipped without a Docker worker, ZAP active under approval, Prowler skipped without connector, results into the hub", async () => {
  const { processScannerRun } = await import("../lib/scanner-worker/runner.js");
  const { writeFile } = await import("node:fs/promises");
  const org = await newOrg("it-scanner");
  const caps = (await app.inject({ method: "GET", url: "/api/v1/scanner-runs/capabilities", headers: org.headers })).json();
  assert.equal(caps.available, false);
  assert.match(caps.images.zap, /^zaproxy\/zap-stable:[\w.]+@sha256:[0-9a-f]{64}$/);

  const created = await app.inject({ method: "POST", url: "/api/v1/scan-targets", headers: org.headers, payload: { name: "App", origin: "https://app.it-scanner.invalid" } });
  const targetId = created.json().target.id as string;
  const zap = (mode: string) => app.inject({ method: "POST", url: "/api/v1/scanner-runs", headers: org.headers, payload: { tool: "zap", scanTargetId: targetId, mode } });
  assert.equal((await zap("baseline")).json().error, "target_not_verified");
  await prisma.scanTarget.update({ where: { id: targetId }, data: { verifiedAt: new Date(), verifiedBy: "dns" } });

  // No Docker worker here (SCANNER_WORKER=none, like serverless): recorded as skipped.
  const baseline = await zap("baseline");
  assert.equal(baseline.statusCode, 202);
  assert.deepEqual([baseline.json().status, baseline.json().reason], ["skipped", "no_docker_worker"]);

  // Active on production: a human decides first; the approval queues a ZAP run.
  const asked = await zap("active");
  const approvalId = asked.json().approvalId as string;
  assert.ok(approvalId);
  assert.equal(await prisma.scannerRun.count({ where: { organizationId: org.organizationId, mode: "active" } }), 0);
  const decided = await app.inject({ method: "POST", url: `/api/v1/approvals/${approvalId}/decision`, headers: org.headers, payload: { decision: "approve" } });
  assert.equal(decided.statusCode, 200, decided.body);
  const activeRun = await prisma.scannerRun.findFirstOrThrow({ where: { organizationId: org.organizationId, mode: "active" } });
  assert.equal(activeRun.approvalId, approvalId);

  // The worker re-checks the rules at run time (fake Docker: no container runs).
  const docker = (onRun?: (args: string[]) => Promise<void>) => async (_cmd: string, args: string[]) => {
    if (args[0] === "run") await onRun?.(args);
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, durationMs: 1 };
  };
  const queued = (data: { tool: string; mode: string; scanTargetId?: string; approvalId?: string }) =>
    prisma.scannerRun.create({ data: { organizationId: org.organizationId, ...data } });
  const noApproval = await queued({ tool: "zap", mode: "active", scanTargetId: targetId });
  await processScannerRun(loadConfig(), noApproval.id, { exec: docker() });
  assert.deepEqual(await prisma.scannerRun.findUniqueOrThrow({ where: { id: noApproval.id }, select: { status: true, reason: true } }), { status: "failed", reason: "approval_required" });
  const passive = await queued({ tool: "zap", mode: "baseline", scanTargetId: targetId });
  await processScannerRun(loadConfig(), passive.id, { exec: docker() });
  // .invalid never resolves: the address pin refuses it before any container.
  assert.match((await prisma.scannerRun.findUniqueOrThrow({ where: { id: passive.id } })).reason ?? "", /unresolvable_host/);

  // Prowler: no cloud connector ⇒ skipped with that reason.
  const prowler = await app.inject({ method: "POST", url: "/api/v1/scanner-runs", headers: org.headers, payload: { tool: "prowler", provider: "aws" } });
  assert.equal(prowler.json().reason, "no_docker_worker");
  const noCreds = await queued({ tool: "prowler", mode: "aws" });
  await processScannerRun(loadConfig(), noCreds.id, { exec: docker() });
  assert.deepEqual(await prisma.scannerRun.findUniqueOrThrow({ where: { id: noCreds.id }, select: { status: true, reason: true } }), { status: "skipped", reason: "no_cloud_connector" });

  // With credentials: the container's report goes through parseProwler into the hub.
  const withCreds = await queued({ tool: "prowler", mode: "aws" });
  let seenArgs: string[] = [];
  await processScannerRun(loadConfig(), withCreds.id, {
    cloudCredentials: async () => ({ env: { AWS_ACCESS_KEY_ID: "AKIAIT0000000000TEST", AWS_SECRET_ACCESS_KEY: "it-fake-secret" } }),
    exec: docker(async (args) => {
      seenArgs = args;
      const out = /source=([^,]+),target=\/out/.exec(args.find((a) => a.includes("target=/out"))!)![1]!;
      const finding = { status_code: "FAIL", severity: "High", metadata: { event_code: "s3_bucket_public_access" }, finding_info: { title: "Bucket public" }, resources: [{ uid: "arn:aws:s3:::it-bucket", type: "AwsS3Bucket", region: "eu-west-3" }], cloud: { provider: "aws", account: { uid: "111122223333" } } };
      await writeFile(`${out}/report.ocsf.json`, JSON.stringify([finding]));
    }),
  });
  const done = await prisma.scannerRun.findUniqueOrThrow({ where: { id: withCreds.id } });
  assert.equal(done.status, "done", done.reason ?? "");
  assert.equal((done.summary as { failed: number }).failed, 1);
  assert.ok(!seenArgs.join(" ").includes("it-fake-secret"), "credentials never in the docker arguments");
  const cloud = (await app.inject({ method: "GET", url: "/api/v1/vulnerabilities?source=cloud", headers: org.headers })).json();
  assert.equal(cloud.total, 1);

  const list = (await app.inject({ method: "GET", url: "/api/v1/scanner-runs", headers: org.headers })).json().runs as { status: string }[];
  assert.ok(list.length >= 6);
  const other = await newOrg("it-scanner-other");
  assert.equal((await app.inject({ method: "GET", url: `/api/v1/scanner-runs/${done.id}`, headers: other.headers })).statusCode, 404);
});

test("dashboard activity: vulnerabilities found and fixed, pull requests by decision, per UTC day", async () => {
  const org = await newOrg("it-activity");
  const repo = await prisma.repository.create({ data: { organizationId: org.organizationId, provider: "github", externalId: "it-activity-1", name: "it-activity/app" } });
  const asset = await prisma.asset.create({ data: { organizationId: org.organizationId, type: "repository", name: repo.name, externalKey: `repository:${repo.id}`, repositoryId: repo.id } });
  const today = new Date();
  const yesterday = new Date(today.getTime() - 86_400_000);
  const vuln = (fingerprint: string, extra: Record<string, unknown>) =>
    prisma.vulnerability.create({
      data: { organizationId: org.organizationId, assetId: asset.id, fingerprint, source: "repo_scan", scopeKey: repo.id, category: "sast", ruleId: "R", title: "t", severity: "high", priorityScore: 50, priorityDetail: [], sourceRef: {}, ...extra },
    });
  await vuln("it-act-1", { firstSeenAt: today });
  await vuln("it-act-2", { firstSeenAt: yesterday });
  await vuln("it-act-3", { firstSeenAt: yesterday, status: "fixed", resolvedAt: today });
  const pr = (n: number, status: string) =>
    prisma.pullRequest.create({ data: { repositoryId: repo.id, externalId: `it-act-pr-${n}`, number: n, title: "t", author: "a", headSha: `sha${n}`, status: status as never } });
  await pr(1, "passed");
  await pr(2, "blocked");
  await pr(3, "analyzing");

  const res = await app.inject({ method: "GET", url: "/api/v1/dashboard/activity?days=7", headers: org.headers });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json() as { days: number; series: { day: string; vulnerabilitiesFound: number; vulnerabilitiesFixed: number; pullRequests: Record<string, number> }[] };
  assert.equal(body.days, 7);
  assert.equal(body.series.length, 7);
  const last = body.series.at(-1)!;
  const before = body.series.at(-2)!;
  assert.equal(last.day, today.toISOString().slice(0, 10));
  assert.equal(last.vulnerabilitiesFound, 1);
  assert.equal(before.vulnerabilitiesFound, 2);
  assert.equal(last.vulnerabilitiesFixed, 1);
  assert.deepEqual(last.pullRequests, { passed: 1, warning: 0, blocked: 1, escalated: 0, pending: 1 });
  // Any other value of days falls back to 30; another organization sees none of it.
  assert.equal((await app.inject({ method: "GET", url: "/api/v1/dashboard/activity?days=999", headers: org.headers })).json().days, 30);
  const other = await newOrg("it-activity-other");
  const theirs = (await app.inject({ method: "GET", url: "/api/v1/dashboard/activity?days=7", headers: other.headers })).json() as typeof body;
  assert.equal(theirs.series.reduce((s, d) => s + d.vulnerabilitiesFound + (d.pullRequests.passed ?? 0), 0), 0);
});
