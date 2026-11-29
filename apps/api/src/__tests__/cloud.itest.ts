/**
 * Cloud connectors + IaC drift, end to end against the test database. The
 * provider SDKs are replaced by a session that replays recorded AWS
 * responses (lib/cloud/fixtures): no cloud account is ever called.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

process.env.NODE_ENV = "test";
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL ?? "postgresql://codegate:codegate@127.0.0.1:5434/codegate_test";
process.env.REDIS_URL = process.env.REDIS_URL ?? "redis://127.0.0.1:6380";
process.env.JWT_SECRET = "integration_test_jwt_secret_0123456789abcd";
process.env.ENCRYPTION_KEY = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64");
process.env.MFA_REQUIRED_FOR_ADMINS = "false";
process.env.RATE_LIMIT_PER_MINUTE = "100000";
process.env.WEB_ORIGIN = "http://localhost:3000";
process.env.CLOUD_AWS_PRINCIPAL_ARN = "arn:aws:iam::999988887777:role/codegate-connector";

const { buildApp } = await import("../app.js");
const { loadConfig } = await import("../config.js");
const { prisma } = await import("@codegate/db");
const { getRedis } = await import("../lib/redis.js");
const { setCloudSessionFactory } = await import("../lib/cloud/connections.js");
const { CallBudget } = await import("../lib/cloud/budget.js");
const { collectAws } = await import("../lib/cloud/aws.js");
const { parseTerraform } = await import("../analysis/terraform.js");
const { declaredResources } = await import("../analysis/iac-drift.js");

type App = Awaited<ReturnType<typeof buildApp>>;
let app: App;
let headers: Record<string, string> = {};
let orgId = "";

const recorded = () => JSON.parse(readFileSync(new URL("../lib/cloud/fixtures/aws-recorded.json", import.meta.url), "utf8")) as Record<string, unknown>;
let current = recorded();
let failTest = false;

function mockSender(rec: Record<string, unknown>) {
  const cursors = new Map<string, number>();
  return {
    async send(command: unknown) {
      const name = (command as object).constructor.name;
      const input = (command as { input: Record<string, string> }).input;
      const entry = rec[name];
      if (entry === undefined) throw Object.assign(new Error("x"), { name: "AccessDenied" });
      if (Array.isArray(entry)) {
        const i = cursors.get(name) ?? 0;
        cursors.set(name, i + 1);
        return entry[i] ?? {};
      }
      const v = (entry as Record<string, Record<string, unknown>>)[input.Bucket ?? input.UserName ?? ""];
      if (!v || v.$error) throw Object.assign(new Error("x"), { name: (v?.$error as string) ?? "AccessDenied" });
      return v;
    },
  };
}

before(async () => {
  setCloudSessionFactory((_config, row) => ({
    test: async () => {
      if (failTest) throw Object.assign(new Error("denied"), { name: "AccessDenied" });
      return { identity: `arn:aws:sts::${row.accountId}:assumed-role/CodeGate/codegate-readonly` };
    },
    collect: async (budget) => {
      const s = mockSender(current);
      const b = new CallBudget({ ...budget.limits, minIntervalMs: 0 });
      return collectAws({ ec2: () => s, s3: () => s, rds: () => s, iam: () => s }, { accountId: row.accountId, regions: ["eu-west-3"], budget: b, now: new Date("2026-11-29T00:00:00Z") });
    },
  }));
  app = await buildApp(loadConfig());
  await app.ready();
  await prisma.authThrottle.deleteMany({});
  await prisma.user.deleteMany({ where: { email: "owner@it-cloud.test" } });
  const res = await app.inject({
    method: "POST",
    url: "/api/v1/auth/signup",
    payload: { email: "owner@it-cloud.test", password: "cloud-connector-password-1", name: "Owner", organizationName: "Org cloud", acceptTerms: true },
  });
  assert.equal(res.statusCode, 201, res.body);
  headers = { authorization: `Bearer ${res.json().token as string}` };
  orgId = (await prisma.user.findUniqueOrThrow({ where: { email: "owner@it-cloud.test" } })).organizationId;
});

after(async () => {
  setCloudSessionFactory(null);
  if (orgId) await prisma.organization.delete({ where: { id: orgId } }).catch(() => {});
  await app.close();
  getRedis(process.env.REDIS_URL!).disconnect();
  await prisma.$disconnect();
});

const TF = `
resource "aws_s3_bucket" "logs" {
  bucket = "acme-logs"
}
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket" "public" {
  bucket = "acme-public"
}
resource "aws_s3_bucket_public_access_block" "public" {
  bucket                  = aws_s3_bucket.public.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_db_instance" "app" {
  identifier        = "app-db"
  storage_encrypted = true
}
resource "aws_s3_bucket" "never_applied" {
  bucket = "acme-reports"
}
`;

test("cloud connectors: AWS role setup, test, sync into inventory and hub, drift against Terraform", async () => {
  // Guard rails on creation.
  const mismatch = await app.inject({ method: "POST", url: "/api/v1/cloud/connections", headers, payload: { provider: "aws", name: "Prod", accountId: "111122223333", roleArn: "arn:aws:iam::444455556666:role/CodeGate" } });
  assert.equal(mismatch.statusCode, 422);
  const created = await app.inject({ method: "POST", url: "/api/v1/cloud/connections", headers, payload: { provider: "aws", name: "Prod", accountId: "111122223333", roleArn: "arn:aws:iam::111122223333:role/CodeGateReadOnly" } });
  assert.equal(created.statusCode, 201, created.body);
  const conn = created.json().connection;
  assert.match(conn.settings.externalId, /^codegate-[0-9a-f]{36}$/);
  assert.equal(conn.setup.trustPolicy.Statement[0].Principal.AWS, "arn:aws:iam::999988887777:role/codegate-connector");
  assert.equal(conn.setup.trustPolicy.Statement[0].Condition.StringEquals["sts:ExternalId"], conn.settings.externalId);
  assert.equal(conn.setup.managedPolicy, "arn:aws:iam::aws:policy/SecurityAudit");
  const dup = await app.inject({ method: "POST", url: "/api/v1/cloud/connections", headers, payload: { provider: "aws", name: "Again", accountId: "111122223333", roleArn: "arn:aws:iam::111122223333:role/CodeGateReadOnly" } });
  assert.equal(dup.statusCode, 409);
  const base = `/api/v1/cloud/connections/${conn.id}`;

  // Connection test: failure is explained, success flips the status.
  failTest = true;
  const bad = (await app.inject({ method: "POST", url: `${base}/test`, headers })).json();
  assert.equal(bad.ok, false);
  assert.match(bad.message, /external id/);
  failTest = false;
  assert.equal((await app.inject({ method: "POST", url: `${base}/test`, headers })).json().ok, true);

  // Sync: every resource is an asset, failures go to the hub with source "cloud".
  const sync = await app.inject({ method: "POST", url: `${base}/sync`, headers });
  assert.equal(sync.statusCode, 200, sync.body);
  const summary = sync.json();
  assert.equal(summary.resources, 9);
  assert.equal(summary.partial, false);
  assert.equal(summary.created, 8);
  const assets = await prisma.asset.findMany({ where: { organizationId: orgId, type: "cloud_resource" } });
  assert.equal(assets.length, 10, "account + 9 resources");
  assert.ok(assets.every((a) => a.externalKey.startsWith("cloud:aws:111122223333")));
  const hub = async () => (await app.inject({ method: "GET", url: "/api/v1/vulnerabilities?source=cloud", headers })).json().total as number;
  assert.equal(await hub(), 8);

  // Drift: link a repository whose last scan read Terraform.
  const repo = await prisma.repository.create({ data: { organizationId: orgId, provider: "github", externalId: `it-cloud-${Date.now()}`, name: "acme/infra" } });
  await prisma.repositoryScan.create({
    data: { repositoryId: repo.id, organizationId: orgId, status: "done", finishedAt: new Date(), commitSha: "abc123", result: { iac: { terraform: declaredResources(parseTerraform("main.tf", TF)) } } as never },
  });
  const unknownRepo = await app.inject({ method: "PATCH", url: base, headers, payload: { repositoryIds: ["00000000-0000-4000-8000-000000000000"] } });
  assert.equal(unknownRepo.statusCode, 422);
  assert.equal((await app.inject({ method: "PATCH", url: base, headers, payload: { repositoryIds: [repo.id] } })).statusCode, 200);
  const drift = (await app.inject({ method: "GET", url: `${base}/drift`, headers })).json();
  const r = drift.repositories[0];
  assert.equal(r.name, "acme/infra");
  assert.deepEqual(r.missing.map((m: { address: string }) => m.address), ["aws_s3_bucket.never_applied"]);
  const changed = Object.fromEntries(r.changed.map((c: { address: string; changes: { field: string; severity: string }[] }) => [c.address, c.changes.map((x) => `${x.field}:${x.severity}`)]));
  assert.deepEqual(changed, { "aws_s3_bucket.public": ["public:high"], "aws_db_instance.app": ["public:high", "encrypted:high"] });
  assert.ok(drift.extra.some((e: { name: string }) => e.name === "web-1"), "resources no repository declares are extra");
  assert.equal(drift.summary.missing, 1);

  // Second sync: the public bucket was fixed and the IAM user deleted.
  current = recorded();
  (current.GetPublicAccessBlockCommand as Record<string, unknown>)["acme-public"] = { PublicAccessBlockConfiguration: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true } };
  (current.ListUsersCommand as { Users: unknown[] }[])[0]!.Users = [{ UserName: "ci-bot", Arn: "arn:aws:iam::111122223333:user/ci-bot" }];
  const again = (await app.inject({ method: "POST", url: `${base}/sync`, headers })).json();
  assert.equal(again.fixed, 2, "public bucket + alice's missing MFA");
  assert.equal(again.retired, 1);
  assert.equal(await hub(), 6);
  const alice = await prisma.asset.findFirstOrThrow({ where: { organizationId: orgId, externalKey: "cloud:aws:111122223333/arn:aws:iam::111122223333:user/alice" } });
  assert.equal(alice.status, "inactive");

  const inv = (await app.inject({ method: "GET", url: `${base}/inventory`, headers })).json();
  assert.equal(inv.resources.length, 8);
  assert.equal((await app.inject({ method: "DELETE", url: base, headers })).statusCode, 204);
  assert.equal((await app.inject({ method: "GET", url: `${base}/drift`, headers })).statusCode, 404);
});

test("cloud connectors: Azure and GCP secrets are encrypted and never returned", async () => {
  const secret = "azure-client-secret-value-123";
  const az = await app.inject({
    method: "POST",
    url: "/api/v1/cloud/connections",
    headers,
    payload: { provider: "azure", name: "Abonnement", subscriptionId: "00000000-0000-0000-0000-000000000001", tenantId: "00000000-0000-0000-0000-000000000002", clientId: "00000000-0000-0000-0000-000000000003", clientSecret: secret },
  });
  assert.equal(az.statusCode, 201, az.body);
  assert.ok(!az.body.includes(secret));
  assert.equal(az.json().connection.secretSet, true);
  const row = await prisma.cloudConnection.findUniqueOrThrow({ where: { id: az.json().connection.id } });
  assert.ok(row.secretEncrypted && !row.secretEncrypted.includes(secret));
  const list = await app.inject({ method: "GET", url: "/api/v1/cloud/connections", headers });
  assert.ok(!list.body.includes(secret) && !list.body.includes(row.secretEncrypted!));
  const audit = await prisma.auditEvent.findMany({ where: { organizationId: orgId, action: { startsWith: "cloud." } } });
  assert.ok(!JSON.stringify(audit).includes(secret));

  // Fake key for the route test: not a real private key.
  const key = JSON.stringify({ type: "service_account", project_id: "acme-prod", client_email: "cg@acme-prod.iam.gserviceaccount.com", private_key: "-----BEGIN PRIVATE KEY-----\nMIIEtest\n-----END PRIVATE KEY-----\n" }); // nosemgrep: generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account
  const wrong = await app.inject({ method: "POST", url: "/api/v1/cloud/connections", headers, payload: { provider: "gcp", name: "GCP", projectId: "other-proj", serviceAccountKey: key } });
  assert.equal(wrong.json().error, "key_project_mismatch");
  const gcp = await app.inject({ method: "POST", url: "/api/v1/cloud/connections", headers, payload: { provider: "gcp", name: "GCP", projectId: "acme-prod", serviceAccountKey: key } });
  assert.equal(gcp.statusCode, 201, gcp.body);
  assert.ok(!gcp.body.includes("PRIVATE KEY"));
  assert.equal(gcp.json().connection.settings.clientEmail, "cg@acme-prod.iam.gserviceaccount.com");
});
