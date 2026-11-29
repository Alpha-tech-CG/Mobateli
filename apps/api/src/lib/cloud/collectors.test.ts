import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { AssumeRoleCommand } from "@aws-sdk/client-sts";
import { CallBudget, errorCode } from "./budget.js";
import { assumeAwsRole, AWS_SESSION_ACTIONS, AWS_SESSION_POLICY, collectAws, type AwsClients, type Sender } from "./aws.js";
import { azureWorldRules, collectAzure, resourceGroupOf, type AzureClients } from "./azure.js";
import { collectGcp, gcpWorldRules, parseServiceAccountKey, type GcpApi } from "./gcp.js";
import { evaluateInventory } from "../../analysis/cloud-posture.js";

// Recorded provider responses replayed by mocked SDK clients: no cloud account is ever called.
const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8")) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const NOW = new Date("2026-11-29T00:00:00Z");
const noSleep = async () => {};
const budget = (over: Partial<CallBudget["limits"]> = {}) => new CallBudget({ maxCalls: 1500, minIntervalMs: 0, maxResources: 2000, maxPages: 20, ...over }, noSleep);

function awsMock(rec: Record<string, unknown>) {
  const sent: string[] = [];
  const cursors = new Map<string, number>();
  const sender: Sender = {
    async send(command: unknown) {
      const name = (command as object).constructor.name;
      const input = (command as { input: Record<string, string> }).input;
      sent.push(name);
      const entry = rec[name];
      if (entry === undefined) throw Object.assign(new Error("not recorded"), { name: "AccessDenied" });
      if (Array.isArray(entry)) {
        const i = cursors.get(name) ?? 0;
        cursors.set(name, i + 1);
        return entry[i] ?? {};
      }
      const key = input.Bucket ?? input.UserName;
      const value = (entry as Record<string, unknown>)[key!] as Record<string, unknown> | undefined;
      if (value?.$error) throw Object.assign(new Error("recorded error"), { name: value.$error });
      if (!value) throw Object.assign(new Error("not recorded"), { name: "AccessDenied" });
      return value;
    },
  };
  const clients: AwsClients = { ec2: () => sender, s3: () => sender, rds: () => sender, iam: () => sender };
  return { clients, sent };
}

test("aws: inventory from recorded responses, paginated, read-only calls only", async () => {
  const { clients, sent } = awsMock(fixture("aws-recorded.json"));
  const inv = await collectAws(clients, { accountId: "111122223333", regions: ["eu-west-3"], budget: budget(), now: NOW });
  assert.equal(inv.partial, false, inv.warnings.join("; "));
  const byName = new Map(inv.resources.map((r) => [r.name, r]));
  assert.ok(byName.has("web-1") && byName.has("i-0def"), "two pages of instances read");
  assert.ok(!byName.has("i-0old"), "terminated instances skipped");
  assert.equal(byName.get("web-1")!.attributes.public, true);
  assert.deepEqual(byName.get("web")!.attributes.worldOpen, [
    { protocol: "tcp", fromPort: 22, toPort: 22 },
    { protocol: "tcp", fromPort: 443, toPort: 443 },
  ]);
  assert.deepEqual(byName.get("default")!.attributes.worldOpen, [{ protocol: "all", fromPort: 0, toPort: 65535 }]);
  assert.deepEqual(byName.get("app-db")!.attributes, { public: true, encrypted: false });
  assert.deepEqual(byName.get("acme-logs")!.attributes, { public: false, encrypted: true, versioning: true });
  assert.deepEqual(byName.get("acme-public")!.attributes, { public: true, encrypted: true, versioning: false });
  assert.equal(byName.get("alice")!.attributes.consoleAccess, true);
  assert.equal(byName.get("alice")!.attributes.mfa, false);
  assert.equal(byName.get("ci-bot")!.attributes.consoleAccess, false);
  assert.deepEqual(byName.get("ci-bot")!.attributes.accessKeys, [
    { suffix: "1234", ageDays: 485, active: true },
    { suffix: "9999", ageDays: 1063, active: false },
  ]);
  assert.ok(sent.every((n) => /^(Describe|List|Get)/.test(n)), `only read calls: ${[...new Set(sent)].join(", ")}`);

  const findings = evaluateInventory(inv);
  const rules = [...findings.values()].flat().map((f) => f.ruleId).sort();
  assert.deepEqual(rules, [
    "cloud.config.bucket_versioning_disabled",
    "cloud.encryption.database_unencrypted",
    "cloud.iam.access_key_old",
    "cloud.mfa.user_without_mfa",
    "cloud.network.admin_port_open",
    "cloud.network.admin_port_open",
    "cloud.network.database_public",
    "cloud.storage.bucket_public",
  ]);
  const key = findings.get("arn:aws:iam::111122223333:user/ci-bot")![0]!;
  assert.equal(key.severity, "high", "an active key older than a year is high");
  assert.ok(!JSON.stringify([...findings.values()]).includes("AKIAEXAMPLEKEY"), "full key ids are never kept");
});

test("aws: a denied listing marks the inventory partial; a denied detail only leaves the attribute unknown", async () => {
  const rec = fixture("aws-recorded.json");
  delete rec.DescribeDBInstancesCommand;
  delete rec.GetBucketVersioningCommand;
  const { clients } = awsMock(rec);
  const inv = await collectAws(clients, { accountId: "111122223333", regions: ["eu-west-3"], budget: budget(), now: NOW });
  assert.equal(inv.partial, true);
  assert.ok(inv.warnings.some((w) => w.startsWith("rds:DescribeDBInstances") && w.endsWith("AccessDenied")));
  assert.equal(inv.resources.find((r) => r.name === "acme-logs")!.attributes.versioning, null);
});

test("aws: caps on calls and resources stop the sync and mark it partial", async () => {
  const few = await collectAws(awsMock(fixture("aws-recorded.json")).clients, { accountId: "111122223333", regions: ["eu-west-3"], budget: budget({ maxCalls: 3 }), now: NOW });
  assert.equal(few.partial, true);
  assert.equal(few.calls, 3);
  const small = await collectAws(awsMock(fixture("aws-recorded.json")).clients, { accountId: "111122223333", regions: ["eu-west-3"], budget: budget({ maxResources: 2 }), now: NOW });
  assert.equal(small.resources.length, 2);
  assert.equal(small.partial, true);
});

test("aws: the role session is pinned to the external id and a read-only session policy", async () => {
  let input: Record<string, unknown> = {};
  const sts: Sender = {
    async send(c: unknown) {
      assert.ok(c instanceof AssumeRoleCommand);
      input = c.input as unknown as Record<string, unknown>;
      return { Credentials: { AccessKeyId: "ASIA", SecretAccessKey: "s", SessionToken: "t" }, AssumedRoleUser: { Arn: "arn:aws:sts::111122223333:assumed-role/CodeGate/codegate-readonly" } };
    },
  };
  await assumeAwsRole(sts, { roleArn: "arn:aws:iam::111122223333:role/CodeGate", externalId: "codegate-x", accountId: "111122223333" });
  assert.equal(input.ExternalId, "codegate-x");
  assert.equal(input.DurationSeconds, 900);
  assert.equal(input.Policy, AWS_SESSION_POLICY);
  assert.ok(AWS_SESSION_ACTIONS.every((a) => /:(Get|List|Describe)/.test(a)), "the session policy only allows reads");
  await assert.rejects(assumeAwsRole(sts, { roleArn: "arn:aws:iam::111122223333:role/CodeGate", externalId: "x", accountId: "999999999999" }), (e: unknown) => errorCode(e) === "AccountMismatch");
});

async function* iter<T>(items: T[]) {
  for (const i of items) yield i;
}

test("azure: Reader inventory — public storage, RDP open to Internet, public SQL server", async () => {
  const rec = fixture("azure-recorded.json");
  const clients: AzureClients = {
    virtualMachines: () => iter(rec.virtualMachines),
    storageAccounts: () => iter(rec.storageAccounts),
    blobServiceProperties: async (rg, name) => {
      assert.equal(rg, "rg-app");
      return (rec.blobServiceProperties as Record<string, { isVersioningEnabled?: boolean }>)[name]!;
    },
    networkSecurityGroups: () => iter(rec.networkSecurityGroups),
    sqlServers: () => iter(rec.sqlServers),
  };
  const inv = await collectAzure(clients, { subscriptionId: "00000000-0000-0000-0000-000000000001", budget: budget() });
  assert.equal(inv.partial, false);
  assert.equal(inv.resources.length, 4);
  const by = new Map(inv.resources.map((r) => [r.name, r]));
  assert.deepEqual(by.get("acmedata")!.attributes, { public: true, encrypted: true, versioning: false });
  assert.deepEqual(by.get("nsg-app")!.attributes.worldOpen, [
    { protocol: "tcp", fromPort: 443, toPort: 443 },
    { protocol: "tcp", fromPort: 3389, toPort: 3389 },
  ]);
  assert.equal(by.get("sql-app")!.attributes.public, true);
  const rules = [...evaluateInventory(inv).values()].flat().map((f) => f.ruleId).sort();
  assert.deepEqual(rules, ["cloud.config.bucket_versioning_disabled", "cloud.network.admin_port_open", "cloud.network.database_public", "cloud.storage.bucket_public"]);
  assert.equal(resourceGroupOf("/subscriptions/x/resourceGroups/My-RG/providers/a/b/c"), "My-RG");
  assert.deepEqual(azureWorldRules([{ direction: "Inbound", access: "Allow", sourceAddressPrefixes: ["10.0.0.0/8"], destinationPortRange: "22" }]), []);
});

test("azure: an iterator that fails mid-way marks the inventory partial", async () => {
  async function* broken() {
    yield { id: "/subscriptions/s/resourceGroups/r/providers/Microsoft.Compute/virtualMachines/a", name: "a" };
    throw Object.assign(new Error("boom"), { code: "AuthorizationFailed" });
  }
  const clients: AzureClients = { virtualMachines: broken, storageAccounts: () => iter([]), blobServiceProperties: async () => ({}), networkSecurityGroups: () => iter([]), sqlServers: () => iter([]) };
  const inv = await collectAzure(clients, { subscriptionId: "s", budget: budget() });
  assert.equal(inv.partial, true);
  assert.ok(inv.warnings[0]!.includes("AuthorizationFailed"));
});

test("gcp: Viewer inventory — paginated buckets, allUsers binding, world-open firewall and Cloud SQL", async () => {
  const rec = fixture("gcp-recorded.json");
  const pages = rec.buckets as { items: never[]; nextPageToken?: string }[];
  const api: GcpApi = {
    instances: () => iter(rec.instances),
    firewalls: () => iter(rec.firewalls),
    buckets: async (token) => (token === "p2" ? pages[1]! : pages[0]!),
    bucketPolicy: async (name) => (rec.bucketPolicy as Record<string, never>)[name] ?? { bindings: [] },
    sqlInstances: async () => (rec.sqlInstances as never[])[0]!,
  };
  const inv = await collectGcp(api, { projectId: "acme-prod", budget: budget() });
  assert.equal(inv.partial, false);
  const by = new Map(inv.resources.map((r) => [r.name, r]));
  assert.equal(by.get("api-1")!.attributes.public, true);
  assert.equal(by.get("api-1")!.region, "europe-west9-a");
  assert.deepEqual(by.get("allow-ssh")!.attributes.worldOpen, [
    { protocol: "tcp", fromPort: 22, toPort: 22 },
    { protocol: "tcp", fromPort: 8000, toPort: 8080 },
  ]);
  assert.deepEqual(by.get("internal")!.attributes.worldOpen, []);
  assert.equal(by.get("acme-assets")!.attributes.public, true);
  assert.equal(by.get("acme-backups")!.attributes.public, false, "publicAccessPrevention=enforced needs no policy read");
  assert.equal(by.get("pg-main")!.attributes.public, true);
  const rules = [...evaluateInventory(inv).values()].flat().map((f) => f.ruleId).sort();
  assert.deepEqual(rules, ["cloud.config.bucket_versioning_disabled", "cloud.network.admin_port_open", "cloud.network.database_public", "cloud.network.ingress_open", "cloud.storage.bucket_public"]);
  assert.deepEqual(gcpWorldRules({ direction: "EGRESS", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp" }] }), []);
});

test("gcp: service account key validation keeps only what is needed", () => {
  // Fake key for the shape check: not a real private key.
  const key = JSON.stringify({ type: "service_account", project_id: "acme-prod", client_email: "cg@acme-prod.iam.gserviceaccount.com", private_key: "-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n", client_id: "1", auth_uri: "x" }); // nosemgrep: generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account
  const k = parseServiceAccountKey(key)!;
  assert.equal(k.project_id, "acme-prod");
  assert.ok(!("client_id" in k));
  assert.equal(parseServiceAccountKey('{"type":"authorized_user"}'), null);
  assert.equal(parseServiceAccountKey("not json"), null);
});

test("budget: spaces calls by the configured interval", async () => {
  let clock = 0;
  const waits: number[] = [];
  const b = new CallBudget({ maxCalls: 10, minIntervalMs: 100, maxResources: 10, maxPages: 5 }, async (ms) => {
    waits.push(ms);
    clock += ms;
  }, () => clock);
  await b.tick("a");
  clock += 30;
  await b.tick("b");
  assert.deepEqual(waits, [70]);
  assert.equal(b.calls, 2);
});
