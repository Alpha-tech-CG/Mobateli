import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient, type AssumeRoleCommandOutput, type GetCallerIdentityCommandOutput } from "@aws-sdk/client-sts";
import { DescribeInstancesCommand, DescribeSecurityGroupsCommand, EC2Client, type DescribeInstancesCommandOutput, type DescribeSecurityGroupsCommandOutput, type IpPermission } from "@aws-sdk/client-ec2";
import {
  GetBucketAclCommand,
  GetBucketEncryptionCommand,
  GetBucketPolicyStatusCommand,
  GetBucketVersioningCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
  S3Client,
  type GetBucketAclCommandOutput,
  type GetBucketPolicyStatusCommandOutput,
  type GetBucketVersioningCommandOutput,
  type GetPublicAccessBlockCommandOutput,
  type ListBucketsCommandOutput,
} from "@aws-sdk/client-s3";
import { DescribeDBInstancesCommand, RDSClient, type DescribeDBInstancesCommandOutput } from "@aws-sdk/client-rds";
import { GetLoginProfileCommand, IAMClient, ListAccessKeysCommand, ListMFADevicesCommand, ListUsersCommand, type ListAccessKeysCommandOutput, type ListMFADevicesCommandOutput, type ListUsersCommandOutput } from "@aws-sdk/client-iam";
import { isWorld, normProtocol, normalizeRules, type CloudInventory, type CloudResource, type WorldOpenRule } from "../../analysis/cloud-posture.js";
import type { CallBudget } from "./budget.js";

/**
 * AWS connector: CodeGate's own identity assumes a cross-account role the
 * customer created (trust policy pinned to CodeGate's account and to an
 * external id unique to the connection — confused deputy protection). The
 * role carries `SecurityAudit` (or `ReadOnlyAccess`) only, and the session is
 * further restricted by an inline session policy listing exactly the
 * read calls below: even an over-privileged role cannot write through it.
 */

/** The only actions the session may perform (intersected with the role's policies). */
export const AWS_SESSION_ACTIONS = [
  "sts:GetCallerIdentity",
  "ec2:DescribeInstances",
  "ec2:DescribeSecurityGroups",
  "s3:ListAllMyBuckets",
  "s3:GetBucketAcl",
  "s3:GetBucketPolicyStatus",
  "s3:GetBucketPublicAccessBlock",
  "s3:GetEncryptionConfiguration",
  "s3:GetBucketVersioning",
  "rds:DescribeDBInstances",
  "iam:ListUsers",
  "iam:GetLoginProfile",
  "iam:ListMFADevices",
  "iam:ListAccessKeys",
] as const;

export const AWS_SESSION_POLICY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: [...AWS_SESSION_ACTIONS], Resource: "*" }],
});

/** Anything with `send(command)`: the real SDK clients, or a recorded mock in tests. */
export interface Sender {
  send(command: unknown): Promise<unknown>;
}

export interface AwsClients {
  ec2(region: string): Sender;
  s3(region: string): Sender;
  rds(region: string): Sender;
  iam(): Sender;
}

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiration?: Date;
}

/** Assume the customer's role (15 min session) and check it lands in the expected account. */
export async function assumeAwsRole(sts: Sender, p: { roleArn: string; externalId: string; accountId: string }): Promise<AwsCredentials> {
  const out = (await sts.send(
    new AssumeRoleCommand({ RoleArn: p.roleArn, RoleSessionName: "codegate-readonly", ExternalId: p.externalId, DurationSeconds: 900, Policy: AWS_SESSION_POLICY }),
  )) as AssumeRoleCommandOutput;
  const c = out.Credentials;
  if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken) throw Object.assign(new Error("no credentials"), { code: "AssumeRoleNoCredentials" });
  const account = out.AssumedRoleUser?.Arn?.split(":")[4];
  if (account && account !== p.accountId) throw Object.assign(new Error("account mismatch"), { code: "AccountMismatch" });
  return { accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken, ...(c.Expiration ? { expiration: c.Expiration } : {}) };
}

export async function awsIdentity(sts: Sender): Promise<{ account: string; arn: string }> {
  const out = (await sts.send(new GetCallerIdentityCommand({}))) as GetCallerIdentityCommandOutput;
  return { account: out.Account ?? "", arn: out.Arn ?? "" };
}

/** CodeGate's own STS client (default credential chain of the platform). */
export function platformSts(): Sender {
  return new STSClient({ region: process.env.AWS_REGION ?? "us-east-1", maxAttempts: 3 });
}

export function awsClientsFor(credentials: AwsCredentials): { clients: AwsClients; sts: Sender } {
  const opts = (region: string) => ({ region, credentials, maxAttempts: 3 });
  const cache = new Map<string, Sender>();
  const get = (key: string, make: () => Sender) => {
    if (!cache.has(key)) cache.set(key, make());
    return cache.get(key)!;
  };
  return {
    sts: new STSClient(opts("us-east-1")),
    clients: {
      ec2: (r) => get(`ec2:${r}`, () => new EC2Client(opts(r))),
      s3: (r) => get(`s3:${r}`, () => new S3Client(opts(r))),
      rds: (r) => get(`rds:${r}`, () => new RDSClient(opts(r))),
      iam: () => get("iam", () => new IAMClient(opts("us-east-1"))),
    },
  };
}

function worldRules(perms: IpPermission[] | undefined): WorldOpenRule[] {
  const out: WorldOpenRule[] = [];
  for (const p of perms ?? []) {
    const open = (p.IpRanges ?? []).some((r) => isWorld(r.CidrIp)) || (p.Ipv6Ranges ?? []).some((r) => isWorld(r.CidrIpv6));
    if (!open) continue;
    const protocol = normProtocol(p.IpProtocol);
    if (protocol === "all") out.push({ protocol, fromPort: 0, toPort: 65535 });
    else if (protocol === "tcp" || protocol === "udp") out.push({ protocol, fromPort: p.FromPort ?? 0, toPort: p.ToPort ?? 65535 });
  }
  return normalizeRules(out);
}

const ALL_USERS = /acs\.amazonaws\.com\/groups\/global\/(AllUsers|AuthenticatedUsers)$/;

export async function collectAws(clients: AwsClients, p: { accountId: string; regions: string[]; budget: CallBudget; now?: Date }): Promise<CloudInventory> {
  const { budget, accountId } = p;
  const now = p.now ?? new Date();
  const resources: CloudResource[] = [];
  const add = (r: CloudResource) => {
    if (!budget.admit()) return false;
    resources.push(r);
    return true;
  };

  for (const region of p.regions) {
    // ── EC2 instances ──
    let token: string | undefined;
    for (let page = 0; page < budget.limits.maxPages; page++) {
      const res = await budget.call(`ec2:DescribeInstances ${region}`, () => clients.ec2(region).send(new DescribeInstancesCommand({ MaxResults: 1000, NextToken: token })) as Promise<DescribeInstancesCommandOutput>, { listing: true });
      if (!res.ok) break;
      for (const i of (res.value.Reservations ?? []).flatMap((r) => r.Instances ?? [])) {
        if (!i.InstanceId || i.State?.Name === "terminated") continue;
        const name = i.Tags?.find((t) => t.Key === "Name")?.Value ?? i.InstanceId;
        add({ provider: "aws", kind: "compute", uid: `arn:aws:ec2:${region}:${accountId}:instance/${i.InstanceId}`, name, region, resourceType: "AwsEc2Instance", attributes: { public: !!i.PublicIpAddress } });
      }
      token = res.value.NextToken;
      if (!token) break;
      if (page === budget.limits.maxPages - 1) budget.partial = true;
    }

    // ── Security groups ──
    token = undefined;
    for (let page = 0; page < budget.limits.maxPages; page++) {
      const res = await budget.call(`ec2:DescribeSecurityGroups ${region}`, () => clients.ec2(region).send(new DescribeSecurityGroupsCommand({ MaxResults: 1000, NextToken: token })) as Promise<DescribeSecurityGroupsCommandOutput>, { listing: true });
      if (!res.ok) break;
      for (const g of res.value.SecurityGroups ?? []) {
        if (!g.GroupId) continue;
        add({ provider: "aws", kind: "firewall", uid: `arn:aws:ec2:${region}:${accountId}:security-group/${g.GroupId}`, name: g.GroupName ?? g.GroupId, region, resourceType: "AwsEc2SecurityGroup", attributes: { worldOpen: worldRules(g.IpPermissions) } });
      }
      token = res.value.NextToken;
      if (!token) break;
      if (page === budget.limits.maxPages - 1) budget.partial = true;
    }

    // ── RDS ──
    let marker: string | undefined;
    for (let page = 0; page < budget.limits.maxPages; page++) {
      const res = await budget.call(`rds:DescribeDBInstances ${region}`, () => clients.rds(region).send(new DescribeDBInstancesCommand({ MaxRecords: 100, Marker: marker })) as Promise<DescribeDBInstancesCommandOutput>, { listing: true });
      if (!res.ok) break;
      for (const d of res.value.DBInstances ?? []) {
        if (!d.DBInstanceIdentifier) continue;
        add({ provider: "aws", kind: "database", uid: d.DBInstanceArn ?? `arn:aws:rds:${region}:${accountId}:db:${d.DBInstanceIdentifier}`, name: d.DBInstanceIdentifier, region, resourceType: "AwsRdsDbInstance", attributes: { public: d.PubliclyAccessible ?? null, encrypted: d.StorageEncrypted ?? null } });
      }
      marker = res.value.Marker;
      if (!marker) break;
      if (page === budget.limits.maxPages - 1) budget.partial = true;
    }
  }

  // ── S3 (global listing, per-bucket region) ──
  const home = p.regions[0] ?? "us-east-1";
  let cont: string | undefined;
  const buckets: { name: string; region: string }[] = [];
  for (let page = 0; page < budget.limits.maxPages; page++) {
    const res = await budget.call("s3:ListBuckets", () => clients.s3(home).send(new ListBucketsCommand({ MaxBuckets: 1000, ContinuationToken: cont })) as Promise<ListBucketsCommandOutput>, { listing: true });
    if (!res.ok) break;
    for (const b of res.value.Buckets ?? []) if (b.Name) buckets.push({ name: b.Name, region: b.BucketRegion ?? home });
    cont = res.value.ContinuationToken;
    if (!cont) break;
    if (page === budget.limits.maxPages - 1) budget.partial = true;
  }
  for (const b of buckets) {
    if (budget.exhausted) {
      budget.partial = true;
      break;
    }
    const s3 = clients.s3(b.region);
    const pab = await budget.call(`s3:GetPublicAccessBlock ${b.name}`, () => s3.send(new GetPublicAccessBlockCommand({ Bucket: b.name })) as Promise<GetPublicAccessBlockCommandOutput>, { expected: (c) => c === "NoSuchPublicAccessBlockConfiguration" });
    const blocked = pab.ok && !!pab.value.PublicAccessBlockConfiguration && Object.values(pab.value.PublicAccessBlockConfiguration).every((v) => v === true);
    let pub: boolean | null = blocked ? false : null;
    if (!blocked) {
      const status = await budget.call(`s3:GetBucketPolicyStatus ${b.name}`, () => s3.send(new GetBucketPolicyStatusCommand({ Bucket: b.name })) as Promise<GetBucketPolicyStatusCommandOutput>, { expected: (c) => c === "NoSuchBucketPolicy" });
      const acl = await budget.call(`s3:GetBucketAcl ${b.name}`, () => s3.send(new GetBucketAclCommand({ Bucket: b.name })) as Promise<GetBucketAclCommandOutput>);
      const viaPolicy = status.ok ? status.value.PolicyStatus?.IsPublic === true : status.code === "NoSuchBucketPolicy" ? false : null;
      const viaAcl = acl.ok ? (acl.value.Grants ?? []).some((g) => ALL_USERS.test(g.Grantee?.URI ?? "")) : null;
      pub = viaPolicy === true || viaAcl === true ? true : viaPolicy === false && viaAcl === false ? false : null;
    }
    const enc = await budget.call(`s3:GetBucketEncryption ${b.name}`, () => s3.send(new GetBucketEncryptionCommand({ Bucket: b.name })), { expected: (c) => c === "ServerSideEncryptionConfigurationNotFoundError" });
    const ver = await budget.call(`s3:GetBucketVersioning ${b.name}`, () => s3.send(new GetBucketVersioningCommand({ Bucket: b.name })) as Promise<GetBucketVersioningCommandOutput>);
    const added = add({
      provider: "aws",
      kind: "bucket",
      uid: `arn:aws:s3:::${b.name}`,
      name: b.name,
      region: b.region,
      resourceType: "AwsS3Bucket",
      attributes: {
        public: pub,
        encrypted: enc.ok ? true : enc.code === "ServerSideEncryptionConfigurationNotFoundError" ? false : null,
        versioning: ver.ok ? ver.value.Status === "Enabled" : null,
      },
    });
    if (!added) break;
  }

  // ── IAM users (global) ──
  const iam = clients.iam();
  let iamMarker: string | undefined;
  const users: { name: string; arn: string }[] = [];
  for (let page = 0; page < budget.limits.maxPages; page++) {
    const res = await budget.call("iam:ListUsers", () => iam.send(new ListUsersCommand({ MaxItems: 1000, Marker: iamMarker })) as Promise<ListUsersCommandOutput>, { listing: true });
    if (!res.ok) break;
    for (const u of res.value.Users ?? []) if (u.UserName && u.Arn) users.push({ name: u.UserName, arn: u.Arn });
    iamMarker = res.value.IsTruncated ? res.value.Marker : undefined;
    if (!iamMarker) break;
    if (page === budget.limits.maxPages - 1) budget.partial = true;
  }
  for (const u of users) {
    if (budget.exhausted) {
      budget.partial = true;
      break;
    }
    const login = await budget.call(`iam:GetLoginProfile ${u.name}`, () => iam.send(new GetLoginProfileCommand({ UserName: u.name })), { expected: (c) => c === "NoSuchEntity" || c === "NoSuchEntityException" });
    const mfa = await budget.call(`iam:ListMFADevices ${u.name}`, () => iam.send(new ListMFADevicesCommand({ UserName: u.name })) as Promise<ListMFADevicesCommandOutput>);
    const keys = await budget.call(`iam:ListAccessKeys ${u.name}`, () => iam.send(new ListAccessKeysCommand({ UserName: u.name })) as Promise<ListAccessKeysCommandOutput>);
    const added = add({
      provider: "aws",
      kind: "iam_user",
      uid: u.arn,
      name: u.name,
      region: null,
      resourceType: "AwsIamUser",
      attributes: {
        consoleAccess: login.ok ? true : login.code.startsWith("NoSuchEntity") ? false : null,
        mfa: mfa.ok ? (mfa.value.MFADevices ?? []).length > 0 : null,
        accessKeys: keys.ok
          ? (keys.value.AccessKeyMetadata ?? []).map((k) => ({
              suffix: (k.AccessKeyId ?? "").slice(-4),
              ageDays: k.CreateDate ? Math.floor((now.getTime() - new Date(k.CreateDate).getTime()) / 86_400_000) : 0,
              active: k.Status === "Active",
            }))
          : null,
      },
    });
    if (!added) break;
  }

  return { provider: "aws", accountId, resources, partial: budget.partial, warnings: budget.warnings, calls: budget.calls };
}
