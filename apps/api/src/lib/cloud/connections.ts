import { randomBytes } from "node:crypto";
import { prisma, type CloudConnection, type Prisma } from "@codegate/db";
import type { AppConfig } from "../../config.js";
import { decrypt } from "../crypto.js";
import type { CloudInventory, CloudResource } from "../../analysis/cloud-posture.js";
import { computeDrift, extraResources, type DeclaredResource } from "../../analysis/iac-drift.js";
import { CallBudget, errorCode, type CollectLimits } from "./budget.js";
import { assumeAwsRole, awsClientsFor, awsIdentity, collectAws, platformSts, AWS_SESSION_ACTIONS } from "./aws.js";
import { azureClientsFor, azureToken, collectAzure } from "./azure.js";
import { collectGcp, gcpApiFor, parseServiceAccountKey } from "./gcp.js";
import { importCloudInventory } from "./inventory-import.js";

/**
 * Cloud connections of an organization: settings, secret handling, the
 * connection test, the inventory sync and the IaC drift. Secrets are only
 * decrypted inside a session and never leave this module; errors are
 * reported by provider error code, never with the provider's message.
 */

export interface AwsSettings {
  roleArn: string;
  externalId: string;
  regions: string[];
}
export interface AzureSettings {
  tenantId: string;
  clientId: string;
}
export interface GcpSettings {
  clientEmail: string;
}

export interface CloudSession {
  /** Prove the credentials work; returns the identity seen by the provider. */
  test(): Promise<{ identity: string }>;
  collect(budget: CallBudget): Promise<CloudInventory>;
}

export type SessionFactory = (config: AppConfig, row: CloudConnection) => CloudSession;

export const newExternalId = () => `codegate-${randomBytes(18).toString("hex")}`;

function defaultSession(config: AppConfig, row: CloudConnection): CloudSession {
  switch (row.provider) {
    case "aws": {
      const s = row.settings as unknown as AwsSettings;
      const open = async () => awsClientsFor(await assumeAwsRole(platformSts(), { roleArn: s.roleArn, externalId: s.externalId, accountId: row.accountId }));
      return {
        test: async () => {
          const { sts } = await open();
          const id = await awsIdentity(sts);
          if (id.account !== row.accountId) throw Object.assign(new Error("account mismatch"), { code: "AccountMismatch" });
          return { identity: id.arn };
        },
        collect: async (budget) => collectAws((await open()).clients, { accountId: row.accountId, regions: s.regions, budget }),
      };
    }
    case "azure": {
      const s = row.settings as unknown as AzureSettings;
      const secret = () => ({ tenantId: s.tenantId, clientId: s.clientId, clientSecret: decrypt(row.secretEncrypted ?? "", config.ENCRYPTION_KEY) });
      return {
        test: async () => {
          await azureToken(secret());
          // One page of a list call proves the Reader role on the subscription.
          const it = azureClientsFor(secret(), row.accountId).storageAccounts()[Symbol.asyncIterator]();
          await it.next();
          return { identity: s.clientId };
        },
        collect: (budget) => collectAzure(azureClientsFor(secret(), row.accountId), { subscriptionId: row.accountId, budget }),
      };
    }
    case "gcp": {
      const key = () => {
        const k = parseServiceAccountKey(decrypt(row.secretEncrypted ?? "", config.ENCRYPTION_KEY));
        if (!k) throw Object.assign(new Error("bad key"), { code: "InvalidServiceAccountKey" });
        return k;
      };
      return {
        test: async () => {
          const k = key();
          await gcpApiFor(k, row.accountId).buckets();
          return { identity: k.client_email };
        },
        collect: (budget) => collectGcp(gcpApiFor(key(), row.accountId), { projectId: row.accountId, budget }),
      };
    }
  }
}

let factory: SessionFactory = defaultSession;
/** Tests only: replace the provider sessions with mocked SDK clients. */
export function setCloudSessionFactory(f: SessionFactory | null) {
  factory = f ?? defaultSession;
}

const ERROR_TEXT: Record<string, string> = {
  AccessDenied: "Accès refusé : vérifiez la relation d'approbation du rôle (principal CodeGate et external id) et la politique SecurityAudit.",
  AccessDeniedException: "Accès refusé par le fournisseur : vérifiez le rôle attribué (lecture seule).",
  AccountMismatch: "Le rôle appartient à un autre compte que celui déclaré.",
  CredentialsProviderError: "La plateforme CodeGate n'a pas d'identité AWS configurée pour assumer le rôle.",
  InvalidClientTokenId: "La plateforme CodeGate n'a pas d'identité AWS valide pour assumer le rôle.",
  CredentialUnavailableError: "Identifiants Azure refusés (tenant, client id ou secret).",
  AuthenticationError: "Identifiants Azure refusés (tenant, client id ou secret).",
  AuthorizationFailed: "Le principal de service n'a pas le rôle Reader sur l'abonnement.",
  InvalidServiceAccountKey: "Clé de compte de service GCP illisible.",
  "HTTP 403": "Accès refusé : le compte n'a pas le rôle demandé (Reader / Viewer).",
  "HTTP 401": "Identifiants refusés par le fournisseur.",
};
export const describeError = (code: string) => ERROR_TEXT[code] ?? `Échec de l'appel au fournisseur (${code}).`;

/** Settings safe to return: never the secret, never a key. */
export function publicConnection(row: CloudConnection, principalArn?: string) {
  const settings = row.settings as Record<string, unknown>;
  return {
    id: row.id,
    provider: row.provider,
    name: row.name,
    accountId: row.accountId,
    settings,
    secretSet: !!row.secretEncrypted,
    repositoryIds: row.repositoryIds,
    status: row.status,
    lastTestAt: row.lastTestAt,
    lastError: row.lastError,
    lastSyncAt: row.lastSyncAt,
    lastSync: row.lastSync,
    createdAt: row.createdAt,
    ...(row.provider === "aws" ? { setup: awsSetup(settings as unknown as AwsSettings, principalArn) } : {}),
  };
}

/** What the customer pastes in their account to create the role. */
export function awsSetup(s: AwsSettings, principalArn?: string) {
  const principal = principalArn ?? "arn:aws:iam::<COMPTE_CODEGATE>:root";
  const roleName = s.roleArn.split("/").pop() ?? "CodeGateReadOnly";
  const trustPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { AWS: principal }, Action: "sts:AssumeRole", Condition: { StringEquals: { "sts:ExternalId": s.externalId } } }],
  };
  return {
    trustPolicy,
    managedPolicy: "arn:aws:iam::aws:policy/SecurityAudit",
    alternativePolicy: "arn:aws:iam::aws:policy/ReadOnlyAccess",
    sessionActions: AWS_SESSION_ACTIONS,
    commands: [
      `aws iam create-role --role-name ${roleName} --assume-role-policy-document file://codegate-trust.json`,
      `aws iam attach-role-policy --role-name ${roleName} --policy-arn arn:aws:iam::aws:policy/SecurityAudit`,
    ],
    principalConfigured: !!principalArn,
  };
}

export async function testConnection(config: AppConfig, row: CloudConnection) {
  const now = new Date();
  try {
    const r = await factory(config, row).test();
    await prisma.cloudConnection.update({ where: { id: row.id }, data: { status: "ok", lastTestAt: now, lastError: null } });
    return { ok: true as const, identity: r.identity };
  } catch (err) {
    const code = errorCode(err);
    const message = describeError(code);
    await prisma.cloudConnection.update({ where: { id: row.id }, data: { status: "error", lastTestAt: now, lastError: message } });
    return { ok: false as const, code, message };
  }
}

export async function syncConnection(config: AppConfig, row: CloudConnection, actorId: string | null, limits?: CollectLimits) {
  const now = new Date();
  let inventory: CloudInventory;
  try {
    inventory = await factory(config, row).collect(new CallBudget(limits));
  } catch (err) {
    const message = describeError(errorCode(err));
    await prisma.cloudConnection.update({ where: { id: row.id }, data: { status: "error", lastError: message } });
    return { ok: false as const, message };
  }
  // Nothing read at all (every listing denied): keep the previous view.
  if (inventory.partial && inventory.resources.length === 0 && inventory.warnings.length) {
    const message = `Inventaire illisible : ${inventory.warnings.slice(0, 3).join(" ; ")}`;
    await prisma.cloudConnection.update({ where: { id: row.id }, data: { status: "error", lastError: message.slice(0, 500) } });
    return { ok: false as const, message };
  }
  const previous = ((row.inventory as unknown as CloudResource[] | null) ?? []).map((r) => r.uid);
  const result = await importCloudInventory({ organizationId: row.organizationId, connectionId: row.id, connectionName: row.name, inventory, previousUids: previous, actorId, now });
  const byKind: Record<string, number> = {};
  for (const r of inventory.resources) byKind[r.kind] = (byKind[r.kind] ?? 0) + 1;
  const summary = { ...result, byKind, partial: inventory.partial, warnings: inventory.warnings, calls: inventory.calls, at: now.toISOString() };
  // A partial view does not replace the snapshot used for drift and retirement.
  const keep = inventory.partial ? mergeInventory(previous.length ? (row.inventory as unknown as CloudResource[]) : [], inventory.resources) : inventory.resources;
  await prisma.cloudConnection.update({
    where: { id: row.id },
    data: { status: "ok", lastError: null, lastSyncAt: now, lastSync: summary as Prisma.InputJsonValue, inventory: keep as unknown as Prisma.InputJsonValue },
  });
  return { ok: true as const, summary };
}

function mergeInventory(previous: CloudResource[], fresh: CloudResource[]): CloudResource[] {
  const byUid = new Map(previous.map((r) => [r.uid, r]));
  for (const r of fresh) byUid.set(r.uid, r);
  return [...byUid.values()];
}

/** Drift of every linked repository (latest completed scan) against the last inventory. */
export async function driftForConnection(row: CloudConnection) {
  const inventory = (row.inventory as unknown as CloudResource[] | null) ?? [];
  const repos = row.repositoryIds.length
    ? await prisma.repository.findMany({ where: { id: { in: row.repositoryIds }, organizationId: row.organizationId }, select: { id: true, name: true } })
    : [];
  const all: DeclaredResource[] = [];
  const repositories = [];
  for (const repo of repos) {
    const scan = await prisma.repositoryScan.findFirst({
      where: { repositoryId: repo.id, status: "done" },
      orderBy: { createdAt: "desc" },
      select: { id: true, finishedAt: true, commitSha: true, result: true },
    });
    const iac = (scan?.result as { iac?: { terraform?: DeclaredResource[] } } | null)?.iac;
    const declared = (iac?.terraform ?? []).filter((d) => d.provider === row.provider);
    all.push(...declared);
    repositories.push({
      id: repo.id,
      name: repo.name,
      scan: scan ? { id: scan.id, finishedAt: scan.finishedAt, commitSha: scan.commitSha, terraformRead: !!iac } : null,
      declared: declared.length,
      ...computeDrift(declared, inventory, row.provider),
    });
  }
  const extra = row.repositoryIds.length ? extraResources(all, inventory).map((r) => ({ uid: r.uid, name: r.name, kind: r.kind, region: r.region, resourceType: r.resourceType })) : [];
  return {
    inventoryAt: row.lastSyncAt,
    resources: inventory.length,
    repositories,
    extra,
    summary: {
      missing: repositories.reduce((n, r) => n + r.missing.length, 0),
      changed: repositories.reduce((n, r) => n + r.changed.length, 0),
      unresolved: repositories.reduce((n, r) => n + r.unresolved.length, 0),
      extra: extra.length,
    },
  };
}
