import { prisma, type Prisma } from "@codegate/db";
import { evaluateResource, type CloudInventory, type CloudResource } from "../../analysis/cloud-posture.js";
import { recordAssetChange, upsertAsset } from "../assets.js";
import { syncVulnerabilities } from "../vuln-hub.js";

/**
 * Write a connector inventory into the Asset Inventory and the Vulnerability
 * Hub. Same keys as the Prowler import (`cloud:<provider>:<account>` and
 * `<account key>/<resource uid>`) so a resource seen by both is one asset;
 * findings are scoped to the connection so a Prowler report and a connector
 * sync never close each other's entries. Unlike the import, every resource is
 * an asset, failing or not — this is an inventory.
 */

export const connectorScope = (connectionId: string) => `connector:${connectionId}`;

export async function importCloudInventory(p: {
  organizationId: string;
  connectionId: string;
  connectionName: string;
  inventory: CloudInventory;
  /** Resource uids of the previous sync, to retire what disappeared. */
  previousUids: string[];
  actorId: string | null;
  now?: Date;
}) {
  const now = p.now ?? new Date();
  const inv = p.inventory;
  const accountKey = `cloud:${inv.provider}:${inv.accountId}`;
  const account = await upsertAsset({
    organizationId: p.organizationId,
    type: "cloud_resource",
    name: `${inv.provider.toUpperCase()} ${p.connectionName}`.slice(0, 255),
    externalKey: accountKey,
    attributes: { provider: inv.provider, account: inv.accountId, kind: "account", origin: "connector", connectionId: p.connectionId, lastSyncAt: now.toISOString(), resources: inv.resources.length, partial: inv.partial } as Prisma.InputJsonValue,
  });

  const scopeKey = connectorScope(p.connectionId);
  let created = 0;
  let fixed = 0;
  let failing = 0;
  const bySeverity: Record<string, number> = {};
  for (const r of inv.resources) {
    const asset = await upsertAsset(resourceSeed(p.organizationId, account.id, accountKey, r), now);
    const items = evaluateResource(r, inv.accountId);
    if (items.length) failing++;
    for (const i of items) bySeverity[i.severity] = (bySeverity[i.severity] ?? 0) + 1;
    const s = await syncVulnerabilities({ assetId: asset.id, source: "cloud", scopeKey, items, now, partial: inv.partial });
    created += s.created;
    fixed += s.fixed;
  }

  // An incomplete view retires nothing: a resource not read is not a resource gone.
  let retired = 0;
  if (!inv.partial) {
    const current = new Set(inv.resources.map((r) => r.uid));
    const gone = p.previousUids.filter((u) => !current.has(u)).map((u) => `${accountKey}/${u}`.slice(0, 900));
    if (gone.length) {
      const assets = await prisma.asset.findMany({ where: { organizationId: p.organizationId, externalKey: { in: gone }, status: "active" }, select: { id: true } });
      for (const a of assets) {
        const s = await syncVulnerabilities({ assetId: a.id, source: "cloud", scopeKey, items: [], now });
        fixed += s.fixed;
        await prisma.asset.update({ where: { id: a.id }, data: { status: "inactive" } });
        await recordAssetChange(a.id, "status", "active", "inactive", "system", p.actorId);
        retired++;
      }
    }
  }
  return { accountAssetId: account.id, resources: inv.resources.length, failing, bySeverity, created, fixed, retired };
}

function resourceSeed(organizationId: string, parentId: string, accountKey: string, r: CloudResource) {
  const a = r.attributes;
  const exposed = a.public === true || (a.worldOpen?.length ?? 0) > 0;
  return {
    organizationId,
    type: "cloud_resource" as const,
    name: r.name.slice(0, 255),
    externalKey: `${accountKey}/${r.uid}`.slice(0, 900),
    parentId,
    internetFacing: exposed ? true : null,
    attributes: {
      provider: r.provider,
      uid: r.uid,
      kind: r.kind,
      resourceType: r.resourceType,
      region: r.region,
      origin: "connector",
      public: a.public ?? null,
      encrypted: a.encrypted ?? null,
      versioning: a.versioning ?? null,
      worldOpen: a.worldOpen ?? null,
      mfa: a.mfa ?? null,
      consoleAccess: a.consoleAccess ?? null,
      accessKeys: a.accessKeys ?? null,
    } as Prisma.InputJsonValue,
  };
}
