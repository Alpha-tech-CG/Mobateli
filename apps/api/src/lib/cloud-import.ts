import { prisma, type Prisma } from "@codegate/db";
import type { CloudReport } from "../analysis/prowler.js";
import type { VulnInput } from "../analysis/vuln-sources.js";
import { recordAssetChange, upsertAsset } from "./assets.js";
import { syncVulnerabilities } from "./vuln-hub.js";

/**
 * Turn one Prowler report into inventory and hub entries: the cloud account
 * is an asset, every resource with a failed check is a child asset, and each
 * failed check is a vulnerability. The report is a full snapshot of the
 * account: a resource no longer failing anything gets its entries fixed.
 */

export async function importCloudReport(organizationId: string, report: CloudReport, actorId: string | null) {
  const now = new Date();
  const accountKey = `cloud:${report.provider}:${report.accountUid}`;
  const account = await upsertAsset({
    organizationId,
    type: "cloud_resource",
    name: `${report.provider.toUpperCase()} ${report.accountName ?? report.accountUid}`.slice(0, 255),
    externalKey: accountKey,
    attributes: { provider: report.provider, account: report.accountUid, kind: "account", lastImportAt: now.toISOString(), failed: report.findings.length, passed: report.passed } as Prisma.InputJsonValue,
  });

  const byResource = new Map<string, CloudReport["findings"]>();
  for (const f of report.findings) byResource.set(f.resourceUid, [...(byResource.get(f.resourceUid) ?? []), f]);

  let created = 0;
  let fixed = 0;
  const seen = new Set<string>();
  for (const [uid, findings] of byResource) {
    const key = `${accountKey}/${uid}`.slice(0, 900);
    seen.add(key);
    const first = findings[0]!;
    const asset = await upsertAsset({
      organizationId,
      type: "cloud_resource",
      name: (uid.split(/[/:]/).filter(Boolean).pop() ?? uid).slice(0, 255),
      externalKey: key,
      parentId: account.id,
      internetFacing: findings.some((f) => f.exposure === "public") ? true : null,
      attributes: { provider: report.provider, uid, resourceType: first.resourceType, region: first.region } as Prisma.InputJsonValue,
    });
    const items: VulnInput[] = findings.map((f) => ({
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      category: "cloud",
      location: f.checkId,
      evidence: [f.region, f.resourceType, f.description].filter(Boolean).join(" · ").slice(0, 2000) || null,
      remediation: f.remediation,
      exposure: f.exposure,
      sourceRef: { provider: report.provider, account: report.accountUid, resource: uid, checkId: f.checkId },
      // Read from the provider's own API by the cloud scanner.
      proof: "observed" as const,
    }));
    const r = await syncVulnerabilities({ assetId: asset.id, source: "cloud", scopeKey: report.accountUid, items, now });
    created += r.created;
    fixed += r.fixed;
  }

  // Resources of this account absent from the report: nothing fails any more.
  const previous = await prisma.asset.findMany({ where: { parentId: account.id, status: "active" }, select: { id: true, externalKey: true, attributes: true } });
  for (const a of previous) {
    if (seen.has(a.externalKey)) continue;
    // Listed by a direct connector: its own sync decides when it is gone.
    if ((a.attributes as { origin?: string } | null)?.origin === "connector") continue;
    const r = await syncVulnerabilities({ assetId: a.id, source: "cloud", scopeKey: report.accountUid, items: [], now });
    fixed += r.fixed;
    await prisma.asset.update({ where: { id: a.id }, data: { status: "inactive" } });
    await recordAssetChange(a.id, "status", "active", "inactive", "import", actorId);
  }
  return { accountAssetId: account.id, resources: byResource.size, failed: report.findings.length, passed: report.passed, created, fixed };
}
