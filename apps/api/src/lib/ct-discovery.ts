import { prisma } from "@codegate/db";
import { recordAssetChange, upsertAsset } from "./assets.js";

/**
 * Passive subdomain discovery (extension plateforme §4.1) from Certificate
 * Transparency logs (crt.sh). Only the verified host is sent, only names
 * UNDER it are kept (proving app.example.com does not prove example.com), and
 * nothing is resolved or contacted: the names become inventory entries to
 * review, never scan targets by themselves.
 */

const CRT_URL = "https://crt.sh/";
const TIMEOUT_MS = 20_000;
const MAX_NAMES = 500;
const NAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Subdomains of `host` found in crt.sh rows. Pure. */
export function subdomainsFromCt(host: string, rows: { name_value?: string }[]): string[] {
  const base = host.toLowerCase();
  const out = new Set<string>();
  for (const row of rows) {
    for (const raw of (row.name_value ?? "").split(/\s+/)) {
      const name = raw.trim().toLowerCase().replace(/^\*\./, "");
      if (name !== base && name.endsWith(`.${base}`) && NAME.test(name)) out.add(name);
      if (out.size >= MAX_NAMES) break;
    }
  }
  return [...out].sort();
}

export async function fetchCtRows(host: string, fetchImpl: typeof fetch = fetch): Promise<{ name_value?: string }[] | null> {
  try {
    const url = `${CRT_URL}?q=${encodeURIComponent(`%.${host}`)}&output=json`;
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: "application/json" } });
    if (!res.ok) return null;
    const body = (await res.json()) as unknown;
    return Array.isArray(body) ? (body as { name_value?: string }[]) : null;
  } catch {
    return null;
  }
}

/** Add the target's CT subdomains to the inventory, as children of its asset. */
export async function discoverSubdomains(targetId: string): Promise<{ found: number; added: number } | null> {
  const target = await prisma.scanTarget.findUnique({ where: { id: targetId } });
  if (!target?.verifiedAt) return null;
  const host = new URL(target.origin).hostname;
  const rows = await fetchCtRows(host);
  if (!rows) return null;
  const names = subdomainsFromCt(host, rows);

  const parent = await upsertAsset({
    organizationId: target.organizationId,
    type: "url",
    name: target.name,
    externalKey: `scan-target:${target.id}`,
    link: { scanTargetId: target.id },
    environment: target.environment,
    internetFacing: true,
    attributes: { origin: target.origin, verified: true },
  });
  let added = 0;
  for (const name of names) {
    const externalKey = `scan-target:${target.id}/domain:${name}`;
    const existed = await prisma.asset.findUnique({
      where: { organizationId_externalKey: { organizationId: target.organizationId, externalKey } },
      select: { id: true },
    });
    const asset = await upsertAsset({
      organizationId: target.organizationId,
      type: "domain",
      name,
      externalKey,
      parentId: parent.id,
      attributes: { source: "certificate-transparency", ownershipVerified: false },
    });
    if (!existed) {
      added++;
      await recordAssetChange(asset.id, "status", null, "active", "system");
    }
  }
  return { found: names.length, added };
}
