import { prisma, type Prisma } from "@codegate/db";
import type { AuthPrincipal } from "../plugins/auth.js";

/**
 * ABAC (extension plateforme §8.1): a member can be limited to some teams —
 * they then only see and act on the assets, and vulnerabilities of assets,
 * that belong to those teams (directly or through their parent asset).
 * Owners, admins and organization API keys are never restricted.
 */

const UNRESTRICTED = new Set(["owner", "admin"]);

/** null = no restriction. */
export async function teamScope(p: AuthPrincipal): Promise<string[] | null> {
  if (p.apiKeyId || UNRESTRICTED.has(p.role)) return null;
  const user = await prisma.user.findUnique({ where: { id: p.userId }, select: { scopeTeams: true } });
  return user?.scopeTeams.length ? user.scopeTeams : null;
}

export function assetScopeWhere(teams: string[] | null): Prisma.AssetWhereInput {
  if (!teams) return {};
  return { OR: [{ team: { in: teams } }, { parent: { team: { in: teams } } }] };
}

export function vulnScopeWhere(teams: string[] | null): Prisma.VulnerabilityWhereInput {
  if (!teams) return {};
  return { OR: [{ team: { in: teams } }, { asset: { team: { in: teams } } }, { asset: { parent: { team: { in: teams } } } }] };
}
