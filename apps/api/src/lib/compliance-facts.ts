import { prisma } from "@codegate/db";
import { evaluateFramework, FRAMEWORKS, type ComplianceFacts, type FrameworkResult, type Module } from "../analysis/compliance.js";

/**
 * Gather what the Compliance Center evaluates (analysis/compliance.ts) for
 * one organization: open hub entries, which modules have data, the signals
 * and the attestations.
 */

const DAY = 86_400_000;

export async function complianceFacts(organizationId: string, now = new Date()): Promise<ComplianceFacts> {
  const since30 = new Date(now.getTime() - 30 * DAY);
  const since7 = new Date(now.getTime() - 7 * DAY);
  const [activeVulns, assetTypes, members, oidc, saml, events, recentRepo, recentServer, recentWeb, webEver, topAssets, attestations] = await Promise.all([
    prisma.vulnerability.findMany({
      where: { organizationId, status: { in: ["open", "in_progress"] } },
      select: { id: true, ruleId: true, category: true, severity: true, title: true },
    }),
    prisma.asset.groupBy({ by: ["type"], where: { organizationId, status: "active" }, _count: { _all: true } }),
    prisma.user.findMany({ where: { organizationId, active: true }, select: { mfaEnabled: true } }),
    prisma.oidcConnection.count({ where: { organizationId } }),
    prisma.samlConnection.count({ where: { organizationId } }),
    prisma.securityEvent.count({ where: { organizationId, eventTime: { gte: since7 } } }),
    prisma.repositoryScan.count({ where: { organizationId, status: "done", finishedAt: { gte: since30 } } }),
    prisma.server.count({ where: { organizationId, lastReportAt: { gte: since30 } } }),
    prisma.webScan.count({ where: { target: { organizationId }, status: "done", finishedAt: { gte: since30 } } }),
    prisma.webScan.count({ where: { target: { organizationId }, status: "done" } }),
    prisma.asset.findMany({
      where: { organizationId, status: "active", parentId: null, type: { notIn: ["backup"] } },
      select: { ownerUserId: true, team: true },
    }),
    prisma.complianceAttestation.findMany({ where: { organizationId } }),
  ]);

  const types = new Set(assetTypes.map((a) => a.type));
  const modules = new Set<Module>();
  if (types.has("repository")) modules.add("code");
  if (types.has("server")) modules.add("infra");
  // A verified site is only assessed once a Web Shield scan completed.
  if (webEver > 0) modules.add("web");
  if (types.has("backup")) modules.add("backup");
  if (types.has("cloud_resource")) modules.add("cloud");

  const sso = oidc + saml > 0;
  return {
    activeVulns,
    modules,
    signals: {
      mfa_coverage: members.length > 0 && (sso || members.every((m) => m.mfaEnabled)),
      logs_received: events > 0,
      recent_scan: recentRepo + recentServer + recentWeb > 0,
      // Built-in detection rules are always on: detection works once events arrive.
      detection_active: events > 0,
      ...(topAssets.length ? { asset_owners: topAssets.every((a) => a.ownerUserId || a.team) } : {}),
    },
    attestations: new Map(attestations.map((a) => [`${a.framework}:${a.controlCode}`, { status: a.status, reviewBy: a.reviewBy, note: a.note, evidenceUrl: a.evidenceUrl }])),
    now,
  };
}

export async function evaluateCompliance(organizationId: string, now = new Date()): Promise<FrameworkResult[]> {
  const facts = await complianceFacts(organizationId, now);
  return FRAMEWORKS.map((fw) => evaluateFramework(fw, facts));
}
