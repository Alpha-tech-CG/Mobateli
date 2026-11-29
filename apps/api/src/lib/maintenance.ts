import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { recordAudit } from "./audit.js";
import { notifySlack } from "./notify.js";
import { ensureOrgAssets, syncBackupJob } from "./assets.js";
import { purgeOrphanPullRequestScopes, refreshThreatIntel } from "./vuln-hub.js";
import { sendDueSummaries, takeSnapshot } from "./metrics.js";
import { runDetection } from "./detection-runner.js";
import { pullAllConnections } from "./idp-logs.js";
import { remindExpiringExceptions } from "./exceptions.js";
import { auditRotation, platformOrganizationId, rotateEncryptedColumns } from "./key-rotation.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** An agent scheduled every 6 h that has been quiet for a day is down or removed. */
const SILENT_AGENT_HOURS = 24;

export interface MaintenanceSummary {
  purged: {
    pullRequests: number;
    auditEvents: number;
    bruteforceTests: number;
    backupRuns: number;
    throttles: number;
    deliveries: number;
  };
  alerts: { missingBackups: number; silentAgents: number; expiringExceptions: number; overdueVulnerabilities: number };
  hub: { newAssets: number; backupsRechecked: number; cves: number; rescored: number };
  executive: { snapshots: number; summariesSent: number; eventsPurged: number };
  keys: { rotated: number; failed: number; done: boolean };
  idpLogs: { connections: number; stored: number; errors: number };
}

/**
 * Daily maintenance (Vercel Cron): data retention (cahier §11.2 « rétention
 * limitée ») and proactive alerts — a backup that stopped running (extension
 * §12, detection < 24 h) or a server agent that went silent. Each alert fires
 * once and re-arms when the job / agent reports again.
 */
export async function runMaintenance(config: AppConfig, now = new Date()): Promise<MaintenanceSummary> {
  const before = (days: number) => new Date(now.getTime() - days * DAY);

  const [pullRequests, auditEvents, bruteforceTests, backupRuns, throttles, deliveries] =
    await Promise.all([
      prisma.pullRequest.deleteMany({ where: { createdAt: { lt: before(config.RETENTION_DAYS) } } }),
      prisma.auditEvent.deleteMany({ where: { createdAt: { lt: before(config.AUDIT_RETENTION_DAYS) } } }),
      prisma.bruteForceTest.deleteMany({ where: { createdAt: { lt: before(config.RETENTION_DAYS) } } }),
      prisma.backupRun.deleteMany({ where: { finishedAt: { lt: before(config.RETENTION_DAYS) } } }),
      prisma.authThrottle.deleteMany({
        where: {
          updatedAt: { lt: before(2) },
          OR: [{ lockedUntil: null }, { lockedUntil: { lt: now } }],
        },
      }),
      prisma.webhookDelivery.deleteMany({ where: { createdAt: { lt: before(7) } } }),
    ]);

  // ── Missing backups ──
  let missingBackups = 0;
  const jobs = await prisma.backupJob.findMany({
    where: { lateAlertedAt: null },
    include: { runs: { orderBy: { finishedAt: "desc" }, take: 1, select: { finishedAt: true } } },
  });
  for (const job of jobs) {
    const last = job.runs[0]?.finishedAt ?? job.createdAt;
    const lateHours = (now.getTime() - last.getTime()) / HOUR;
    if (lateHours <= job.frequencyHours * 1.5) continue;
    missingBackups++;
    await prisma.backupJob.update({ where: { id: job.id }, data: { lateAlertedAt: now } });
    await recordAudit({
      organizationId: job.organizationId,
      actorType: "system",
      action: "backup.missing",
      resourceType: "backup_job",
      resourceId: job.id,
      metadata: { lastRunAt: job.runs[0]?.finishedAt?.toISOString() ?? null, frequencyHours: job.frequencyHours },
    });
    await notifySlack(job.organizationId, config.ENCRYPTION_KEY, {
      title: "Sauvegarde manquante",
      severity: "critical",
      repository: `Sauvegarde « ${job.name} »`,
      detail: job.runs[0]
        ? `Aucune exécution depuis ${Math.round(lateHours)} h (attendue toutes les ${job.frequencyHours} h).`
        : `Aucune exécution n'a jamais été déclarée depuis la création du job.`,
    });
  }

  // ── Silent server agents ──
  let silentAgents = 0;
  const servers = await prisma.server.findMany({
    where: { silentAlertedAt: null, lastReportAt: { lt: new Date(now.getTime() - SILENT_AGENT_HOURS * HOUR) } },
    select: { id: true, name: true, organizationId: true, lastReportAt: true },
  });
  for (const server of servers) {
    silentAgents++;
    await prisma.server.update({ where: { id: server.id }, data: { silentAlertedAt: now } });
    await recordAudit({
      organizationId: server.organizationId,
      actorType: "system",
      action: "server.agent_silent",
      resourceType: "server",
      resourceId: server.id,
      metadata: { lastReportAt: server.lastReportAt!.toISOString() },
    });
    await notifySlack(server.organizationId, config.ENCRYPTION_KEY, {
      title: "Agent serveur silencieux",
      severity: "warning",
      repository: server.name,
      detail: `Aucun rapport depuis plus de ${SILENT_AGENT_HOURS} h : serveur arrêté, agent retiré ou cron supprimé.`,
    });
  }

  // ── Asset Inventory & Vulnerability Hub (extension plateforme §4.1, §4.6) ──
  let newAssets = 0;
  const orgs = await prisma.organization.findMany({ select: { id: true } });
  // Best effort per item: the hub must never stop retention or the other alerts.
  for (const org of orgs) newAssets += await ensureOrgAssets(org.id).catch(() => 0);

  // ── Detect & Respond, executive view (phase C) ──
  // Events are kept 90 days (or less if the retention setting is shorter).
  const eventsPurged = await prisma.securityEvent
    .deleteMany({ where: { eventTime: { lt: before(Math.min(90, config.RETENTION_DAYS)) } } })
    .then((r) => r.count)
    .catch(() => 0);
  // Identity-provider logs (Okta, Entra ID) first, so detection sees them.
  // Each pull runs its own detection sweep; a failing tenant never stops the rest.
  const idpLogs = await pullAllConnections(config.ENCRYPTION_KEY).catch(() => ({ connections: 0, stored: 0, errors: 0 }));
  let snapshots = 0;
  for (const org of orgs) {
    await runDetection(org.id, config.ENCRYPTION_KEY, now).catch(() => undefined);
    if (await takeSnapshot(org.id, now).then(() => true).catch(() => false)) snapshots++;
  }
  const summariesSent = await sendDueSummaries(config, now).catch(() => 0);

  // Backup freshness is time-based: re-evaluate so a stopped job shows up.
  const allJobs = await prisma.backupJob.findMany({ select: { id: true } });
  for (const job of allJobs) await syncBackupJob(job.id, now).catch(() => undefined);

  await purgeOrphanPullRequestScopes().catch(() => 0);
  const intel = await refreshThreatIntel().catch(() => ({ cves: 0, rescored: 0 }));

  // SLA: one alert per organization for vulnerabilities that just went overdue.
  let overdueVulnerabilities = 0;
  const overdue = await prisma.vulnerability.findMany({
    // Too weakly proven entries wait for a person before they page anyone.
    where: { status: { in: ["open", "in_progress"] }, dueAt: { lt: now }, slaAlertedAt: null, assurance: { in: ["verified", "likely"] } },
    select: { id: true, organizationId: true, title: true, severity: true, priorityScore: true },
    orderBy: { priorityScore: "desc" },
  });
  const byOrg = new Map<string, typeof overdue>();
  for (const v of overdue) byOrg.set(v.organizationId, [...(byOrg.get(v.organizationId) ?? []), v]);
  for (const [orgId, list] of byOrg) {
    overdueVulnerabilities += list.length;
    await prisma.vulnerability.updateMany({ where: { id: { in: list.map((v) => v.id) } }, data: { slaAlertedAt: now } });
    await recordAudit({
      organizationId: orgId,
      actorType: "system",
      action: "vulnerability.sla_breached",
      resourceType: "vulnerability",
      metadata: { count: list.length, ids: list.slice(0, 50).map((v) => v.id) },
    });
    await notifySlack(orgId, config.ENCRYPTION_KEY, {
      title: "Délai de correction dépassé",
      severity: list.some((v) => v.severity === "critical") ? "critical" : "warning",
      repository: `${list.length} vulnérabilité(s)`,
      detail: list
        .slice(0, 5)
        .map((v) => `${v.title} (${v.severity}, priorité ${v.priorityScore})`)
        .join(" ; "),
      url: `${config.WEB_ORIGIN.replace(/\/+$/, "")}/vulnerabilities?overdue=true`,
    });
  }
  // Exceptions about to lapse: their owners renew them or let the alerts back.
  const expiring = await remindExpiringExceptions(config.ENCRYPTION_KEY, now);

  // Key rotation (cahier §10.3): after a key change, secrets still under an
  // older key are re-encrypted a little every day until none is left. A no-op
  // (nothing audited) once everything is under the current key.
  const keys = await rotateEncryptedColumns(config.ENCRYPTION_KEY, { timeBudgetMs: 15_000 })
    .then(async (report) => {
      if (report.totals.rotated > 0 || report.totals.failed > 0) {
        const orgId = await platformOrganizationId(config);
        if (orgId) await auditRotation(report, orgId, { type: "system" });
      }
      return { rotated: report.totals.rotated, failed: report.totals.failed, done: report.done };
    })
    .catch(() => ({ rotated: 0, failed: 0, done: false }));

  return {
    keys,
    executive: { snapshots, summariesSent, eventsPurged },
    idpLogs,
    hub: { newAssets, backupsRechecked: allJobs.length, cves: intel.cves, rescored: intel.rescored },
    purged: {
      pullRequests: pullRequests.count,
      auditEvents: auditEvents.count,
      bruteforceTests: bruteforceTests.count,
      backupRuns: backupRuns.count,
      throttles: throttles.count,
      deliveries: deliveries.count,
    },
    alerts: { missingBackups, silentAgents, expiringExceptions: expiring.reminded, overdueVulnerabilities },
  };
}
