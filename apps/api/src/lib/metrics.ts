import { prisma, type Prisma } from "@codegate/db";
import type { Severity } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { organizationScore } from "../analysis/priority.js";
import { evaluateCompliance } from "./compliance-facts.js";
import { sendEmail, type EmailMessage } from "./mailer.js";

/**
 * Executive view (extension plateforme §4.9): the headline indicators of an
 * organization, a daily snapshot for the trends, and the summary e-mailed to
 * members who asked for it.
 */

const DAY = 86_400_000;
const ACTIVE = ["open", "in_progress"] as const;

export interface Headline {
  score: number;
  open: number;
  openBySeverity: Record<Severity, number>;
  overdue: number;
  slaCompliance: number | null;
  exposedCritical: number;
  incidentsOpen: number;
  compliance: { id: string; name: string; score: number | null }[];
}

export async function headline(organizationId: string, now = new Date()): Promise<Headline> {
  const [open, closed, exposedCritical, incidentsOpen, compliance] = await Promise.all([
    prisma.vulnerability.findMany({
      where: { organizationId, status: { in: [...ACTIVE] } },
      select: { severity: true, priorityScore: true, dueAt: true, asset: { select: { environment: true } } },
    }),
    prisma.vulnerability.findMany({
      where: { organizationId, status: "fixed", resolvedAt: { gte: new Date(now.getTime() - 90 * DAY) }, dueAt: { not: null } },
      select: { resolvedAt: true, dueAt: true },
    }),
    prisma.asset.count({ where: { organizationId, status: "active", criticality: { lte: 2 }, internetFacing: true } }),
    prisma.incident.count({ where: { organizationId, status: { in: ["open", "investigating", "contained"] } } }),
    evaluateCompliance(organizationId, now),
  ]);
  const openBySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of open) openBySeverity[v.severity]++;
  return {
    score: organizationScore(open.map((v) => ({ ...v, environment: v.asset.environment }))),
    open: open.length,
    openBySeverity,
    overdue: open.filter((v) => v.dueAt && v.dueAt < now).length,
    slaCompliance: closed.length ? Math.round((100 * closed.filter((v) => v.resolvedAt! <= v.dueAt!).length) / closed.length) : null,
    exposedCritical,
    incidentsOpen,
    compliance: compliance.map((c) => ({ id: c.id, name: c.name, score: c.score })),
  };
}

const dayOf = (d: Date) => new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));

export async function takeSnapshot(organizationId: string, now = new Date()): Promise<void> {
  const h = await headline(organizationId, now);
  const day = dayOf(now);
  const data = {
    score: h.score,
    openBySeverity: h.openBySeverity as unknown as Prisma.InputJsonValue,
    overdue: h.overdue,
    slaCompliance: h.slaCompliance,
    exposedCritical: h.exposedCritical,
    incidentsOpen: h.incidentsOpen,
    compliance: h.compliance as unknown as Prisma.InputJsonValue,
  };
  await prisma.metricSnapshot.upsert({
    where: { organizationId_day: { organizationId, day } },
    create: { organizationId, day, ...data },
    update: data,
  });
}

// ─── Scheduled e-mail summary ─────────────────────────────────────────────

const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function summaryMessage(to: string, orgName: string, h: Headline, previousScore: number | null, url: string): EmailMessage {
  const trend = previousScore == null ? "" : h.score > previousScore ? ` (+${h.score - previousScore})` : h.score < previousScore ? ` (${h.score - previousScore})` : " (stable)";
  const lines = [
    `Score de sécurité : ${h.score}/100${trend}`,
    `Vulnérabilités ouvertes : ${h.open} — ${h.openBySeverity.critical} critique(s), ${h.openBySeverity.high} haute(s)`,
    `Hors délai : ${h.overdue}${h.slaCompliance != null ? ` · délais respectés : ${h.slaCompliance} %` : ""}`,
    `Actifs critiques exposés à Internet : ${h.exposedCritical}`,
    `Incidents en cours : ${h.incidentsOpen}`,
    ...h.compliance.filter((c) => c.score != null).map((c) => `Conformité ${c.name} : ${c.score} %`),
  ];
  return {
    to,
    subject: `CodeGate — synthèse sécurité de ${orgName} : ${h.score}/100`,
    text: `${lines.join("\n")}\n\nDétail : ${url}\n\nVous recevez ce message car vous l'avez demandé dans CodeGate (Direction) ; désabonnez-vous depuis la même page.`,
    html: `<p><strong>Synthèse sécurité — ${escape(orgName)}</strong></p><ul>${lines.map((l) => `<li>${escape(l)}</li>`).join("")}</ul><p><a href="${escape(url)}">Ouvrir le tableau de bord</a></p><p style="color:#6b6b6b;font-size:12px">Vous recevez ce message car vous l'avez demandé dans CodeGate (Direction) ; désabonnez-vous depuis la même page.</p>`,
    tag: "executive_summary",
  };
}

/** Due subscriptions: weekly on Mondays, monthly on the 1st (UTC), once per period. */
export function isDue(frequency: string, lastSentAt: Date | null, now: Date): boolean {
  const since = lastSentAt ? now.getTime() - lastSentAt.getTime() : Infinity;
  if (frequency === "weekly") return now.getUTCDay() === 1 && since > 6 * DAY;
  if (frequency === "monthly") return now.getUTCDate() === 1 && since > 27 * DAY;
  return false;
}

export async function sendDueSummaries(config: AppConfig, now = new Date()): Promise<number> {
  const subs = await prisma.reportSubscription.findMany();
  let sent = 0;
  const cache = new Map<string, Headline>();
  for (const sub of subs) {
    if (!isDue(sub.frequency, sub.lastSentAt, now)) continue;
    const user = await prisma.user.findFirst({ where: { id: sub.userId, organizationId: sub.organizationId, active: true }, select: { email: true } });
    if (!user) continue;
    const org = await prisma.organization.findUniqueOrThrow({ where: { id: sub.organizationId }, select: { name: true } });
    let h = cache.get(sub.organizationId);
    if (!h) {
      h = await headline(sub.organizationId, now);
      cache.set(sub.organizationId, h);
    }
    const previous = await prisma.metricSnapshot.findFirst({
      where: { organizationId: sub.organizationId, day: { lte: new Date(now.getTime() - (sub.frequency === "weekly" ? 7 : 30) * DAY) } },
      orderBy: { day: "desc" },
      select: { score: true },
    });
    const res = await sendEmail(config, summaryMessage(user.email, org.name, h, previous?.score ?? null, `${config.WEB_ORIGIN.replace(/\/+$/, "")}/executive`));
    if (res.sent) {
      sent++;
      await prisma.reportSubscription.update({ where: { id: sub.id }, data: { lastSentAt: now } });
    }
  }
  return sent;
}
