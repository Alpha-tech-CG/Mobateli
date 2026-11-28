import { prisma, type Prisma } from "@codegate/db";
import { BUILTIN_RULES, baselineOf, evaluateRule, isBehavioural, windowOf, type DetectionEvent, type DetectionRuleSpec, type RuleDefinition } from "../analysis/detection.js";
import { recordAudit } from "./audit.js";
import { notifySlack } from "./notify.js";

/**
 * Runs the organization's detection rules over its recent events and keeps
 * incidents up to date (extension plateforme §4.7): a new detection opens an
 * incident; the same rule firing again for the same group while the incident
 * is still active extends its timeline instead of opening a duplicate.
 */

const MAX_EVENTS = 20_000;
const MAX_BASELINE = 50_000;
const EVENT_FIELDS = { id: true, eventTime: true, source: true, eventType: true, outcome: true, severity: true, sourceIp: true, destinationIp: true, destinationPort: true, userRef: true, hostRef: true } as const;
const ACTIVE = ["open", "investigating", "contained"];

export interface TimelineEntry {
  at: string;
  kind: "detected" | "extended" | "status" | "note" | "assigned" | "action";
  actor?: string | null;
  text: string;
  data?: Record<string, unknown>;
}

export async function rulesFor(organizationId: string): Promise<(DetectionRuleSpec & { builtin: boolean; enabled: boolean; id?: string })[]> {
  const rows = await prisma.detectionRule.findMany({ where: { organizationId } });
  const overrides = new Map(rows.filter((r) => (r.definition as { builtin?: boolean }).builtin).map((r) => [r.code, r]));
  const builtin = BUILTIN_RULES.map((r) => ({ ...r, builtin: true, enabled: overrides.get(r.code)?.enabled ?? true }));
  const custom = rows
    .filter((r) => !(r.definition as { builtin?: boolean }).builtin)
    .map((r) => ({
      id: r.id,
      code: r.code,
      name: r.name,
      severity: r.severity,
      mitre: r.mitre,
      definition: r.definition as unknown as RuleDefinition,
      builtin: false,
      enabled: r.enabled,
    }));
  return [...builtin, ...custom];
}

export async function runDetection(organizationId: string, encryptionKey: string, now = new Date()): Promise<{ opened: number; extended: number }> {
  const rules = (await rulesFor(organizationId)).filter((r) => r.enabled);
  if (!rules.length) return { opened: 0, extended: 0 };
  const minutes = Math.min(24 * 60, Math.max(...rules.map((r) => windowOf(r.definition))));
  const events = await prisma.securityEvent.findMany({
    where: { organizationId, eventTime: { gte: new Date(now.getTime() - minutes * 60_000), lte: now } },
    orderBy: { eventTime: "desc" },
    take: MAX_EVENTS,
    select: EVENT_FIELDS,
  });
  if (!events.length) return { opened: 0, extended: 0 };

  // Behavioural rules compare with history: only the event types they use.
  let baseline: DetectionEvent[] = [];
  const behavioural = rules.filter((r) => isBehavioural(r.definition));
  if (behavioural.length) {
    const days = Math.min(30, Math.max(...behavioural.map((r) => baselineOf(r.definition))));
    const types = behavioural.flatMap((r) => {
      const t = (r.definition as { match: { eventType?: string | string[] } }).match.eventType;
      return t === undefined ? [] : Array.isArray(t) ? t : [t];
    });
    const anyType = behavioural.some((r) => (r.definition as { match: { eventType?: unknown } }).match.eventType === undefined);
    baseline = await prisma.securityEvent.findMany({
      where: {
        organizationId,
        eventTime: { gte: new Date(now.getTime() - days * 86_400_000), lte: now },
        ...(anyType ? {} : { eventType: { in: [...new Set(types)] } }),
      },
      orderBy: { eventTime: "desc" },
      take: MAX_BASELINE,
      select: EVENT_FIELDS,
    });
  }

  let opened = 0;
  let extended = 0;
  for (const rule of rules) {
    for (const d of evaluateRule(rule, events, isBehavioural(rule.definition) ? { baseline, now } : {})) {
      const existing = await prisma.incident.findFirst({
        where: { organizationId, ruleCode: rule.code, groupKey: d.groupKey, status: { in: ACTIVE } },
        orderBy: { createdAt: "desc" },
      });
      if (existing) {
        const known = new Set(existing.eventIds);
        const fresh = d.eventIds.filter((id) => !known.has(id));
        if (!fresh.length) continue;
        const timeline = [...(existing.timeline as unknown as TimelineEntry[]), { at: now.toISOString(), kind: "extended" as const, text: `${fresh.length} nouvel(s) événement(s) — ${d.summary}` }];
        await prisma.incident.update({
          where: { id: existing.id },
          data: {
            eventIds: [...existing.eventIds, ...fresh].slice(-2000),
            lastEventAt: d.lastAt > existing.lastEventAt ? d.lastAt : existing.lastEventAt,
            timeline: timeline as unknown as Prisma.InputJsonValue,
          },
        });
        extended++;
        continue;
      }
      // Events already attributed to a closed incident of this rule do not reopen it.
      const closed = await prisma.incident.findFirst({
        where: { organizationId, ruleCode: rule.code, groupKey: d.groupKey, eventIds: { hasSome: d.eventIds } },
        select: { id: true },
      });
      if (closed) continue;
      const incident = await prisma.incident.create({
        data: {
          organizationId,
          ruleCode: rule.code,
          groupKey: d.groupKey,
          title: `${rule.name}${d.groupKey === "*" ? "" : ` — ${d.groupKey.replace(/\|/g, ", ")}`}`.slice(0, 300),
          severity: rule.severity,
          mitre: rule.mitre,
          eventIds: d.eventIds.slice(-2000),
          firstEventAt: d.firstAt,
          lastEventAt: d.lastAt,
          timeline: [
            { at: now.toISOString(), kind: "detected", text: d.summary, data: { rule: rule.code, playbook: rule.playbook ?? null } },
          ] as unknown as Prisma.InputJsonValue,
        },
      });
      opened++;
      await recordAudit({
        organizationId,
        actorType: "system",
        action: "incident.opened",
        resourceType: "incident",
        resourceId: incident.id,
        metadata: { rule: rule.code, severity: rule.severity, mitre: rule.mitre, events: d.eventIds.length },
      });
      if (rule.severity === "high" || rule.severity === "critical") {
        await notifySlack(organizationId, encryptionKey, {
          title: `Incident : ${rule.name}`,
          severity: rule.severity === "critical" ? "critical" : "warning",
          repository: d.groupKey === "*" ? "Détection" : d.groupKey.replace(/\|/g, ", "),
          detail: `${d.summary}. MITRE ATT&CK ${rule.mitre.join(", ")}.`,
        });
      }
    }
  }
  return { opened, extended };
}
