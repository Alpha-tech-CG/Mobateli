import { prisma, type Prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { recordAudit } from "./audit.js";
import { notifySlack } from "./notify.js";
import { requestApproval } from "./approvals.js";
import { openSecret } from "./crypto.js";
import { createLinearIssue } from "./linear.js";
import { createJiraIssue } from "./jira.js";
import type { TimelineEntry } from "./detection-runner.js";

/**
 * Response actions on an incident (extension plateforme §4.7):
 *  - immediate, reversible or harmless: Slack notification, remediation
 *    ticket, evidence bundle;
 *  - irreversible or disruptive, ALWAYS behind a human approval (24 h):
 *    deactivate a CodeGate member, revoke a CodeGate API key.
 * Actions on systems CodeGate does not operate (blocking an IP at a firewall,
 * isolating a host through an EDR) are not performed: the incident lists them
 * as recommendations for the team that owns those systems.
 */

export type IncidentAction = "notify_slack" | "create_ticket" | "export_evidence" | "disable_member" | "revoke_api_key";
export const APPROVAL_ACTIONS: ReadonlySet<IncidentAction> = new Set(["disable_member", "revoke_api_key"]);

export class ActionError extends Error {}

async function addTimeline(incidentId: string, entry: TimelineEntry) {
  const inc = await prisma.incident.findUniqueOrThrow({ where: { id: incidentId }, select: { timeline: true } });
  await prisma.incident.update({
    where: { id: incidentId },
    data: { timeline: [...(inc.timeline as unknown as TimelineEntry[]), entry] as unknown as Prisma.InputJsonValue },
  });
}

export async function evidenceBundle(organizationId: string, incidentId: string) {
  const incident = await prisma.incident.findFirst({ where: { id: incidentId, organizationId } });
  if (!incident) throw new ActionError("not_found");
  const events = await prisma.securityEvent.findMany({
    where: { organizationId, id: { in: incident.eventIds } },
    orderBy: { eventTime: "asc" },
  });
  return { generatedAt: new Date().toISOString(), incident, events };
}

export async function runIncidentAction(
  config: AppConfig,
  actor: { userId: string; organizationId: string },
  incidentId: string,
  action: IncidentAction,
  target?: string,
): Promise<{ done: boolean; approvalId?: string; detail?: unknown }> {
  const incident = await prisma.incident.findFirst({ where: { id: incidentId, organizationId: actor.organizationId } });
  if (!incident) throw new ActionError("not_found");
  const now = new Date().toISOString();

  if (APPROVAL_ACTIONS.has(action)) {
    if (!target) throw new ActionError("target_required");
    if (action === "disable_member") {
      const user = await prisma.user.findFirst({ where: { id: target, organizationId: actor.organizationId }, select: { id: true, email: true, role: true, active: true } });
      if (!user) throw new ActionError("target_not_found");
      if (user.role === "owner") throw new ActionError("cannot_disable_owner");
      if (user.id === actor.userId) throw new ActionError("cannot_target_self");
    } else {
      const key = await prisma.apiKey.findFirst({ where: { id: target, organizationId: actor.organizationId, revokedAt: null }, select: { id: true } });
      if (!key) throw new ActionError("target_not_found");
    }
    const approval = await requestApproval({
      organizationId: actor.organizationId,
      encryptionKey: config.ENCRYPTION_KEY,
      kind: "incident_action",
      dedupeKey: `incident:${incident.id}:${action}:${target}`,
      title: `${action === "disable_member" ? "Désactiver un membre" : "Révoquer une clé d'API"} — incident « ${incident.title} »`.slice(0, 300),
      detail: { incidentId: incident.id, action, target } as Prisma.InputJsonValue,
      requestedById: actor.userId,
    });
    await addTimeline(incident.id, { at: now, kind: "action", actor: actor.userId, text: `Action demandée, en attente d'approbation : ${action}`, data: { approvalId: approval.id, target } });
    return { done: false, approvalId: approval.id };
  }

  if (action === "notify_slack") {
    await notifySlack(actor.organizationId, config.ENCRYPTION_KEY, {
      title: `Incident : ${incident.title}`,
      severity: incident.severity === "critical" ? "critical" : "warning",
      repository: "Détection",
      detail: `Statut ${incident.status}, ${incident.eventIds.length} événement(s). MITRE ${incident.mitre.join(", ") || "—"}.`,
      url: `${config.WEB_ORIGIN.replace(/\/+$/, "")}/incidents?id=${incident.id}`,
    });
    await addTimeline(incident.id, { at: now, kind: "action", actor: actor.userId, text: "Notification Slack envoyée" });
    return { done: true };
  }

  if (action === "create_ticket") {
    const text = `Incident CodeGate « ${incident.title} » (${incident.severity}). ${incident.eventIds.length} événement(s) entre ${incident.firstEventAt.toISOString()} et ${incident.lastEventAt.toISOString()}. MITRE ATT&CK ${incident.mitre.join(", ") || "—"}. Suivi : ${config.WEB_ORIGIN.replace(/\/+$/, "")}/incidents?id=${incident.id}`;
    const linear = await prisma.linearConnection.findUnique({ where: { organizationId: actor.organizationId } });
    let url: string;
    if (linear) {
      url = (await createLinearIssue(await openSecret(linear.apiKeyEncrypted, config.ENCRYPTION_KEY), linear.teamId, { title: `[Incident] ${incident.title}`.slice(0, 250), description: text })).url;
    } else {
      const jira = await prisma.jiraConnection.findUnique({ where: { organizationId: actor.organizationId } });
      if (!jira) throw new ActionError("no_tracker_connected");
      url = (
        await createJiraIssue(
          { baseUrl: jira.baseUrl, email: jira.email, apiToken: await openSecret(jira.apiTokenEncrypted, config.ENCRYPTION_KEY), projectKey: jira.projectKey },
          { summary: `[Incident] ${incident.title}`.slice(0, 250), description: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text }] }] } },
        )
      ).url;
    }
    await addTimeline(incident.id, { at: now, kind: "action", actor: actor.userId, text: "Ticket créé", data: { url } });
    return { done: true, detail: { url } };
  }

  // export_evidence
  const bundle = await evidenceBundle(actor.organizationId, incident.id);
  await addTimeline(incident.id, { at: now, kind: "action", actor: actor.userId, text: `Preuves exportées (${bundle.events.length} événement(s))` });
  await recordAudit({
    organizationId: actor.organizationId,
    actorType: "user",
    actorId: actor.userId,
    action: "incident.evidence_exported",
    resourceType: "incident",
    resourceId: incident.id,
    metadata: { events: bundle.events.length },
  });
  return { done: true, detail: bundle };
}

/** Called when a reviewer approves an `incident_action` request. */
export async function executeApprovedIncidentAction(
  organizationId: string,
  detail: { incidentId?: string; action?: string; target?: string },
  decidedById: string,
): Promise<string> {
  if (!detail.incidentId || !detail.target) return "invalid_request";
  let result: string;
  if (detail.action === "disable_member") {
    const res = await prisma.user.updateMany({
      where: { id: detail.target, organizationId, role: { not: "owner" } },
      data: { active: false, sessionsRevokedAt: new Date() },
    });
    result = res.count ? "member_disabled" : "member_not_found";
  } else if (detail.action === "revoke_api_key") {
    const res = await prisma.apiKey.updateMany({ where: { id: detail.target, organizationId, revokedAt: null }, data: { revokedAt: new Date() } });
    result = res.count ? "api_key_revoked" : "api_key_not_found";
  } else {
    return "unknown_action";
  }
  const inc = await prisma.incident.findFirst({ where: { id: detail.incidentId, organizationId }, select: { id: true } });
  if (inc) await addTimeline(inc.id, { at: new Date().toISOString(), kind: "action", actor: decidedById, text: `Action approuvée et exécutée : ${result}`, data: { target: detail.target } });
  await recordAudit({
    organizationId,
    actorType: "user",
    actorId: decidedById,
    action: `incident.${result}`,
    resourceType: "incident",
    resourceId: detail.incidentId,
    metadata: { target: detail.target },
  });
  return result;
}
