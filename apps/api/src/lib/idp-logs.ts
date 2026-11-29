import { prisma, type Prisma } from "@codegate/db";
import { normalizeEvents, type NormalizedEvent } from "../analysis/events.js";
import { decrypt } from "./crypto.js";
import { recordAudit } from "./audit.js";
import { runDetection } from "./detection-runner.js";
import { DEFAULT_LIMITS, IdpError, pullEntra, pullOkta, type ClientDeps, type EntraCursor, type EntraSettings, type OktaCursor, type OktaSettings, type PullLimits, type PullStatus } from "./idp-client.js";

/**
 * Identity-provider log connectors, storage side: pull, normalize, store
 * (idempotently — the provider's event id is unique per organization), move
 * the cursor, then run detection over the period the new events cover.
 * Called by the periodic cron and the « Synchroniser » button.
 */

export type IdpProvider = "okta" | "entra";

export interface PullSummary {
  provider: IdpProvider;
  status: PullStatus | "error";
  read: number;
  stored: number;
  rejected: number;
  pages: number;
  error?: string;
  incidents?: { opened: number; extended: number };
}

/** Detection windows are ≤ 60 min: sweeping in 30-min steps sees every burst whole. */
const SWEEP_STEP_MS = 30 * 60_000;
const SWEEP_MAX_STEPS = 96;

function toRow(organizationId: string, e: NormalizedEvent): Prisma.SecurityEventCreateManyInput {
  return {
    organizationId,
    eventTime: e.eventTime,
    source: e.source,
    eventType: e.eventType,
    outcome: e.outcome,
    severity: e.severity,
    sourceIp: e.sourceIp,
    destinationIp: e.destinationIp,
    destinationPort: e.destinationPort,
    userRef: e.userRef,
    hostRef: e.hostRef,
    message: e.message,
    externalId: e.externalId ?? null,
    ...(e.raw != null ? { raw: e.raw as Prisma.InputJsonValue } : {}),
  };
}

/**
 * Pulled logs can be hours old (daily cron, catch-up after an outage): the
 * detection run is repeated at successive instants across the covered period,
 * so a brute force at 03:00 is found even if pulled at 09:00. Incidents are
 * de-duplicated by the runner (same rule + group extends, closed never reopens).
 */
export async function detectOver(organizationId: string, encryptionKey: string, from: Date, to: Date) {
  let opened = 0;
  let extended = 0;
  const start = Math.max(from.getTime() + SWEEP_STEP_MS, to.getTime() - SWEEP_MAX_STEPS * SWEEP_STEP_MS);
  const instants: Date[] = [];
  for (let t = start; t < to.getTime(); t += SWEEP_STEP_MS) instants.push(new Date(t));
  instants.push(to);
  for (const at of instants) {
    const r = await runDetection(organizationId, encryptionKey, at);
    opened += r.opened;
    extended += r.extended;
  }
  return { opened, extended };
}

export async function storeEvents(organizationId: string, events: NormalizedEvent[]): Promise<number> {
  let stored = 0;
  for (let i = 0; i < events.length; i += 1000) {
    const r = await prisma.securityEvent.createMany({ data: events.slice(i, i + 1000).map((e) => toRow(organizationId, e)), skipDuplicates: true });
    stored += r.count;
  }
  return stored;
}

export async function pullConnection(connectionId: string, encryptionKey: string, deps: ClientDeps = {}, limits: PullLimits = DEFAULT_LIMITS): Promise<PullSummary> {
  const conn = await prisma.idpLogConnection.findUniqueOrThrow({ where: { id: connectionId } });
  const provider = conn.provider as IdpProvider;
  const now = deps.now ?? new Date();
  const base = { provider, read: 0, stored: 0, rejected: 0, pages: 0 };
  try {
    const secret = decrypt(conn.secretEncrypted, encryptionKey);
    const result =
      provider === "okta"
        ? await pullOkta(conn.settings as unknown as OktaSettings, secret, conn.cursor as unknown as OktaCursor | null, { ...deps, now }, limits)
        : await pullEntra(conn.settings as unknown as EntraSettings, secret, conn.cursor as unknown as EntraCursor | null, { ...deps, now }, limits);

    const events: NormalizedEvent[] = [];
    let read = 0;
    let rejected = 0;
    for (const batch of result.batches) {
      read += batch.items.length;
      for (let i = 0; i < batch.items.length; i += 1000) {
        const n = normalizeEvents(batch.format, batch.items.slice(i, i + 1000), now);
        events.push(...n.events);
        rejected += n.rejected.length;
      }
    }
    const stored = await storeEvents(conn.organizationId, events);
    // The cursor moves only after the events are safely stored.
    await prisma.idpLogConnection.update({
      where: { id: conn.id },
      data: { cursor: result.cursor as unknown as Prisma.InputJsonValue, lastPullAt: now, lastStatus: result.status, lastError: null, lastCount: stored },
    });
    let incidents: PullSummary["incidents"];
    if (stored > 0 && events.length) {
      const first = new Date(Math.min(...events.map((e) => e.eventTime.getTime())));
      incidents = await detectOver(conn.organizationId, encryptionKey, first, now);
    }
    if (conn.lastStatus === "error") {
      await recordAudit({ organizationId: conn.organizationId, actorType: "system", action: "integration.idp_logs_recovered", resourceType: "idp_log_connection", resourceId: conn.id, metadata: { provider } });
    }
    return { ...base, status: result.status, read, stored, rejected, pages: result.pages, ...(incidents ? { incidents } : {}) };
  } catch (err) {
    const code = err instanceof IdpError ? err.message.slice(0, 300) : "internal_error";
    await prisma.idpLogConnection.update({ where: { id: conn.id }, data: { lastPullAt: now, lastStatus: "error", lastError: code } });
    // One audit entry when a connection starts failing, not one per run.
    if (conn.lastStatus !== "error") {
      await recordAudit({ organizationId: conn.organizationId, actorType: "system", action: "integration.idp_logs_failed", resourceType: "idp_log_connection", resourceId: conn.id, metadata: { provider, error: code } });
    }
    return { ...base, status: "error", error: code };
  }
}

/** Every enabled connection, one after the other (periodic cron / maintenance). */
export async function pullAllConnections(encryptionKey: string, deps: ClientDeps = {}): Promise<{ connections: number; stored: number; errors: number }> {
  const list = await prisma.idpLogConnection.findMany({ where: { enabled: true }, select: { id: true }, orderBy: { lastPullAt: { sort: "asc", nulls: "first" } } });
  let stored = 0;
  let errors = 0;
  for (const c of list) {
    const r = await pullConnection(c.id, encryptionKey, deps).catch(() => null);
    if (!r || r.status === "error") errors++;
    else stored += r.stored;
  }
  return { connections: list.length, stored, errors };
}
