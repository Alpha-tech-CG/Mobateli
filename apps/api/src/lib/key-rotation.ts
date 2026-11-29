import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { recordAudit } from "./audit.js";
import { keyringFor, parseCiphertext, type Keyring } from "./crypto.js";

/**
 * Key rotation (cahier §10.3 « Rotation régulière des clés »): re-encrypts
 * every secret stored in the database under the current key-encryption key,
 * each with a fresh data key.
 *
 * - Idempotent: a value already under the current key is left alone (unless
 *   `force`), so running it twice changes nothing the second time.
 * - Resumable: rows are walked in id order, in batches; when the time budget
 *   runs out the job returns a cursor to continue from. Without the cursor a
 *   new run is still correct — it simply skips what is already rotated.
 * - Safe with concurrent writes: each row is updated only if it still holds
 *   the ciphertext that was read (compare-and-swap), so a secret changed by a
 *   user in the meantime is never overwritten with the old value.
 * - Never logs or reports a plaintext or a ciphertext: only counts and ids.
 */

/** Every encrypted column. A new encrypted column must be added here. */
export const ENCRYPTED_COLUMNS = [
  { model: "user", column: "mfaSecret", idField: "id", nullable: true },
  { model: "platformSetting", column: "valueEncrypted", idField: "key" }, // GitHub App keys, report-signing identity
  { model: "linearConnection", column: "apiKeyEncrypted", idField: "id" },
  { model: "linearConnection", column: "webhookSecretEncrypted", idField: "id", nullable: true },
  { model: "slackConnection", column: "webhookUrlEncrypted", idField: "id" },
  { model: "gitlabConnection", column: "apiTokenEncrypted", idField: "id", nullable: true },
  { model: "jiraConnection", column: "apiTokenEncrypted", idField: "id" },
  { model: "oidcConnection", column: "clientSecretEncrypted", idField: "id" },
] as const;

export type ColumnName = `${(typeof ENCRYPTED_COLUMNS)[number]["model"]}.${(typeof ENCRYPTED_COLUMNS)[number]["column"]}`;

export interface RotationCursor {
  column: string;
  afterId: string | null;
}

export interface ColumnReport {
  column: string;
  scanned: number;
  rotated: number;
  /** Already under the current key. */
  current: number;
  /** Changed by someone else between read and write: left as is. */
  conflicts: number;
  /** Unreadable with the configured keys (ids only, for follow-up). */
  failed: number;
  failedIds: string[];
}

export interface RotationReport {
  kekRef: string;
  force: boolean;
  done: boolean;
  cursor: RotationCursor | null;
  columns: ColumnReport[];
  totals: { scanned: number; rotated: number; current: number; conflicts: number; failed: number };
}

export interface RotationOptions {
  batchSize?: number;
  /** Re-encrypt everything with fresh data keys, even values already under the current key. */
  force?: boolean;
  cursor?: RotationCursor | null;
  /** Stop and return a cursor after this long (serverless functions are time-limited). */
  timeBudgetMs?: number;
  now?: () => number;
}

interface Delegate {
  findMany(args: unknown): Promise<Record<string, string | null>[]>;
  updateMany(args: unknown): Promise<{ count: number }>;
}

const MAX_FAILED_IDS = 50;

type Spec = (typeof ENCRYPTED_COLUMNS)[number];

/** Prisma refuses `not: null` on a required column, so the filter is only for nullable ones. */
function notNull(spec: Spec): Record<string, unknown> {
  return "nullable" in spec && spec.nullable ? { [spec.column]: { not: null } } : {};
}

export async function rotateEncryptedColumns(encryptionKey: string, opts: RotationOptions = {}): Promise<RotationReport> {
  const ring: Keyring = await keyringFor(encryptionKey);
  const batchSize = Math.min(Math.max(opts.batchSize ?? 100, 1), 1000);
  const force = opts.force ?? false;
  const now = opts.now ?? Date.now;
  const deadline = opts.timeBudgetMs ? now() + opts.timeBudgetMs : Number.POSITIVE_INFINITY;

  const names = ENCRYPTED_COLUMNS.map((c) => `${c.model}.${c.column}`);
  let startIndex = 0;
  let afterId: string | null = null;
  if (opts.cursor) {
    startIndex = names.indexOf(opts.cursor.column);
    if (startIndex < 0) throw new Error("unknown cursor column");
    afterId = opts.cursor.afterId;
  }

  const columns: ColumnReport[] = [];
  let cursor: RotationCursor | null = null;

  outer: for (let i = startIndex; i < ENCRYPTED_COLUMNS.length; i++) {
    const spec = ENCRYPTED_COLUMNS[i]!;
    const name = names[i]!;
    const delegate = (prisma as unknown as Record<string, Delegate>)[spec.model]!;
    const report: ColumnReport = { column: name, scanned: 0, rotated: 0, current: 0, conflicts: 0, failed: 0, failedIds: [] };
    columns.push(report);
    let last = i === startIndex ? afterId : null;

    for (;;) {
      if (now() >= deadline) {
        cursor = { column: name, afterId: last };
        break outer;
      }
      const rows = await delegate.findMany({
        where: { ...notNull(spec), ...(last !== null ? { [spec.idField]: { gt: last } } : {}) },
        select: { [spec.idField]: true, [spec.column]: true },
        orderBy: { [spec.idField]: "asc" },
        take: batchSize,
      });
      for (const row of rows) {
        const id = row[spec.idField]!;
        const old = row[spec.column];
        last = id;
        if (old == null) continue;
        report.scanned++;
        let stale: boolean;
        try {
          stale = force || ring.needsRotation(old);
        } catch {
          stale = true; // malformed: let open() fail below and count it
        }
        if (!stale) {
          report.current++;
          continue;
        }
        let fresh: string;
        try {
          fresh = await ring.seal(await ring.open(old));
        } catch {
          report.failed++;
          if (report.failedIds.length < MAX_FAILED_IDS) report.failedIds.push(id);
          continue;
        }
        const { count } = await delegate.updateMany({
          where: { [spec.idField]: id, [spec.column]: old },
          data: { [spec.column]: fresh },
        });
        if (count === 1) report.rotated++;
        else report.conflicts++;
      }
      if (rows.length < batchSize) break;
    }
  }

  const totals = { scanned: 0, rotated: 0, current: 0, conflicts: 0, failed: 0 };
  for (const c of columns) {
    totals.scanned += c.scanned;
    totals.rotated += c.rotated;
    totals.current += c.current;
    totals.conflicts += c.conflicts;
    totals.failed += c.failed;
  }
  return { kekRef: ring.primary.kekRef, force, done: cursor === null, cursor, columns, totals };
}

/** Which key versions the stored secrets are under, for the admin view. Counts only. */
export async function keyInventory(encryptionKey: string): Promise<{ kekRef: string; byKey: Record<string, number>; stale: number }> {
  const ring = await keyringFor(encryptionKey);
  const byKey: Record<string, number> = {};
  let stale = 0;
  for (const spec of ENCRYPTED_COLUMNS) {
    const delegate = (prisma as unknown as Record<string, Delegate>)[spec.model]!;
    const rows = await delegate.findMany({ where: notNull(spec), select: { [spec.column]: true } });
    for (const row of rows) {
      const value = row[spec.column];
      if (value == null) continue;
      let ref = "malformed";
      try {
        const p = parseCiphertext(value);
        ref = p.format === "legacy" ? "legacy" : p.kekRef;
      } catch {
        /* counted as malformed */
      }
      byKey[ref] = (byKey[ref] ?? 0) + 1;
      if (ref !== ring.primary.kekRef) stale++;
    }
  }
  return { kekRef: ring.primary.kekRef, byKey, stale };
}

/** Audit trail of a rotation run (no values, only counts and the key reference). */
export async function auditRotation(
  report: RotationReport,
  organizationId: string,
  actor: { type: "user" | "system"; id?: string | null },
): Promise<void> {
  await recordAudit({
    organizationId,
    actorType: actor.type,
    actorId: actor.id ?? null,
    action: "encryption_keys.rotated",
    resourceType: "encryption_key",
    resourceId: report.kekRef,
    metadata: {
      kekRef: report.kekRef,
      force: report.force,
      done: report.done,
      cursor: report.cursor ? { column: report.cursor.column, afterId: report.cursor.afterId } : null,
      totals: report.totals,
      failed: report.columns.filter((c) => c.failed > 0).map((c) => ({ column: c.column, ids: c.failedIds })),
    },
  });
}

/** Organization that owns platform-wide audit events (same rule as the platform operator). */
export async function platformOrganizationId(config: Pick<AppConfig, "PLATFORM_ORG_ID">): Promise<string | null> {
  if (config.PLATFORM_ORG_ID) return config.PLATFORM_ORG_ID;
  const first = await prisma.organization.findFirst({ orderBy: { createdAt: "asc" }, select: { id: true } });
  return first?.id ?? null;
}
