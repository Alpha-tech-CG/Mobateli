import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { auditRotation, ENCRYPTED_COLUMNS, keyInventory, rotateEncryptedColumns } from "../lib/key-rotation.js";
import { isPlatformOperator } from "../lib/platform.js";

const rotateSchema = z.object({
  force: z.boolean().default(false),
  batchSize: z.number().int().min(1).max(1000).default(100),
  cursor: z
    .object({
      column: z.enum(ENCRYPTED_COLUMNS.map((c) => `${c.model}.${c.column}`) as [string, ...string[]]),
      afterId: z.string().max(200).nullable(),
    })
    .nullable()
    .default(null),
});

/** Serverless functions are cut at 60 s: stop early and hand back a cursor. */
const TIME_BUDGET_MS = 45_000;

/**
 * Encryption keys of this deployment (cahier §10.3). Secrets of every tenant
 * are re-encrypted, so only the platform operator (owner of the platform
 * organization) may see the inventory or start a rotation.
 */
export async function keyRotationRoutes(app: FastifyInstance, config: AppConfig) {
  app.get(
    "/api/v1/platform/encryption-keys",
    { preHandler: [app.authenticate, app.requireRole("owner")] },
    async (req, reply) => {
      if (!(await isPlatformOperator(req.principal, config))) {
        return reply.code(403).send({ error: "platform_operator_only" });
      }
      const inventory = await keyInventory(config.ENCRYPTION_KEY);
      return { ...inventory, provider: config.KMS_KEY_ID ? "kms" : "local" };
    },
  );

  app.post(
    "/api/v1/platform/encryption-keys/rotate",
    { preHandler: [app.authenticate, app.requireRole("owner")] },
    async (req, reply) => {
      if (!(await isPlatformOperator(req.principal, config))) {
        return reply.code(403).send({ error: "platform_operator_only" });
      }
      const body = rotateSchema.parse(req.body ?? {});
      const report = await rotateEncryptedColumns(config.ENCRYPTION_KEY, { ...body, timeBudgetMs: TIME_BUDGET_MS });
      await auditRotation(report, req.principal.organizationId, { type: "user", id: req.principal.userId });
      req.log.info({ kekRef: report.kekRef, totals: report.totals, done: report.done }, "encryption keys rotated");
      return report;
    },
  );
}
