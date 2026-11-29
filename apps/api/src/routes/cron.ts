import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { timingSafeEqual } from "node:crypto";
import type { AppConfig } from "../config.js";
import { runMaintenance } from "../lib/maintenance.js";
import { pullAllConnections } from "../lib/idp-logs.js";
import { scheduleAutoScans } from "../lib/repo-scan.js";
import { launchScan } from "./scans.js";

/** Scheduled jobs, called by Vercel Cron with `Authorization: Bearer <CRON_SECRET>`. */
export async function cronRoutes(app: FastifyInstance, config: AppConfig) {
  function authorized(req: FastifyRequest): boolean {
    if (!config.CRON_SECRET) return false;
    const given = Buffer.from(req.headers.authorization ?? "");
    const expected = Buffer.from(`Bearer ${config.CRON_SECRET}`);
    return given.length === expected.length && timingSafeEqual(given, expected);
  }

  const handler = async (req: FastifyRequest, reply: FastifyReply) => {
    if (!config.CRON_SECRET) return reply.code(503).send({ error: "cron_not_configured" });
    if (!authorized(req)) return reply.code(401).send({ error: "unauthorized" });
    const summary = await runMaintenance(config);
    // Repositories whose default branch changed are re-analysed automatically.
    const autoScans = await scheduleAutoScans(config);
    for (const id of autoScans) launchScan(config, id, app.log);
    req.log.info({ summary, autoScans: autoScans.length }, "maintenance done");
    return { ...summary, autoScans: autoScans.length };
  };
  app.get("/api/v1/cron/maintenance", handler);
  app.post("/api/v1/cron/maintenance", handler);

  // Identity-provider logs, more often than the daily maintenance (e.g. every
  // 15 min): incremental from the stored cursor, capped per run.
  const idpHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    if (!config.CRON_SECRET) return reply.code(503).send({ error: "cron_not_configured" });
    if (!authorized(req)) return reply.code(401).send({ error: "unauthorized" });
    const summary = await pullAllConnections(config.ENCRYPTION_KEY);
    req.log.info({ summary }, "idp logs pulled");
    return summary;
  };
  app.get("/api/v1/cron/idp-logs", idpHandler);
  app.post("/api/v1/cron/idp-logs", idpHandler);
}
