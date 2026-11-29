import { prisma } from "@codegate/db";
import type { AppConfig } from "../../config.js";
import { getRedis } from "../redis.js";
import { enqueueScannerRun } from "../../queues/scanner.js";
import { imageRef, type ScannerTool } from "./images.js";
import { workerCapability } from "./sandbox.js";

/**
 * Record a scanner run and hand it to the worker. Where no Docker worker can
 * exist (serverless, SCANNER_WORKER=none) the run is recorded at once as
 * skipped — "skipped: no Docker worker" — so the request is traceable and the
 * UI can say why nothing ran.
 */
export async function requestScannerRun(
  config: AppConfig,
  p: {
    organizationId: string;
    tool: ScannerTool;
    mode: string;
    scanTargetId?: string | null;
    repositoryId?: string | null;
    repositoryScanId?: string | null;
    approvalId?: string | null;
    requestedById?: string | null;
  },
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ id: string; status: string; reason: string | null }> {
  const capable = workerCapability(config, env);
  const run = await prisma.scannerRun.create({
    data: {
      organizationId: p.organizationId,
      tool: p.tool,
      mode: p.mode,
      scanTargetId: p.scanTargetId ?? null,
      repositoryId: p.repositoryId ?? null,
      repositoryScanId: p.repositoryScanId ?? null,
      approvalId: p.approvalId ?? null,
      requestedById: p.requestedById ?? null,
      image: imageRef(p.tool),
      ...(capable.ok ? {} : { status: "skipped", reason: capable.reason, finishedAt: new Date() }),
    },
    select: { id: true, status: true, reason: true },
  });
  if (capable.ok) {
    try {
      await enqueueScannerRun(getRedis(config.REDIS_URL), run.id);
    } catch {
      await prisma.scannerRun.update({ where: { id: run.id }, data: { status: "failed", reason: "queue_unavailable", finishedAt: new Date() } });
      return { id: run.id, status: "failed", reason: "queue_unavailable" };
    }
  }
  return run;
}
