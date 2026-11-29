import { loadConfig } from "./config.js";
import { configureKeyring } from "./lib/crypto.js";
import { getRedis } from "./lib/redis.js";
import { createPrAnalysisWorker } from "./workers/pr-analysis.worker.js";
import { createScannerWorker } from "./workers/scanner.worker.js";
import { workerCapability } from "./lib/scanner-worker/sandbox.js";
import { startDbKeepAlive } from "@codegate/db";
import pino from "pino";

/**
 * Standalone worker process. Runs independently of the API so analysis load
 * never blocks the request path.
 */
function main() {
  const config = loadConfig();
  // Same keyring as the API (local keys or KMS); a broken KMS setup stops the worker.
  configureKeyring(config).catch((err: Error) => {
    console.error(`keyring setup failed: ${err.message}`);
    process.exit(1);
  });
  const log = pino({ level: config.NODE_ENV === "production" ? "info" : "debug" });
  const connection = getRedis(config.REDIS_URL);
  startDbKeepAlive();

  const worker = createPrAnalysisWorker(connection, config);

  worker.on("completed", (job) => log.info({ jobId: job.id }, "pr-analysis completed"));
  worker.on("failed", (job, err) =>
    log.error({ jobId: job?.id, err: err.message }, "pr-analysis failed"),
  );

  log.info("pr-analysis worker started");

  // Third-party scanners only where a Docker daemon is meant to be reachable.
  const scanner = workerCapability(config).ok ? createScannerWorker(connection, config) : null;
  scanner?.on("failed", (job, err) => log.error({ runId: job?.data.runId, err: err.message }, "scanner run crashed"));
  if (scanner) log.info("scanner worker started");

  const shutdown = async (signal: string) => {
    log.info({ signal }, "worker shutting down");
    await Promise.all([worker.close(), scanner?.close()]);
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main();
