import { loadConfig } from "./config.js";
import { configureKeyring } from "./lib/crypto.js";
import { getRedis } from "./lib/redis.js";
import { workerCapability } from "./lib/scanner-worker/sandbox.js";
import { startDbKeepAlive } from "@codegate/db";
import pino from "pino";
import { flushTelemetry, initTelemetry } from "./lib/telemetry/index.js";
import { enableMetrics, serveMetrics } from "./lib/telemetry/prometheus.js";
import { getPrAnalysisQueue } from "./queues/pr-analysis.js";

/**
 * Standalone worker process. Runs independently of the API so analysis load
 * never blocks the request path.
 */
async function main() {
  const config = loadConfig();
  // Same keyring as the API (local keys or KMS); a broken KMS setup stops the worker.
  configureKeyring(config).catch((err: Error) => {
    console.error(`keyring setup failed: ${err.message}`);
    process.exit(1);
  });
  const log = pino({ level: config.NODE_ENV === "production" ? "info" : "debug" });
  // Before the processor (and Prisma) load, so their spans are recorded.
  await initTelemetry({ ...config, OTEL_SERVICE_NAME: `${config.OTEL_SERVICE_NAME}-worker` });
  const { createPrAnalysisWorker } = await import("./workers/pr-analysis.worker.js");
  const connection = getRedis(config.REDIS_URL);
  startDbKeepAlive();

  // In queue mode the analysis latency is measured here, not in the API:
  // expose this process's metrics on its own port when asked to.
  let metricsServer: ReturnType<typeof serveMetrics> | null = null;
  if (config.METRICS_TOKEN && config.WORKER_METRICS_PORT) {
    enableMetrics({
      queueDepth: () => getPrAnalysisQueue(connection).getJobCounts("waiting", "active", "delayed", "failed"),
    });
    metricsServer = serveMetrics(config.WORKER_METRICS_PORT, config.METRICS_TOKEN);
  }

  const worker = createPrAnalysisWorker(connection, config);

  worker.on("completed", (job) => log.info({ jobId: job.id }, "pr-analysis completed"));
  worker.on("failed", (job, err) =>
    log.error({ jobId: job?.id, err: err.message }, "pr-analysis failed"),
  );

  log.info("pr-analysis worker started");

  // Third-party scanners only where a Docker daemon is meant to be reachable.
  // Loaded after initTelemetry, like the PR worker, so its modules are instrumented.
  const { createScannerWorker } = await import("./workers/scanner.worker.js");
  const scanner = workerCapability(config).ok ? createScannerWorker(connection, config) : null;
  scanner?.on("failed", (job, err) => log.error({ runId: job?.data.runId, err: err.message }, "scanner run crashed"));
  if (scanner) log.info("scanner worker started");

  const shutdown = async (signal: string) => {
    log.info({ signal }, "worker shutting down");
    await Promise.all([worker.close(), scanner?.close()]);
    metricsServer?.close();
    await flushTelemetry();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

void main();
