import { loadConfig } from "./config.js";
import { getRedis } from "./lib/redis.js";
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

  const shutdown = async (signal: string) => {
    log.info({ signal }, "worker shutting down");
    await worker.close();
    metricsServer?.close();
    await flushTelemetry();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

void main();
