import { Worker } from "bullmq";
import type { Redis } from "ioredis";
import { SCANNER_QUEUE, type ScannerJob } from "../queues/scanner.js";
import { processScannerRun } from "../lib/scanner-worker/runner.js";
import type { AppConfig } from "../config.js";

/**
 * Consumes scanner runs. Low concurrency on purpose: each run is a container
 * with its own CPU and memory quota on the worker host.
 */
export function createScannerWorker(connection: Redis, config: AppConfig): Worker<ScannerJob> {
  return new Worker<ScannerJob>(SCANNER_QUEUE, (job) => processScannerRun(config, job.data.runId), {
    connection,
    concurrency: 2,
    // ZAP active and Prowler runs last tens of minutes.
    lockDuration: 60 * 60_000,
  });
}
