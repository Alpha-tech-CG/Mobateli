import { Queue } from "bullmq";
import type { Redis } from "ioredis";

export const SCANNER_QUEUE = "scanner-runs";

/** Payload: the run row holds everything else (tool, subject, approval). */
export interface ScannerJob {
  runId: string;
}

let queue: Queue<ScannerJob> | undefined;

export function getScannerQueue(connection: Redis): Queue<ScannerJob> {
  if (!queue) {
    queue = new Queue<ScannerJob>(SCANNER_QUEUE, {
      connection,
      // No automatic retry: a scan re-sent to a site or a cloud account is a
      // new action, so it is a new run that a human (or the schedule) asks for.
      defaultJobOptions: { attempts: 1, removeOnComplete: 500, removeOnFail: 1_000 },
    });
  }
  return queue;
}

export async function enqueueScannerRun(connection: Redis, runId: string): Promise<void> {
  await getScannerQueue(connection).add("run", { runId }, { jobId: `scanner__${runId}` });
}
