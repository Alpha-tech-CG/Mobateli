import { flushSentry, initSentry, type SentryConfig } from "./sentry.js";
import { flushTracing, initTracing, type TracingConfig } from "./tracing.js";

/**
 * Entry points (server, worker, Vercel handler) call this once, before the
 * app is built. Each backend starts only if its variable is set; with none
 * set nothing is imported, sent or exposed (cahier §13.1, §9.5).
 */
export async function initTelemetry(
  config: SentryConfig & TracingConfig,
): Promise<{ sentry: boolean; tracing: boolean }> {
  const [sentry, tracing] = await Promise.all([initSentry(config), initTracing(config)]);
  return { sentry, tracing };
}

/** Send what is buffered — serverless containers freeze after the response. */
export async function flushTelemetry(): Promise<void> {
  await Promise.all([flushTracing(), flushSentry()]);
}

export { captureError } from "./sentry.js";
