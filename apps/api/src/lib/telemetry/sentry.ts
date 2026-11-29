import { scrubEvent, scrubString } from "./scrub.js";

/**
 * Error reporting with Sentry (cahier §9.5), on only when SENTRY_DSN is set.
 * The SDK is imported lazily so an unconfigured deployment never loads it.
 *
 * Errors only — traces go through our own OpenTelemetry pipeline — and every
 * event passes through the scrubber before it leaves the process (§10.3).
 * The default integrations are replaced by an explicit list: the request-data
 * and local-variables ones would collect bodies, cookies and variable values
 * we would only have to strip again.
 */

type SentryModule = typeof import("@sentry/node");
let sentry: SentryModule | null = null;

export const sentryEnabled = () => sentry !== null;

export interface SentryConfig {
  SENTRY_DSN?: string | undefined;
  SENTRY_ENVIRONMENT?: string | undefined;
  NODE_ENV: string;
}

export async function initSentry(config: SentryConfig): Promise<boolean> {
  if (sentry) return true;
  if (!config.SENTRY_DSN) return false;
  const S = await import("@sentry/node");
  S.init({
    dsn: config.SENTRY_DSN,
    environment: config.SENTRY_ENVIRONMENT ?? config.NODE_ENV,
    ...(process.env.VERCEL_GIT_COMMIT_SHA ? { release: process.env.VERCEL_GIT_COMMIT_SHA } : {}),
    // Collect nothing about the user or the request at the source; the
    // scrubber below is the second line of defence, not the only one.
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
    },
    includeLocalVariables: false,
    enableRuntimeChannelInjection: false,
    defaultIntegrations: false,
    integrations: [
      S.dedupeIntegration(),
      S.eventFiltersIntegration(),
      S.functionToStringIntegration(),
      S.linkedErrorsIntegration(),
      S.nodeContextIntegration(),
      S.onUncaughtExceptionIntegration(),
      S.onUnhandledRejectionIntegration(),
    ],
    beforeSend: (event) => scrubEvent(event),
    beforeBreadcrumb: (breadcrumb) => scrubEvent(breadcrumb),
  });
  sentry = S;
  return true;
}

/** What we attach to an error: identifiers only, never payloads. */
export interface ErrorContext {
  /** Where it happened: "http", "pr-analysis", "webhook"… */
  area: string;
  tags?: Record<string, string | number | undefined>;
}

/** Report an error. No-op without SENTRY_DSN. */
export function captureError(err: unknown, ctx: ErrorContext): void {
  if (!sentry) return;
  const tags: Record<string, string> = { area: ctx.area };
  for (const [k, v] of Object.entries(ctx.tags ?? {})) {
    if (v !== undefined) tags[k] = scrubString(String(v));
  }
  sentry.captureException(err, { tags });
}

export async function flushSentry(timeoutMs = 2_000): Promise<void> {
  await sentry?.flush(timeoutMs).catch(() => false);
}
