import { scrubEvent } from "@/lib/sentry-scrub";

/**
 * Browser error reporting, on only when NEXT_PUBLIC_SENTRY_DSN was set at
 * build time. The SDK sits in a separate chunk fetched only in that case, so
 * an unconfigured build ships and runs exactly as before.
 *
 * No replay, no tracing, no user data: uncaught errors and unhandled
 * rejections, scrubbed (URLs with tokens, bearer headers…) before sending.
 */
const dsn = process.env.NEXT_PUBLIC_SENTRY_DSN;

if (dsn) {
  void import("@sentry/nextjs").then((S) => {
    S.init({
      dsn,
      ...(process.env.NEXT_PUBLIC_SENTRY_ENVIRONMENT ? { environment: process.env.NEXT_PUBLIC_SENTRY_ENVIRONMENT } : {}),
      tracesSampleRate: 0,
      dataCollection: { userInfo: false, cookies: false, httpHeaders: false, httpBodies: [], urlQueryParams: false },
      beforeSend: (event) => scrubEvent(event),
      beforeBreadcrumb: (breadcrumb) => scrubEvent(breadcrumb),
    });
  });
}
