import type { Instrumentation } from "next";
import { scrubEvent } from "@/lib/sentry-scrub";

/**
 * Server-side error reporting (cahier §9.5), on only when a DSN is set. The
 * SDK is imported lazily: without SENTRY_DSN / NEXT_PUBLIC_SENTRY_DSN it is
 * never loaded and nothing changes. Events are scrubbed before sending
 * (§10.3) and nothing about the visitor or the request is collected.
 */
const dsn = process.env.SENTRY_DSN ?? process.env.NEXT_PUBLIC_SENTRY_DSN;

type SentryNext = typeof import("@sentry/nextjs");
let sentry: SentryNext | null = null;

export async function register() {
  if (!dsn) return;
  const S = await import("@sentry/nextjs");
  S.init({
    dsn,
    environment: process.env.SENTRY_ENVIRONMENT ?? process.env.VERCEL_ENV ?? process.env.NODE_ENV,
    // Errors only: no tracing from the web app.
    tracesSampleRate: 0,
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
    },
    beforeSend: (event) => scrubEvent(event),
    beforeBreadcrumb: (breadcrumb) => scrubEvent(breadcrumb),
  });
  sentry = S;
}

/** Errors thrown while rendering or in route handlers / server actions. */
export const onRequestError: Instrumentation.onRequestError = (...args) => {
  sentry?.captureRequestError(...args);
};
