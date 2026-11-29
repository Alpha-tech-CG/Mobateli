import {
  context,
  propagation,
  ROOT_CONTEXT,
  SpanKind,
  SpanStatusCode,
  trace,
  type Attributes,
  type Span,
} from "@opentelemetry/api";
import { scrubString } from "./scrub.js";

/**
 * OpenTelemetry traces (cahier §9.5, §13.1): HTTP requests, Prisma queries,
 * outgoing calls (GitHub, GitLab…) and the analysis pipeline stages, exported
 * over OTLP/HTTP when OTEL_EXPORTER_OTLP_ENDPOINT is set.
 *
 * Spans are created through @opentelemetry/api only. Without a registered
 * provider the API hands out non-recording spans, so the instrumented code
 * costs next to nothing and sends nothing when tracing is off. The SDK and
 * exporter are imported lazily, only when an endpoint is configured.
 *
 * No monkey-patching of node:http (it would need a loader hook under ESM and
 * breaks in the esbuild bundle): Fastify spans come from hooks, Prisma from
 * its own tracing helper, undici through diagnostics channels.
 */

const TRACER = "codegate";
export const tracer = () => trace.getTracer(TRACER);

interface TracingState {
  flush(): Promise<void>;
  shutdown(): Promise<void>;
}
let state: TracingState | null = null;

export const tracingEnabled = () => state !== null;

export interface TracingConfig {
  OTEL_EXPORTER_OTLP_ENDPOINT?: string | undefined;
  OTEL_SERVICE_NAME: string;
  NODE_ENV: string;
}

/** Start exporting traces. Idempotent; false when no endpoint is configured. */
export async function initTracing(config: TracingConfig): Promise<boolean> {
  if (state) return true;
  const endpoint = config.OTEL_EXPORTER_OTLP_ENDPOINT;
  if (!endpoint) return false;

  const [{ TracerProvider, BatchSpanProcessor }, { OTLPTraceExporter }, { resourceFromAttributes }, { AsyncLocalStorageContextManager }, { W3CTraceContextPropagator }, { registerInstrumentations }, { PrismaInstrumentation }, { UndiciInstrumentation }] =
    await Promise.all([
      import("@opentelemetry/sdk-trace"),
      import("@opentelemetry/exporter-trace-otlp-http"),
      import("@opentelemetry/resources"),
      import("@opentelemetry/context-async-hooks"),
      import("@opentelemetry/core"),
      import("@opentelemetry/instrumentation"),
      import("@prisma/instrumentation"),
      import("@opentelemetry/instrumentation-undici"),
    ]);

  const provider = new TracerProvider({
    resource: resourceFromAttributes({
      "service.name": config.OTEL_SERVICE_NAME,
      "deployment.environment.name": config.NODE_ENV,
      ...(process.env.VERCEL_GIT_COMMIT_SHA ? { "service.version": process.env.VERCEL_GIT_COMMIT_SHA } : {}),
    }),
    spanProcessors: [
      new BatchSpanProcessor({
        // OTLP convention: the variable is the collector's base URL. Extra
        // headers (an API key) are read by the exporter from
        // OTEL_EXPORTER_OTLP_HEADERS, never logged.
        exporter: new OTLPTraceExporter({ url: `${endpoint.replace(/\/+$/, "")}/v1/traces` }),
      }),
    ],
  });
  context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  propagation.setGlobalPropagator(new W3CTraceContextPropagator());
  trace.setGlobalTracerProvider(provider);

  registerInstrumentations({
    tracerProvider: provider,
    instrumentations: [
      // SQL text with placeholders only: Prisma does not put parameter values
      // in its spans.
      new PrismaInstrumentation(),
      new UndiciInstrumentation({
        // Only calls made while handling something; never background noise.
        requireParentforSpans: true,
        // The URL may carry a token in its query string.
        requestHook: (span, request) => {
          span.setAttribute("url.full", scrubString(`${request.origin}${request.path}`));
        },
      }),
    ],
  });

  state = {
    flush: () => provider.forceFlush(),
    shutdown: () => provider.shutdown(),
  };
  return true;
}

/** Push buffered spans out (serverless: before the container freezes). */
export async function flushTracing(): Promise<void> {
  await state?.flush().catch(() => undefined);
}

export async function shutdownTracing(): Promise<void> {
  await state?.shutdown().catch(() => undefined);
}

/** Error recorded on a span without its stack, message scrubbed. */
export function recordError(span: Span, err: unknown): void {
  const message = scrubString(err instanceof Error ? err.message : String(err)).slice(0, 300);
  span.recordException({ name: err instanceof Error ? err.name : "Error", message });
  span.setStatus({ code: SpanStatusCode.ERROR, message });
}

/**
 * Run `fn` inside a child span of the active one. The span ends with `fn`,
 * marked as an error if it throws (the error is rethrown unchanged).
 */
export async function withSpan<T>(
  name: string,
  attributes: Attributes,
  fn: (span: Span) => Promise<T>,
): Promise<T> {
  return tracer().startActiveSpan(name, { attributes }, async (span) => {
    try {
      return await fn(span);
    } catch (err) {
      recordError(span, err);
      throw err;
    } finally {
      span.end();
    }
  });
}

/** W3C trace context of the active span, to carry it through a queue. */
export function injectTraceContext(): Record<string, string> | undefined {
  if (!state) return undefined;
  const carrier: Record<string, string> = {};
  propagation.inject(context.active(), carrier);
  return Object.keys(carrier).length ? carrier : undefined;
}

/** Run `fn` with the trace context a producer injected (or none). */
export function withTraceContext<T>(carrier: Record<string, string> | undefined, fn: () => T): T {
  if (!carrier) return fn();
  return context.with(propagation.extract(ROOT_CONTEXT, carrier), fn);
}

export { SpanKind, context, propagation, trace, ROOT_CONTEXT };
