import fp from "fastify-plugin";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Span } from "@opentelemetry/api";
import {
  bearerMatches,
  enableMetrics,
  metricsEnabled,
  observeHttp,
  renderMetrics,
  type QueueDepthProbe,
} from "./prometheus.js";
import {
  context,
  propagation,
  recordError,
  ROOT_CONTEXT,
  SpanKind,
  trace,
  tracer,
  tracingEnabled,
} from "./tracing.js";

export interface TelemetryPluginOptions {
  metricsToken?: string | undefined;
  queueDepth?: QueueDepthProbe;
}

/** Probes and the scrape itself: measuring them would only add noise. */
const UNMEASURED = new Set(["/metrics", "/health", "/ready"]);

const routeOf = (req: FastifyRequest) => req.routeOptions.url ?? "unmatched";

/**
 * Request-level telemetry, registered globally (fastify-plugin):
 * - a server span per request, continuing the caller's W3C trace context,
 *   with the rest of the request lifecycle run inside it so Prisma and
 *   outgoing-call spans nest under it — only when tracing is on;
 * - the request-duration histogram, and the token-protected /metrics route —
 *   only when METRICS_TOKEN is set.
 * With neither configured this plugin adds no hook and no route.
 */
export default fp<TelemetryPluginOptions>(async (app: FastifyInstance, opts) => {
  if (tracingEnabled()) {
    const spans = new WeakMap<FastifyRequest, Span>();
    app.addHook("onRequest", (req, _reply, done) => {
      if (UNMEASURED.has(routeOf(req))) return done();
      const parent = propagation.extract(ROOT_CONTEXT, req.headers);
      const route = routeOf(req);
      const span = tracer().startSpan(
        `${req.method} ${route}`,
        {
          kind: SpanKind.SERVER,
          // The path only: a query string may carry a token.
          attributes: { "http.request.method": req.method, "http.route": route, "url.path": req.url.split("?")[0] ?? "" },
        },
        parent,
      );
      spans.set(req, span);
      context.with(trace.setSpan(parent, span), done);
    });
    app.addHook("onError", async (req, _reply, err) => {
      const span = spans.get(req);
      if (span) recordError(span, err);
    });
    app.addHook("onResponse", async (req, reply) => {
      const span = spans.get(req);
      if (!span) return;
      span.setAttribute("http.response.status_code", reply.statusCode);
      if (reply.statusCode >= 500) span.setStatus({ code: 2 });
      span.end();
    });
  }

  const token = opts.metricsToken;
  if (!token) return;
  enableMetrics(opts.queueDepth ? { queueDepth: opts.queueDepth } : {});

  app.addHook("onResponse", async (req, reply) => {
    const route = routeOf(req);
    if (UNMEASURED.has(route)) return;
    observeHttp(req.method, route, reply.statusCode, reply.elapsedTime / 1000);
  });

  app.get("/metrics", async (req, reply) => {
    if (!metricsEnabled() || !bearerMatches(req.headers.authorization, token)) {
      return reply.code(401).header("www-authenticate", "Bearer").send({ error: "unauthorized" });
    }
    const { contentType, body } = await renderMetrics();
    return reply.header("content-type", contentType).header("cache-control", "no-store").send(body);
  });
}, { name: "codegate-telemetry" });
