import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import {
  collectDefaultMetrics,
  Counter,
  Gauge,
  Histogram,
  Registry,
} from "@prometheus-io/client";

/**
 * Prometheus metrics (cahier §9.5 Grafana-Prometheus, §13.1 performance
 * targets). Off until METRICS_TOKEN is set: before `enableMetrics` every
 * `observe*` call is a no-op and no /metrics route exists.
 *
 * A private registry (not the library's global one) so tests can start from
 * a clean slate and nothing else in the process leaks into the scrape.
 * Label values come from closed sets (route patterns, engine ids, stage names,
 * status codes) — never ids or user input, which would explode cardinality.
 */

/**
 * Buckets around the §13.1 targets: first result < 30 s, full analysis
 * < 3 min. Boundaries sit exactly on 30 and 180 so the share of PRs under
 * target reads straight from the buckets.
 */
const PR_BUCKETS = [1, 2, 5, 10, 20, 30, 45, 60, 90, 120, 180, 300, 600];
const STAGE_BUCKETS = [0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120];
const HTTP_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];

export type QueueDepthProbe = () => Promise<Record<string, number>>;

interface Metrics {
  registry: Registry;
  http: Histogram<"method" | "route" | "status_code">;
  prFirstResult: Histogram<"mode">;
  prFull: Histogram<"mode">;
  prStage: Histogram<"stage">;
  prOutcome: Counter<"outcome">;
  scan: Histogram<"kind" | "engine" | "status">;
  webhookFailures: Counter<"provider" | "status_code">;
}

let metrics: Metrics | null = null;
let queueProbe: QueueDepthProbe | null = null;

export const metricsEnabled = () => metrics !== null;

export interface MetricsOptions {
  /** Per-state queue depth, read at scrape time. */
  queueDepth?: QueueDepthProbe;
  /** Node.js process metrics (event loop, heap, GC). Default true. */
  processMetrics?: boolean;
}

/** Create the registry. Idempotent: a second call only updates the probe. */
export function enableMetrics(opts: MetricsOptions = {}): void {
  if (opts.queueDepth) queueProbe = opts.queueDepth;
  if (metrics) return;
  const registry = new Registry();
  if (opts.processMetrics !== false) collectDefaultMetrics({ register: registry, prefix: "codegate_" });

  metrics = {
    registry,
    http: new Histogram({
      name: "codegate_http_request_duration_seconds",
      help: "Durée des requêtes HTTP de l'API, par route.",
      labelNames: ["method", "route", "status_code"],
      buckets: HTTP_BUCKETS,
      registers: [registry],
    }),
    prFirstResult: new Histogram({
      name: "codegate_pr_analysis_first_result_seconds",
      help: "Délai entre la réception de l'événement PR et le premier résultat enregistré (objectif < 30 s).",
      labelNames: ["mode"],
      buckets: PR_BUCKETS,
      registers: [registry],
    }),
    prFull: new Histogram({
      name: "codegate_pr_analysis_full_seconds",
      help: "Délai entre la réception de l'événement PR et la fin de l'analyse, retour SCM compris (objectif < 3 min).",
      labelNames: ["mode"],
      buckets: PR_BUCKETS,
      registers: [registry],
    }),
    prStage: new Histogram({
      name: "codegate_pr_analysis_stage_seconds",
      help: "Durée de chaque étape du pipeline d'analyse de PR.",
      labelNames: ["stage"],
      buckets: STAGE_BUCKETS,
      registers: [registry],
    }),
    prOutcome: new Counter({
      name: "codegate_pr_analysis_total",
      help: "Analyses de PR terminées, par issue (completed, escalated, failed).",
      labelNames: ["outcome"],
      registers: [registry],
    }),
    scan: new Histogram({
      name: "codegate_scan_duration_seconds",
      help: "Durée des moteurs d'analyse et des scans, par moteur et statut.",
      labelNames: ["kind", "engine", "status"],
      buckets: STAGE_BUCKETS,
      registers: [registry],
    }),
    webhookFailures: new Counter({
      name: "codegate_webhook_failures_total",
      help: "Webhooks entrants refusés ou en échec (signature, JSON, erreur de traitement).",
      labelNames: ["provider", "status_code"],
      registers: [registry],
    }),
  };

  new Gauge({
    name: "codegate_queue_depth",
    help: "Travaux d'analyse en attente ou en cours, par état.",
    labelNames: ["queue", "state"],
    registers: [registry],
    async collect() {
      this.reset();
      if (!queueProbe) return;
      try {
        // Bounded: a hung Redis must not hang the scrape.
        const depth = await Promise.race([
          queueProbe(),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 2_000).unref()),
        ]);
        for (const [state, n] of Object.entries(depth)) {
          this.set({ queue: "pr-analysis", state }, n);
        }
      } catch {
        // Redis unreachable: no sample rather than a false zero.
      }
    },
  });
}

/** Back to the disabled state (tests). */
export function disableMetrics(): void {
  metrics?.registry.clear();
  metrics = null;
  queueProbe = null;
}

export async function renderMetrics(): Promise<{ contentType: string; body: string }> {
  if (!metrics) return { contentType: "text/plain", body: "" };
  return { contentType: metrics.registry.contentType, body: await metrics.registry.metrics() };
}

export function observeHttp(method: string, route: string, statusCode: number, seconds: number): void {
  metrics?.http.observe({ method, route, status_code: String(statusCode) }, seconds);
}

export type AnalysisMode = "queue" | "inline";

export function observePrFirstResult(mode: AnalysisMode, seconds: number): void {
  metrics?.prFirstResult.observe({ mode }, seconds);
}

export function observePrFull(mode: AnalysisMode, seconds: number): void {
  metrics?.prFull.observe({ mode }, seconds);
}

export function observePrStage(stage: string, seconds: number): void {
  metrics?.prStage.observe({ stage }, seconds);
}

export function countPrOutcome(outcome: "completed" | "escalated" | "failed"): void {
  metrics?.prOutcome.inc({ outcome });
}

export function observeScan(kind: string, engine: string, status: string, seconds: number): void {
  metrics?.scan.observe({ kind, engine, status }, seconds);
}

export function countWebhookFailure(provider: string, statusCode: number): void {
  metrics?.webhookFailures.inc({ provider, status_code: String(statusCode) });
}

const digest = (s: string) => createHash("sha256").update(s).digest();

/**
 * `Authorization: Bearer <token>` check in constant time. Both sides are
 * hashed first so the comparison never leaks the token's length.
 */
export function bearerMatches(header: string | undefined, token: string): boolean {
  const m = /^Bearer\s+(.+)$/i.exec(header ?? "");
  if (!m?.[1]) return false;
  return timingSafeEqual(digest(m[1].trim()), digest(token));
}

/**
 * Standalone /metrics listener for the worker process (it has no Fastify).
 * Same token, same output format as the API route.
 */
export function serveMetrics(port: number, token: string): Server {
  const server = createServer((req, res) => {
    if (req.method !== "GET" || (req.url ?? "").split("?")[0] !== "/metrics") {
      res.writeHead(404).end();
      return;
    }
    if (!bearerMatches(req.headers.authorization, token)) {
      res.writeHead(401, { "www-authenticate": "Bearer" }).end();
      return;
    }
    renderMetrics().then(
      ({ contentType, body }) => res.writeHead(200, { "content-type": contentType }).end(body),
      () => res.writeHead(500).end(),
    );
  });
  server.listen(port, "0.0.0.0");
  return server;
}
