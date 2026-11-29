import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import telemetryPlugin, { type TelemetryPluginOptions } from "./fastify.js";
import {
  bearerMatches,
  countPrOutcome,
  countWebhookFailure,
  disableMetrics,
  metricsEnabled,
  observePrFirstResult,
  observePrFull,
  renderMetrics,
} from "./prometheus.js";
import { runAnalysis } from "../../analysis/engines/pipeline.js";

const TOKEN = "metrics_token_0123456789abcdef";

async function appWith(opts: TelemetryPluginOptions) {
  const app = Fastify();
  await app.register(telemetryPlugin, opts);
  app.get("/v1/things/:id", async () => ({ ok: true }));
  await app.ready();
  return app;
}

afterEach(() => disableMetrics());

test("/metrics refuses a missing or wrong bearer token", async () => {
  const app = await appWith({ metricsToken: TOKEN });
  for (const authorization of [undefined, "Bearer nope", `Basic ${TOKEN}`, TOKEN]) {
    const res = await app.inject({ method: "GET", url: "/metrics", headers: authorization ? { authorization } : {} });
    assert.equal(res.statusCode, 401, String(authorization));
    assert.equal(res.headers["www-authenticate"], "Bearer");
    assert.ok(!res.body.includes("codegate_"));
  }
});

test("/metrics serves the Prometheus text format with the §13.1 series", async () => {
  const app = await appWith({ metricsToken: TOKEN, queueDepth: async () => ({ waiting: 3, active: 1 }) });
  await app.inject({ method: "GET", url: "/v1/things/42" });
  observePrFirstResult("inline", 12);
  observePrFull("inline", 95);
  countPrOutcome("completed");
  countWebhookFailure("github", 401);

  const res = await app.inject({ method: "GET", url: "/metrics", headers: { authorization: `Bearer ${TOKEN}` } });
  assert.equal(res.statusCode, 200);
  assert.match(String(res.headers["content-type"]), /^text\/plain/);
  assert.equal(res.headers["cache-control"], "no-store");
  const body = res.body;
  // Route pattern, not the concrete path: bounded cardinality.
  assert.match(body, /codegate_http_request_duration_seconds_count\{method="GET",route="\/v1\/things\/:id",status_code="200"\} 1/);
  // Bucket boundaries on the targets: 30 s (first result), 180 s (full).
  assert.match(body, /codegate_pr_analysis_first_result_seconds_bucket\{le="30",mode="inline"\} 1/);
  assert.match(body, /codegate_pr_analysis_full_seconds_bucket\{le="90",mode="inline"\} 0/);
  assert.match(body, /codegate_pr_analysis_full_seconds_bucket\{le="180",mode="inline"\} 1/);
  assert.match(body, /codegate_pr_analysis_total\{outcome="completed"\} 1/);
  assert.match(body, /codegate_webhook_failures_total\{provider="github",status_code="401"\} 1/);
  assert.match(body, /codegate_queue_depth\{queue="pr-analysis",state="waiting"\} 3/);
  assert.match(body, /codegate_queue_depth\{queue="pr-analysis",state="active"\} 1/);
  assert.match(body, /codegate_process_cpu_user_seconds_total/);
  // The scrape and the probes are not measured.
  assert.ok(!/route="\/metrics"/.test(body));
});

test("a failing queue probe yields no sample, not a false zero, and no error", async () => {
  const app = await appWith({
    metricsToken: TOKEN,
    queueDepth: async () => {
      throw new Error("redis down");
    },
  });
  const res = await app.inject({ method: "GET", url: "/metrics", headers: { authorization: `Bearer ${TOKEN}` } });
  assert.equal(res.statusCode, 200);
  assert.ok(!/codegate_queue_depth\{/.test(res.body));
});

test("analysis engines are timed with their status", async () => {
  await appWith({ metricsToken: TOKEN });
  const diff = [
    "diff --git a/src/a.ts b/src/a.ts",
    "--- a/src/a.ts",
    "+++ b/src/a.ts",
    "@@ -0,0 +1 @@",
    "+export const x = 1;",
  ].join("\n");
  await runAnalysis(diff, { phases: ["core"] });
  const { body } = await renderMetrics();
  assert.match(body, /codegate_scan_duration_seconds_count\{kind="pr_engine",engine="secrets",status="ok"\} 1/);
});

test("no METRICS_TOKEN: no /metrics route, no hook, observations are no-ops", async () => {
  const app = await appWith({});
  assert.equal(metricsEnabled(), false);
  const res = await app.inject({ method: "GET", url: "/metrics", headers: { authorization: `Bearer ${TOKEN}` } });
  assert.equal(res.statusCode, 404);
  observePrFirstResult("queue", 1);
  countWebhookFailure("gitlab", 500);
  assert.equal((await renderMetrics()).body, "");
});

test("bearerMatches: exact token only", () => {
  assert.equal(bearerMatches(`Bearer ${TOKEN}`, TOKEN), true);
  assert.equal(bearerMatches(`bearer  ${TOKEN} `, TOKEN), true);
  assert.equal(bearerMatches(`Bearer ${TOKEN}x`, TOKEN), false);
  assert.equal(bearerMatches("Bearer ", TOKEN), false);
  assert.equal(bearerMatches(undefined, TOKEN), false);
});
