import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import Fastify from "fastify";
import telemetryPlugin from "./fastify.js";
import { flushTracing, initTracing, injectTraceContext, tracingEnabled, withSpan, withTraceContext } from "./tracing.js";

/**
 * End to end with the real SDK: a local server stands in for the OTLP
 * collector, so we read the exported spans as they would leave the process.
 */
test("HTTP request and pipeline spans are exported over OTLP, without query strings", async () => {
  const posts: { url: string; body: string }[] = [];
  const collector = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      posts.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString("latin1") });
      res.writeHead(200, { "content-type": "application/json" }).end("{}");
    });
  });
  await new Promise<void>((r) => collector.listen(0, "127.0.0.1", r));
  const { port } = collector.address() as AddressInfo;

  try {
    const started = await initTracing({
      OTEL_EXPORTER_OTLP_ENDPOINT: `http://127.0.0.1:${port}/`,
      OTEL_SERVICE_NAME: "codegate-api-test",
      NODE_ENV: "test",
    });
    assert.equal(started, true);
    assert.equal(tracingEnabled(), true);

    const app = Fastify();
    await app.register(telemetryPlugin, {});
    let carried: Record<string, string> | undefined;
    app.get("/v1/things/:id", async () => {
      // What jobs.dispatchPrAnalysis does: carry the context into the queue.
      carried = injectTraceContext();
      return { ok: true };
    });
    await app.ready();

    const parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    const res = await app.inject({ method: "GET", url: "/v1/things/42?token=leaky", headers: { traceparent: parent } });
    assert.equal(res.statusCode, 200);
    // The request span continued the caller's trace and handed it on.
    assert.match(carried?.traceparent ?? "", /^00-0af7651916cd43dd8448eb211c80319c-/);

    // The worker side: the analysis joins the same trace.
    await withTraceContext(carried, () =>
      withSpan("pr.analysis", { "codegate.analysis.reason": "opened" }, async () => {
        await withSpan("pr.analysis.persist", {}, async () => undefined);
      }),
    );
    await flushTracing();

    assert.ok(posts.length > 0, "nothing exported");
    assert.ok(posts.every((p) => p.url === "/v1/traces"), posts.map((p) => p.url).join(","));
    const exported = posts.map((p) => p.body).join("\n");
    for (const name of ["GET /v1/things/:id", "pr.analysis", "pr.analysis.persist", "codegate-api-test"]) {
      assert.ok(exported.includes(name), `${name} not exported`);
    }
    assert.ok(!exported.includes("leaky"), "query string leaked into a span");
    await app.close();
  } finally {
    collector.close();
  }
});
