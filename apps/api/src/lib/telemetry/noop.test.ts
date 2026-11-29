import { test } from "node:test";
import assert from "node:assert/strict";
import { trace } from "@opentelemetry/api";
import { captureError, flushTelemetry, initTelemetry } from "./index.js";
import { sentryEnabled } from "./sentry.js";
import { injectTraceContext, tracingEnabled, withSpan, withTraceContext } from "./tracing.js";

/**
 * Nothing changes when the observability variables are absent: no SDK is
 * started, no provider is registered, the helpers just run the code.
 */
test("unconfigured: Sentry and tracing stay off", async () => {
  const started = await initTelemetry({ NODE_ENV: "test", OTEL_SERVICE_NAME: "codegate-api" });
  assert.deepEqual(started, { sentry: false, tracing: false });
  assert.equal(sentryEnabled(), false);
  assert.equal(tracingEnabled(), false);
  // The global tracer is the API's no-op one: spans are not recording.
  const span = trace.getTracer("t").startSpan("x");
  assert.equal(span.isRecording(), false);
  span.end();
});

test("unconfigured: helpers are transparent", async () => {
  assert.equal(await withSpan("s", {}, async () => 42), 42);
  await assert.rejects(
    withSpan("s", {}, async () => {
      throw new Error("boom");
    }),
    /boom/,
  );
  assert.equal(injectTraceContext(), undefined);
  assert.equal(withTraceContext(undefined, () => "ran"), "ran");
  captureError(new Error("ignored"), { area: "test" });
  await flushTelemetry();
});
