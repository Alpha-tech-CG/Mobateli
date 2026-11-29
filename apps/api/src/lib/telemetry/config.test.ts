import { test } from "node:test";
import assert from "node:assert/strict";
import { loadConfig } from "../../config.js";

const BASE = {
  DATABASE_URL: "postgresql://u:p@127.0.0.1:5434/x",
  JWT_SECRET: "unit_test_secret_0123456789abcdefghij",
  ENCRYPTION_KEY: Buffer.alloc(32).toString("base64"),
};

function withEnv<T>(env: Record<string, string>, fn: () => T): T {
  const saved = { ...process.env };
  process.env = { ...env };
  try {
    return fn();
  } finally {
    process.env = saved;
  }
}

test("observability variables absent or empty: everything off", () => {
  for (const extra of [{}, { SENTRY_DSN: "", OTEL_EXPORTER_OTLP_ENDPOINT: "", METRICS_TOKEN: "", WORKER_METRICS_PORT: "" }]) {
    const c = withEnv({ ...BASE, ...extra }, loadConfig);
    assert.equal(c.SENTRY_DSN, undefined);
    assert.equal(c.OTEL_EXPORTER_OTLP_ENDPOINT, undefined);
    assert.equal(c.METRICS_TOKEN, undefined);
    assert.equal(c.WORKER_METRICS_PORT, undefined);
  }
});

test("a short METRICS_TOKEN is refused at boot, without echoing it", () => {
  assert.throws(
    () => withEnv({ ...BASE, METRICS_TOKEN: "short-guessable" }, loadConfig),
    (err: Error) => err.message.includes("METRICS_TOKEN") && !err.message.includes("short-guessable"),
  );
});
