import { test } from "node:test";
import assert from "node:assert/strict";
import { loadConfig } from "../../config.js";

const base = {
  DATABASE_URL: "postgresql://u:p@127.0.0.1:5432/x",
  JWT_SECRET: "x".repeat(40),
  ENCRYPTION_KEY: Buffer.alloc(32).toString("base64"),
};

function load(env: Record<string, string>) {
  const saved = process.env;
  process.env = { ...base, ...env };
  try {
    return loadConfig();
  } finally {
    process.env = saved;
  }
}

test("Stripe config: empty means self-hosted, test keys accepted", () => {
  assert.equal(load({ STRIPE_SECRET_KEY: "", STRIPE_WEBHOOK_SECRET: "" }).STRIPE_SECRET_KEY, undefined);
  assert.equal(load({}).STRIPE_SECRET_KEY, undefined);
  assert.equal(load({ STRIPE_SECRET_KEY: "sk_test_abc123" }).STRIPE_SECRET_KEY, "sk_test_abc123");
});

test("Stripe config: a live key is refused outside production", () => {
  assert.throws(() => load({ STRIPE_SECRET_KEY: "sk_live_abc123", NODE_ENV: "development" }), /live refusée hors production/);
  assert.throws(() => load({ STRIPE_SECRET_KEY: "rk_live_abc123", NODE_ENV: "test" }), /live refusée/);
  assert.equal(load({ STRIPE_SECRET_KEY: "sk_live_abc123", NODE_ENV: "production" }).STRIPE_SECRET_KEY, "sk_live_abc123");
});

test("Stripe config: a publishable key or a malformed secret is refused", () => {
  assert.throws(() => load({ STRIPE_SECRET_KEY: "pk_test_abc123" }), /STRIPE_SECRET_KEY/);
  assert.throws(() => load({ STRIPE_WEBHOOK_SECRET: "not-a-secret" }), /STRIPE_WEBHOOK_SECRET/);
});
