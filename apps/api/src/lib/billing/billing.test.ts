import { test } from "node:test";
import assert from "node:assert/strict";
import Stripe from "stripe";
import { PLANS, PLAN_IDS, LIMITED_RESOURCES, checkLimit, effectivePlan, limitMessage } from "./plans.js";
import { Billing, BillingError } from "./billing.js";

const WHSEC = "whsec_unit_test_secret";

function billing(opts: Partial<ConstructorParameters<typeof Billing>[0]> = {}) {
  return new Billing({
    secretKey: "sk_test_unit",
    webhookSecret: WHSEC,
    prices: { startup: "price_startup", business: "price_business" },
    webOrigin: "http://localhost:3000",
    client: {
      customers: { create: async () => ({ id: "cus_x" }) },
      checkout: { sessions: { create: async () => ({ id: "cs_x", url: "https://checkout.stripe.test/x" }) } },
      billingPortal: { sessions: { create: async () => ({ url: "https://billing.stripe.test/x" }) } },
    },
    ...opts,
  });
}

test("every plan defines every limited resource, and tiers only grow", () => {
  for (const id of PLAN_IDS) {
    for (const r of LIMITED_RESOURCES) assert.ok(r in PLANS[id].limits, `${id}.${r}`);
  }
  const order = ["free", "startup", "business", "enterprise"] as const;
  for (const r of LIMITED_RESOURCES) {
    for (let i = 1; i < order.length; i++) {
      const lo = PLANS[order[i - 1]!].limits[r];
      const hi = PLANS[order[i]!].limits[r];
      assert.ok(hi === null || (lo !== null && hi >= lo), `${r}: ${order[i]} >= ${order[i - 1]}`);
    }
  }
});

test("checkLimit allows up to the limit and refuses past it", () => {
  const limit = PLANS.free.limits.servers!;
  assert.deepEqual(checkLimit("free", "servers", limit - 1), { allowed: true });
  const refused = checkLimit("free", "servers", limit);
  assert.equal(refused.allowed, false);
  if (!refused.allowed) {
    assert.equal(refused.limit, limit);
    assert.equal(refused.current, limit);
    assert.match(limitMessage(refused), /Limite du plan Free atteinte : 1\/1 serveurs/);
  }
  // Bulk additions count every item.
  assert.equal(checkLimit("startup", "repositories", 18, 3).allowed, false);
  assert.equal(checkLimit("startup", "repositories", 17, 3).allowed, true);
  // Unlimited plans never refuse.
  assert.equal(checkLimit("enterprise", "members", 10_000).allowed, true);
});

test("effectivePlan follows the subscription status", () => {
  assert.equal(effectivePlan({ plan: "startup", subscriptionStatus: "active" }), "startup");
  assert.equal(effectivePlan({ plan: "business", subscriptionStatus: "trialing" }), "business");
  // Stripe still retries the card: keep the plan.
  assert.equal(effectivePlan({ plan: "business", subscriptionStatus: "past_due" }), "business");
  for (const s of ["unpaid", "canceled", "incomplete", "incomplete_expired", "paused"]) {
    assert.equal(effectivePlan({ plan: "business", subscriptionStatus: s }), "free", s);
  }
  // A paid plan without any subscription is not trusted…
  assert.equal(effectivePlan({ plan: "startup", subscriptionStatus: null }), "free");
  // …except enterprise, assigned by contract.
  assert.equal(effectivePlan({ plan: "enterprise", subscriptionStatus: null }), "enterprise");
  assert.equal(effectivePlan({ plan: "bogus", subscriptionStatus: "active" }), "free");
});

test("billing is disabled without a secret key: no limit at all", async () => {
  const b = new Billing({ prices: {}, webOrigin: "http://localhost:3000" });
  assert.equal(b.enabled, false);
  assert.equal(b.webhookConfigured, false);
  // No DB access is needed to answer: self-hosted is never limited.
  assert.deepEqual(await b.check("00000000-0000-0000-0000-000000000000", "servers"), { allowed: true });
  await assert.rejects(b.createCheckout("x", "startup"), (e: unknown) => e instanceof BillingError && e.code === "billing_disabled");
});

test("planForPrice maps Stripe prices back to plans", () => {
  const b = billing();
  assert.equal(b.planForPrice("price_startup"), "startup");
  assert.equal(b.planForPrice("price_business"), "business");
  assert.equal(b.planForPrice("price_unknown"), null);
  assert.equal(b.planForPrice(undefined), null);
});

test("verifyWebhook accepts a correctly signed Stripe event", () => {
  const payload = JSON.stringify({ id: "evt_unit_1", object: "event", type: "customer.subscription.updated", created: 1, data: { object: {} } });
  const header = Stripe.webhooks.generateTestHeaderString({ payload, secret: WHSEC });
  const event = billing().verifyWebhook(Buffer.from(payload), header);
  assert.equal(event.id, "evt_unit_1");
  assert.equal(event.type, "customer.subscription.updated");
});

test("verifyWebhook rejects a wrong secret, a tampered body, a stale timestamp or no header", () => {
  const b = billing();
  const payload = JSON.stringify({ id: "evt_unit_2", object: "event", type: "x", created: 1, data: { object: {} } });
  const isInvalid = (e: unknown) => e instanceof BillingError && e.statusCode === 401 && e.code === "invalid_signature";

  const wrongSecret = Stripe.webhooks.generateTestHeaderString({ payload, secret: "whsec_other" });
  assert.throws(() => b.verifyWebhook(Buffer.from(payload), wrongSecret), isInvalid);

  const header = Stripe.webhooks.generateTestHeaderString({ payload, secret: WHSEC });
  assert.throws(() => b.verifyWebhook(Buffer.from(payload.replace("evt_unit_2", "evt_forged")), header), isInvalid);

  // Replay protection: older than the SDK's 5-minute tolerance.
  const stale = Stripe.webhooks.generateTestHeaderString({ payload, secret: WHSEC, timestamp: Math.floor(Date.now() / 1000) - 3600 });
  assert.throws(() => b.verifyWebhook(Buffer.from(payload), stale), isInvalid);

  assert.throws(() => b.verifyWebhook(Buffer.from(payload), undefined), isInvalid);
});

test("verifyWebhook refuses to run without a webhook secret", () => {
  const b = billing({ webhookSecret: undefined });
  assert.equal(b.webhookConfigured, false);
  assert.throws(() => b.verifyWebhook(Buffer.from("{}"), "t=1,v1=x"), (e: unknown) => e instanceof BillingError && e.statusCode === 503);
});
