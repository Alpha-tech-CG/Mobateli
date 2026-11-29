import Stripe from "stripe";
import { prisma, Prisma } from "@codegate/db";
import type { FastifyReply } from "fastify";
import {
  LIMITED_RESOURCES,
  PLANS,
  checkLimit,
  effectivePlan,
  isPlanId,
  limitMessage,
  type LimitCheck,
  type LimitedResource,
  type PlanId,
} from "./plans.js";

/**
 * The slice of the Stripe SDK CodeGate uses. Kept narrow so tests inject a
 * mock without any network call, and so a reviewer sees every Stripe call
 * the platform can make.
 */
export interface BillingStripeClient {
  customers: {
    create(
      params: { name: string; metadata: Record<string, string> },
      options?: { idempotencyKey?: string },
    ): Promise<{ id: string }>;
  };
  checkout: {
    sessions: {
      create(params: Stripe.Checkout.SessionCreateParams): Promise<{ id: string; url: string | null }>;
    };
  };
  billingPortal: {
    sessions: {
      create(params: { customer: string; return_url: string }): Promise<{ url: string }>;
    };
  };
}

export interface BillingOptions {
  secretKey?: string | undefined;
  webhookSecret?: string | undefined;
  /** Stripe Price id per self-serve plan. */
  prices: Partial<Record<PlanId, string>>;
  webOrigin: string;
  /** Tests inject a mock; otherwise the official SDK is built from secretKey. */
  client?: BillingStripeClient | undefined;
}

export class BillingError extends Error {
  constructor(
    public statusCode: number,
    public code: string,
  ) {
    super(code);
  }
}

/** The interactive-transaction client of the (extended) shared Prisma client. */
type Tx = Parameters<Extract<Parameters<typeof prisma.$transaction>[0], (...a: never[]) => unknown>>[0];

export type Usage = Record<LimitedResource, number>;

/** Counted the same way the create routes count, so the UI never disagrees. */
export async function countUsage(organizationId: string): Promise<Usage> {
  const [repositories, servers, webTargets, members] = await Promise.all([
    prisma.repository.count({ where: { organizationId } }),
    prisma.server.count({ where: { organizationId } }),
    prisma.scanTarget.count({ where: { organizationId } }),
    // Deprovisioned (SCIM) members free their seat.
    prisma.user.count({ where: { organizationId, active: true } }),
  ]);
  return { repositories, servers, webTargets, members };
}

async function countOne(organizationId: string, resource: LimitedResource): Promise<number> {
  switch (resource) {
    case "repositories":
      return prisma.repository.count({ where: { organizationId } });
    case "servers":
      return prisma.server.count({ where: { organizationId } });
    case "webTargets":
      return prisma.scanTarget.count({ where: { organizationId } });
    case "members":
      return prisma.user.count({ where: { organizationId, active: true } });
  }
}

const SUBSCRIPTION_EVENTS = new Set([
  "customer.subscription.created",
  "customer.subscription.updated",
  "customer.subscription.deleted",
]);

export type WebhookOutcome = "processed" | "duplicate" | "ignored";

export class Billing {
  readonly enabled: boolean;
  private client: BillingStripeClient | null;

  constructor(private opts: BillingOptions) {
    // Env-gated (cahier §9.5): without a secret key the platform is
    // self-hosted and runs exactly as before — no plan, no limit.
    this.enabled = Boolean(opts.secretKey);
    this.client =
      opts.client ??
      (opts.secretKey
        ? (new Stripe(opts.secretKey, {
            maxNetworkRetries: 2,
            appInfo: { name: "CodeGate" },
          }) as unknown as BillingStripeClient)
        : null);
  }

  get webhookConfigured(): boolean {
    return this.enabled && Boolean(this.opts.webhookSecret);
  }

  priceFor(plan: PlanId): string | undefined {
    return this.opts.prices[plan];
  }

  planForPrice(priceId: string | undefined): PlanId | null {
    if (!priceId) return null;
    for (const [plan, id] of Object.entries(this.opts.prices)) {
      if (id === priceId && isPlanId(plan)) return plan;
    }
    return null;
  }

  async planOf(organizationId: string): Promise<PlanId> {
    const org = await prisma.organization.findUniqueOrThrow({
      where: { id: organizationId },
      select: { plan: true, subscriptionStatus: true },
    });
    return effectivePlan(org);
  }

  /**
   * Would adding `adding` more of `resource` stay within the plan? Always
   * allowed when billing is disabled. The count-then-create is not atomic: two
   * concurrent creations can overshoot by one, which is acceptable for a
   * commercial quota (it is not a security boundary).
   */
  async check(organizationId: string, resource: LimitedResource, adding = 1): Promise<LimitCheck> {
    if (!this.enabled) return { allowed: true };
    const plan = await this.planOf(organizationId);
    if (PLANS[plan].limits[resource] === null) return { allowed: true };
    return checkLimit(plan, resource, await countOne(organizationId, resource), adding);
  }

  /**
   * Route helper: sends 402 `plan_limit_reached` and returns true when the
   * limit is hit, so the caller just `return`s.
   */
  async refuseIfOverLimit(
    reply: FastifyReply,
    organizationId: string,
    resource: LimitedResource,
  ): Promise<boolean> {
    const c = await this.check(organizationId, resource);
    if (c.allowed) return false;
    await reply.code(402).send(limitPayload(c));
    return true;
  }

  async overview(organizationId: string) {
    const org = await prisma.organization.findUniqueOrThrow({
      where: { id: organizationId },
      select: {
        plan: true,
        subscriptionStatus: true,
        currentPeriodEnd: true,
        cancelAtPeriodEnd: true,
        stripeCustomerId: true,
      },
    });
    const plan = this.enabled ? effectivePlan(org) : null;
    return {
      enabled: this.enabled,
      plan,
      subscribedPlan: org.plan,
      subscriptionStatus: org.subscriptionStatus,
      currentPeriodEnd: org.currentPeriodEnd,
      cancelAtPeriodEnd: org.cancelAtPeriodEnd,
      hasCustomer: Boolean(org.stripeCustomerId),
      usage: await countUsage(organizationId),
      limits: plan ? PLANS[plan].limits : null,
      resources: LIMITED_RESOURCES,
      plans: Object.values(PLANS).map((p) => ({
        ...p,
        purchasable: this.enabled && p.selfServe && Boolean(this.priceFor(p.id)),
      })),
    };
  }

  private requireClient(): BillingStripeClient {
    if (!this.enabled || !this.client) throw new BillingError(404, "billing_disabled");
    return this.client;
  }

  /** Stripe Checkout for a self-serve plan; returns the hosted page URL. */
  async createCheckout(organizationId: string, plan: PlanId): Promise<string> {
    const client = this.requireClient();
    const price = this.priceFor(plan);
    if (!PLANS[plan].selfServe || !price) throw new BillingError(400, "plan_not_available");

    const org = await prisma.organization.findUniqueOrThrow({
      where: { id: organizationId },
      select: { name: true, plan: true, subscriptionStatus: true, stripeCustomerId: true, stripeSubscriptionId: true },
    });
    // A second Checkout would create a second subscription billed in
    // parallel; plan changes of a live subscription go through the Portal.
    if (org.stripeSubscriptionId && effectivePlan(org) !== "free") {
      throw new BillingError(409, "subscription_exists");
    }

    let customer = org.stripeCustomerId;
    if (!customer) {
      const created = await client.customers.create(
        { name: org.name, metadata: { organizationId } },
        // A double click must not create two Stripe customers.
        { idempotencyKey: `codegate-customer-${organizationId}` },
      );
      customer = created.id;
      await prisma.organization.update({ where: { id: organizationId }, data: { stripeCustomerId: customer } });
    }

    const metadata = { organizationId, plan };
    const session = await client.checkout.sessions.create({
      mode: "subscription",
      customer,
      client_reference_id: organizationId,
      line_items: [{ price, quantity: 1 }],
      metadata,
      subscription_data: { metadata },
      allow_promotion_codes: true,
      success_url: `${this.opts.webOrigin}/settings/billing?checkout=success`,
      cancel_url: `${this.opts.webOrigin}/settings/billing?checkout=cancel`,
    });
    if (!session.url) throw new BillingError(502, "checkout_unavailable");
    return session.url;
  }

  /** Stripe Customer Portal (payment method, invoices, plan change, cancel). */
  async createPortal(organizationId: string): Promise<string> {
    const client = this.requireClient();
    const org = await prisma.organization.findUniqueOrThrow({
      where: { id: organizationId },
      select: { stripeCustomerId: true },
    });
    if (!org.stripeCustomerId) throw new BillingError(409, "no_customer");
    const session = await client.billingPortal.sessions.create({
      customer: org.stripeCustomerId,
      return_url: `${this.opts.webOrigin}/settings/billing`,
    });
    return session.url;
  }

  /**
   * Verifies the `stripe-signature` header against the raw body (HMAC-SHA256
   * with timestamp tolerance, done by the official SDK). Throws on mismatch.
   */
  verifyWebhook(raw: Buffer, signature: string | undefined): Stripe.Event {
    if (!this.opts.webhookSecret) throw new BillingError(503, "stripe_webhook_not_configured");
    if (!signature) throw new BillingError(401, "invalid_signature");
    try {
      return Stripe.webhooks.constructEvent(raw, signature, this.opts.webhookSecret);
    } catch {
      throw new BillingError(401, "invalid_signature");
    }
  }

  /**
   * Applies one verified event, idempotently: the event id is claimed in the
   * same transaction as the state change, so a retry after a crash re-runs it
   * while a duplicate delivery of a processed event is a no-op.
   */
  async handleEvent(event: Stripe.Event): Promise<{ outcome: WebhookOutcome; organizationId: string | null }> {
    try {
      return await prisma.$transaction(async (tx) => {
        await tx.stripeEvent.create({ data: { id: event.id, type: event.type } });
        const organizationId = await this.applyEvent(tx, event);
        if (!organizationId) return { outcome: "ignored" as const, organizationId: null };
        await tx.stripeEvent.update({ where: { id: event.id }, data: { organizationId } });
        return { outcome: "processed" as const, organizationId };
      });
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
        return { outcome: "duplicate", organizationId: null };
      }
      throw err;
    }
  }

  /** Returns the organization the event changed, or null when ignored. */
  private async applyEvent(tx: Tx, event: Stripe.Event): Promise<string | null> {
    const at = new Date(event.created * 1000);

    if (event.type === "checkout.session.completed") {
      const s = event.data.object;
      if (s.mode !== "subscription") return null;
      const orgId = s.client_reference_id ?? s.metadata?.organizationId;
      const customer = idOf(s.customer);
      if (!orgId || !customer) return null;
      const org = await tx.organization.findUnique({
        where: { id: orgId },
        select: { id: true, stripeCustomerId: true, billingEventAt: true },
      });
      // The session must belong to the customer we created for this org:
      // metadata alone never moves a subscription to another organization.
      if (!org || (org.stripeCustomerId && org.stripeCustomerId !== customer)) return null;
      const plan = s.metadata?.plan;
      const paid = s.payment_status === "paid" || s.payment_status === "no_payment_required";
      const fresh = !org.billingEventAt || org.billingEventAt <= at;
      await tx.organization.update({
        where: { id: org.id },
        data: {
          stripeCustomerId: customer,
          stripeSubscriptionId: idOf(s.subscription),
          ...(paid && fresh && isPlanId(plan)
            ? { plan, subscriptionStatus: "active", billingEventAt: at }
            : {}),
        },
      });
      return org.id;
    }

    if (SUBSCRIPTION_EVENTS.has(event.type)) {
      const sub = event.data.object as Stripe.Subscription;
      const customer = idOf(sub.customer);
      if (!customer) return null;
      const org = await tx.organization.findUnique({
        where: { stripeCustomerId: customer },
        select: { id: true, plan: true, billingEventAt: true, stripeSubscriptionId: true },
      });
      if (!org) return null;
      // Stripe does not guarantee ordering: an older event never wins.
      if (org.billingEventAt && org.billingEventAt > at) return null;
      // A deletion of a subscription that is no longer the current one (the
      // customer re-subscribed since) must not downgrade the organization.
      if (event.type === "customer.subscription.deleted") {
        if (org.stripeSubscriptionId && org.stripeSubscriptionId !== sub.id) return null;
        await tx.organization.update({
          where: { id: org.id },
          data: {
            plan: "free",
            subscriptionStatus: sub.status,
            stripeSubscriptionId: null,
            currentPeriodEnd: null,
            cancelAtPeriodEnd: false,
            billingEventAt: at,
          },
        });
        return org.id;
      }
      const item = sub.items?.data?.[0];
      // The Price is the truth for the plan (plan changes in the Portal do
      // not touch our metadata). An unknown price keeps the current plan.
      const plan = this.planForPrice(item?.price?.id) ?? (isPlanId(org.plan) ? org.plan : "free");
      await tx.organization.update({
        where: { id: org.id },
        data: {
          plan,
          subscriptionStatus: sub.status,
          stripeSubscriptionId: sub.id,
          currentPeriodEnd: item?.current_period_end ? new Date(item.current_period_end * 1000) : null,
          cancelAtPeriodEnd: Boolean(sub.cancel_at_period_end),
          billingEventAt: at,
        },
      });
      return org.id;
    }

    return null;
  }
}

function idOf(v: string | { id: string } | null | undefined): string | null {
  if (!v) return null;
  return typeof v === "string" ? v : v.id;
}

/**
 * Repositories arrive from SCM webhooks and imports, not from a form: an
 * already-tracked repository is always kept, a new one only within the plan.
 */
export async function repositoryAllowed(
  billing: Billing,
  organizationId: string,
  provider: "github" | "gitlab" | "bitbucket" | "azure_devops",
  externalId: string,
): Promise<boolean> {
  if (!billing.enabled) return true;
  const known = await prisma.repository.findUnique({
    where: { provider_externalId: { provider, externalId } },
    select: { id: true },
  });
  return Boolean(known) || (await billing.check(organizationId, "repositories")).allowed;
}

export function limitPayload(c: Extract<LimitCheck, { allowed: false }>) {
  return {
    error: "plan_limit_reached",
    resource: c.resource,
    limit: c.limit,
    current: c.current,
    plan: c.plan,
    message: limitMessage(c),
  };
}
