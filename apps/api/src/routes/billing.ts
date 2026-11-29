import type { FastifyInstance, FastifyReply } from "fastify";
import { z } from "zod";
import { BillingError } from "../lib/billing/billing.js";
import { recordAudit } from "../lib/audit.js";

const checkoutSchema = z.object({ plan: z.enum(["startup", "business"]) });

function sendBillingError(reply: FastifyReply, err: unknown) {
  if (err instanceof BillingError) return reply.code(err.statusCode).send({ error: err.code });
  throw err;
}

/**
 * SaaS billing (cahier §9.5, §14.3 Phase 2). Owner/admin only: the plan and
 * the payment relationship are an organization-level decision.
 */
export async function billingRoutes(app: FastifyInstance) {
  const guard = { preHandler: [app.authenticate, app.requireRole("owner", "admin")] };

  app.get("/api/v1/billing", guard, async (req) => app.billing.overview(req.principal.organizationId));

  app.post("/api/v1/billing/checkout", guard, async (req, reply) => {
    const { plan } = checkoutSchema.parse(req.body);
    try {
      const url = await app.billing.createCheckout(req.principal.organizationId, plan);
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "billing.checkout_started",
        resourceType: "organization",
        resourceId: req.principal.organizationId,
        metadata: { plan },
      });
      return { url };
    } catch (err) {
      return sendBillingError(reply, err);
    }
  });

  app.post("/api/v1/billing/portal", guard, async (req, reply) => {
    try {
      return { url: await app.billing.createPortal(req.principal.organizationId) };
    } catch (err) {
      return sendBillingError(reply, err);
    }
  });
}

export async function stripeWebhookRoutes(app: FastifyInstance) {
  // The signature covers the exact bytes Stripe sent: never JSON-parse first.
  app.addContentTypeParser("application/json", { parseAs: "buffer" }, (_req, body, done) => done(null, body));

  app.post("/webhooks/stripe", async (req, reply) => {
    if (!app.billing.webhookConfigured) return reply.code(503).send({ error: "stripe_not_configured" });
    try {
      const event = app.billing.verifyWebhook(req.body as Buffer, req.headers["stripe-signature"] as string | undefined);
      const { outcome, organizationId } = await app.billing.handleEvent(event);
      // Only the id and type are logged — never the customer payload.
      req.log.info({ stripeEvent: event.id, type: event.type, outcome }, "stripe webhook");
      if (organizationId) {
        await recordAudit({
          organizationId,
          actorType: "system",
          action: "billing.subscription_synced",
          resourceType: "organization",
          resourceId: organizationId,
          metadata: { stripeEvent: event.id, type: event.type },
        });
      }
      return { received: true, outcome };
    } catch (err) {
      return sendBillingError(reply, err);
    }
  });
}
