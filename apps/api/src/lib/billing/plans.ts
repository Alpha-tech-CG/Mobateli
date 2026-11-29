/**
 * SaaS plans and their limits (cahier §9.5). The ONLY place where limits are
 * defined: the API enforces them, the Billing page displays them from
 * GET /api/v1/billing. `null` = unlimited.
 *
 * Limits only apply when billing is enabled (STRIPE_SECRET_KEY set). A
 * self-hosted deployment runs without any limit.
 */
export const PLAN_IDS = ["free", "startup", "business", "enterprise"] as const;
export type PlanId = (typeof PLAN_IDS)[number];

/** What a plan counts. Kept short and visible: each one maps to a create route. */
export const LIMITED_RESOURCES = ["repositories", "servers", "webTargets", "members"] as const;
export type LimitedResource = (typeof LIMITED_RESOURCES)[number];

export type PlanLimits = Record<LimitedResource, number | null>;

export interface PlanDefinition {
  id: PlanId;
  name: string;
  /** Indicative monthly price shown in the UI (the Stripe Price is the truth). */
  priceLabel: string;
  /** Can be bought through Stripe Checkout (enterprise is a sales contract). */
  selfServe: boolean;
  limits: PlanLimits;
}

export const PLANS: Record<PlanId, PlanDefinition> = {
  free: {
    id: "free",
    name: "Free",
    priceLabel: "0 €",
    selfServe: false,
    limits: { repositories: 3, servers: 1, webTargets: 1, members: 3 },
  },
  startup: {
    id: "startup",
    name: "Startup",
    priceLabel: "49 € / mois",
    selfServe: true,
    limits: { repositories: 20, servers: 5, webTargets: 5, members: 10 },
  },
  business: {
    id: "business",
    name: "Business",
    priceLabel: "199 € / mois",
    selfServe: true,
    limits: { repositories: 100, servers: 25, webTargets: 25, members: 50 },
  },
  enterprise: {
    id: "enterprise",
    name: "Enterprise",
    priceLabel: "Sur devis",
    selfServe: false,
    limits: { repositories: null, servers: null, webTargets: null, members: null },
  },
};

export const RESOURCE_LABELS: Record<LimitedResource, string> = {
  repositories: "dépôts",
  servers: "serveurs",
  webTargets: "applications web",
  members: "membres",
};

export function isPlanId(v: unknown): v is PlanId {
  return typeof v === "string" && (PLAN_IDS as readonly string[]).includes(v);
}

/**
 * Subscription statuses that keep the paid plan. `past_due` keeps it on
 * purpose: Stripe is still retrying the card (Smart Retries) and cutting a
 * customer off on the first failed payment would be hostile. Once Stripe gives
 * up (`unpaid`, `canceled`, `incomplete_expired`) the organization falls back
 * to the free limits — its existing resources are kept, only new ones are refused.
 */
const PAID_STATUSES: ReadonlySet<string> = new Set(["active", "trialing", "past_due"]);

/** The plan whose limits apply, given what is stored on the organization. */
export function effectivePlan(org: { plan: string; subscriptionStatus: string | null }): PlanId {
  const plan: PlanId = isPlanId(org.plan) ? org.plan : "free";
  if (plan === "free") return "free";
  // Enterprise is assigned by hand (contract), without a Stripe subscription.
  if (plan === "enterprise" && !org.subscriptionStatus) return "enterprise";
  return org.subscriptionStatus && PAID_STATUSES.has(org.subscriptionStatus) ? plan : "free";
}

export type LimitCheck =
  | { allowed: true }
  | { allowed: false; resource: LimitedResource; limit: number; current: number; plan: PlanId };

/**
 * Can one more `resource` be added? Pure and deterministic: `current` is the
 * count before the addition, so a limit of 3 allows the 3rd and refuses the 4th.
 */
export function checkLimit(plan: PlanId, resource: LimitedResource, current: number, adding = 1): LimitCheck {
  const limit = PLANS[plan].limits[resource];
  if (limit === null || current + adding <= limit) return { allowed: true };
  return { allowed: false, resource, limit, current, plan };
}

/** French message shown to the user when a limit is hit. */
export function limitMessage(c: Extract<LimitCheck, { allowed: false }>): string {
  return (
    `Limite du plan ${PLANS[c.plan].name} atteinte : ${c.current}/${c.limit} ${RESOURCE_LABELS[c.resource]}. ` +
    "Passez à un plan supérieur depuis Paramètres → Facturation, ou supprimez un élément existant."
  );
}
