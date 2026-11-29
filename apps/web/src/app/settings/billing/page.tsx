"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, PageHeader, btn, Notice } from "@/components/ui";
import { formatDate } from "@/lib/hub-labels";

type Resource = "repositories" | "servers" | "webTargets" | "members";
type PlanId = "free" | "startup" | "business" | "enterprise";

interface PlanRow {
  id: PlanId;
  name: string;
  priceLabel: string;
  selfServe: boolean;
  purchasable: boolean;
  limits: Record<Resource, number | null>;
}

interface BillingOverview {
  enabled: boolean;
  plan: PlanId | null;
  subscribedPlan: string;
  subscriptionStatus: string | null;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
  hasCustomer: boolean;
  usage: Record<Resource, number>;
  limits: Record<Resource, number | null> | null;
  resources: Resource[];
  plans: PlanRow[];
}

const RESOURCE_LABEL: Record<Resource, string> = {
  repositories: "Dépôts",
  servers: "Serveurs",
  webTargets: "Applications web",
  members: "Membres actifs",
};

const STATUS_LABEL: Record<string, string> = {
  active: "actif",
  trialing: "période d'essai",
  past_due: "paiement en retard — Stripe réessaie, mettez à jour votre moyen de paiement",
  unpaid: "impayé — plan gratuit appliqué",
  canceled: "résilié",
  incomplete: "paiement à finaliser",
  incomplete_expired: "paiement expiré",
  paused: "en pause",
};

const ERRORS: Record<string, string> = {
  billing_disabled: "La facturation n'est pas activée sur cette instance.",
  plan_not_available: "Ce plan n'est pas proposé en ligne : contactez-nous.",
  subscription_exists: "Un abonnement est déjà actif : changez de plan depuis le portail de facturation.",
  no_customer: "Aucun compte de facturation pour l'instant : souscrivez d'abord un plan.",
  mfa_enrollment_required: "Activez d'abord la MFA (Sécurité du compte).",
  forbidden: "Rôle Owner ou Admin requis.",
};
const errorText = (err: unknown) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible pour le moment.") : "Action impossible pour le moment.";

export default function BillingPage() {
  return (
    <Shell>
      <Suspense fallback={null}>
        <Billing />
      </Suspense>
    </Shell>
  );
}

function Billing() {
  const params = useSearchParams();
  const session = getSession();
  const canManage = session?.role === "owner" || session?.role === "admin";
  const [data, setData] = useState<BillingOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(() => {
    if (!canManage) return;
    api<BillingOverview>("/api/v1/billing")
      .then(setData)
      .catch((err) => setError(errorText(err)));
  }, [canManage]);
  useEffect(load, [load]);

  async function go(kind: "checkout" | "portal", plan?: PlanId) {
    setError(null);
    setBusy(plan ?? kind);
    try {
      const r = await api<{ url: string }>(`/api/v1/billing/${kind}`, {
        method: "POST",
        body: JSON.stringify(plan ? { plan } : {}),
      });
      // Stripe-hosted pages: card data never touches CodeGate.
      window.location.assign(r.url);
    } catch (err) {
      setError(errorText(err));
      setBusy(null);
    }
  }

  const checkout = params.get("checkout");
  const current = data?.plans.find((p) => p.id === data.plan);
  const paid = data?.plan && data.plan !== "free";

  return (
    <div className="space-y-6">
      <PageHeader
        title="Facturation"
        description="Votre plan, votre consommation et vos limites. Le paiement et les factures sont gérés par Stripe : CodeGate ne voit jamais vos données de carte."
      />

      {!canManage ? <Card className="p-4 text-sm text-muted-foreground">Réservé aux rôles Owner et Admin.</Card> : null}
      {checkout === "success" ? (
        <Notice tone="success">Paiement reçu. Votre plan est mis à jour dès que Stripe nous le confirme (quelques secondes).</Notice>
      ) : null}
      {checkout === "cancel" ? <Notice tone="info">Souscription annulée : aucun paiement n&apos;a été effectué.</Notice> : null}
      {error ? <Notice tone="error">{error}</Notice> : null}

      {data && !data.enabled ? (
        <Card className="p-5 text-sm">
          <p className="font-medium">Instance auto-hébergée</p>
          <p className="mt-1 text-muted-foreground">
            La facturation n&apos;est pas activée (aucune clé Stripe configurée) : aucune limite ne s&apos;applique.
          </p>
        </Card>
      ) : null}

      {data?.enabled && current ? (
        <Card className="space-y-4 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-xs uppercase tracking-wide text-muted-foreground">Plan actuel</p>
              <p className="text-2xl font-semibold">{current.name}</p>
              <p className="text-sm text-muted-foreground">
                {current.priceLabel}
                {data.subscriptionStatus ? ` · abonnement ${STATUS_LABEL[data.subscriptionStatus] ?? data.subscriptionStatus}` : null}
                {data.currentPeriodEnd
                  ? data.cancelAtPeriodEnd
                    ? ` · prend fin le ${formatDate(data.currentPeriodEnd)}`
                    : ` · renouvellement le ${formatDate(data.currentPeriodEnd)}`
                  : null}
              </p>
            </div>
            {data.hasCustomer ? (
              <button onClick={() => void go("portal")} disabled={busy !== null} className={btn("secondary")}>
                {busy === "portal" ? "Ouverture…" : "Gérer l'abonnement et les factures"}
              </button>
            ) : null}
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {data.resources.map((r) => (
              <UsageMeter key={r} label={RESOURCE_LABEL[r]} used={data.usage[r]} limit={data.limits?.[r] ?? null} />
            ))}
          </div>
        </Card>
      ) : null}

      {data?.enabled ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {data.plans.map((p) => {
            const isCurrent = p.id === data.plan;
            return (
              <Card key={p.id} className={`flex flex-col gap-3 p-5 ${isCurrent ? "border-primary" : ""}`}>
                <div>
                  <p className="font-semibold">{p.name}</p>
                  <p className="text-sm text-muted-foreground">{p.priceLabel}</p>
                </div>
                <ul className="flex-1 space-y-1 text-sm">
                  {data.resources.map((r) => (
                    <li key={r}>
                      {p.limits[r] === null ? "Illimité" : p.limits[r]} {RESOURCE_LABEL[r].toLowerCase()}
                    </li>
                  ))}
                </ul>
                {isCurrent ? (
                  <span className="text-xs font-medium text-muted-foreground">Plan actuel</span>
                ) : p.purchasable && !paid ? (
                  <button onClick={() => void go("checkout", p.id)} disabled={busy !== null} className={btn("primary")}>
                    {busy === p.id ? "Redirection…" : `Passer au plan ${p.name}`}
                  </button>
                ) : p.purchasable && data.hasCustomer ? (
                  <button onClick={() => void go("portal")} disabled={busy !== null} className={btn("secondary")}>
                    Changer depuis le portail
                  </button>
                ) : p.id === "enterprise" ? (
                  <span className="text-xs text-muted-foreground">Contactez-nous pour un contrat Enterprise.</span>
                ) : null}
              </Card>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

function UsageMeter({ label, used, limit }: { label: string; used: number; limit: number | null }) {
  const ratio = limit ? Math.min(1, used / limit) : 0;
  const full = limit !== null && used >= limit;
  return (
    <div className="rounded-md border border-border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`text-lg font-semibold ${full ? "text-destructive" : ""}`}>
        {used} <span className="text-sm font-normal text-muted-foreground">/ {limit === null ? "illimité" : limit}</span>
      </p>
      {limit !== null ? (
        <div className="mt-2 h-1.5 overflow-hidden rounded bg-muted" aria-hidden>
          <div className={`h-full ${full ? "bg-destructive" : "bg-primary"}`} style={{ width: `${Math.round(ratio * 100)}%` }} />
        </div>
      ) : null}
      {full ? <p className="mt-1 text-xs text-destructive">Limite atteinte</p> : null}
    </div>
  );
}
