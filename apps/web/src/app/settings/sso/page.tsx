"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card } from "@/components/ui";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

interface OidcStatus {
  connected: boolean;
  redirectUri: string;
  loginUrl: string;
  issuer?: string;
  clientId?: string;
  allowedDomains?: string[];
  jitProvisioning?: boolean;
}

const ERRORS: Record<string, string> = {
  idp_unreachable: "Le fournisseur d'identité ne répond pas à cette adresse.",
  issuer_mismatch: "Le document de découverte ne décrit pas cet émetteur : vérifiez l'URL exacte (sans /.well-known).",
  insecure_endpoint: "Le fournisseur annonce des points de terminaison non HTTPS : refusé.",
  validation_error: "Valeur refusée : l'émetteur doit être une URL https://.",
  mfa_enrollment_required: "Activez d'abord la MFA (Sécurité du compte).",
  forbidden: "Rôle Owner ou Admin requis.",
};
const errorText = (err: unknown) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? (err.code.startsWith("idp_http_") ? "Le fournisseur d'identité a répondu par une erreur." : "Action impossible.")) : "Action impossible.";

export default function SsoPage() {
  return (
    <Shell>
      <Sso />
    </Shell>
  );
}

function Sso() {
  const session = getSession();
  const canManage = session?.role === "owner" || session?.role === "admin";
  const [status, setStatus] = useState<OidcStatus | null>(null);
  const [form, setForm] = useState({ issuer: "", clientId: "", clientSecret: "", domains: "", jit: false });
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(() => {
    if (!canManage) return;
    api<OidcStatus>("/api/v1/integrations/oidc")
      .then((s) => {
        setStatus(s);
        if (s.connected) setForm((f) => ({ ...f, issuer: s.issuer ?? "", clientId: s.clientId ?? "", domains: (s.allowedDomains ?? []).join(" "), jit: !!s.jitProvisioning }));
      })
      .catch((err) => setMessage(errorText(err)));
  }, [canManage]);
  useEffect(load, [load]);

  async function save(e: FormEvent) {
    e.preventDefault();
    setMessage(null);
    try {
      await api("/api/v1/integrations/oidc", {
        method: "PUT",
        body: JSON.stringify({
          issuer: form.issuer.trim(),
          clientId: form.clientId.trim(),
          clientSecret: form.clientSecret,
          allowedDomains: form.domains.split(/[\s,]+/).map((d) => d.trim().toLowerCase()).filter(Boolean),
          jitProvisioning: form.jit,
        }),
      });
      setForm({ ...form, clientSecret: "" });
      setMessage("Connexion OIDC enregistrée.");
      load();
    } catch (err) {
      setMessage(errorText(err));
    }
  }

  async function disconnect() {
    if (!confirm("Désactiver la connexion OIDC ? Les membres devront se connecter par mot de passe ou SAML.")) return;
    try {
      await api("/api/v1/integrations/oidc", { method: "DELETE" });
      setMessage("Connexion OIDC désactivée.");
      load();
    } catch (err) {
      setMessage(errorText(err));
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Authentification unique (OIDC)</h1>
        <p className="text-sm text-muted-foreground">
          Connexion via Google Workspace, Microsoft Entra ID, Okta ou tout fournisseur OpenID Connect. La MFA est alors
          assurée par votre fournisseur. Le SAML reste disponible dans Intégrations.
        </p>
      </header>

      {!canManage ? <Card className="p-4 text-sm text-muted-foreground">Réservé aux rôles Owner et Admin.</Card> : null}
      {message ? <Card className="p-4 text-sm">{message}</Card> : null}

      {canManage && status ? (
        <>
          <Card className="space-y-2 p-5 text-sm">
            <p>
              <span className="text-muted-foreground">URI de redirection à déclarer chez le fournisseur :</span>{" "}
              <code className="break-all font-mono text-xs">{status.redirectUri}</code>
            </p>
            <p>
              <span className="text-muted-foreground">Lien de connexion à donner à vos membres :</span>{" "}
              <code className="break-all font-mono text-xs">{status.loginUrl}</code>
            </p>
            <p className="text-xs text-muted-foreground">
              Exemples d&apos;émetteur : <code>https://accounts.google.com</code> ·{" "}
              <code>https://login.microsoftonline.com/&lt;tenant-id&gt;/v2.0</code> · <code>https://&lt;domaine&gt;.okta.com</code>
            </p>
          </Card>

          <Card className="p-5">
            <form onSubmit={save} className="grid gap-3 md:grid-cols-2">
              <input required placeholder="Émetteur (issuer)" value={form.issuer} onChange={(e) => setForm({ ...form, issuer: e.target.value })} className={`${inputClass} font-mono`} />
              <input required placeholder="Client ID" value={form.clientId} onChange={(e) => setForm({ ...form, clientId: e.target.value })} className={`${inputClass} font-mono`} />
              <input
                required
                type="password"
                autoComplete="off"
                placeholder={status.connected ? "Client secret (à ressaisir pour modifier)" : "Client secret"}
                value={form.clientSecret}
                onChange={(e) => setForm({ ...form, clientSecret: e.target.value })}
                className={inputClass}
              />
              <input placeholder="Domaines autorisés (ex. acme.io), vide = tous" value={form.domains} onChange={(e) => setForm({ ...form, domains: e.target.value })} className={inputClass} />
              <label className="flex items-center gap-2 text-sm md:col-span-2">
                <input type="checkbox" checked={form.jit} onChange={(e) => setForm({ ...form, jit: e.target.checked })} />
                Créer automatiquement le compte (rôle Developer) à la première connexion d&apos;un membre inconnu
              </label>
              <div className="flex gap-2 md:col-span-2">
                <button className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90">
                  {status.connected ? "Mettre à jour" : "Activer"}
                </button>
                {status.connected ? (
                  <button type="button" onClick={() => void disconnect()} className="rounded-md border border-border px-3 py-2 text-sm text-destructive hover:bg-muted">
                    Désactiver
                  </button>
                ) : null}
              </div>
            </form>
          </Card>
        </>
      ) : null}
    </div>
  );
}
