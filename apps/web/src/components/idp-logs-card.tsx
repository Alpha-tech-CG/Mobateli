"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, ScrollText, AlertTriangle, PauseCircle } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useConfirm } from "@/components/confirm";
import { Card, btn } from "@/components/ui";

/**
 * Identity-provider log connectors (Okta, Entra ID): read-only pull of the
 * sign-in and admin logs into Detect & Respond. Secrets are write-only.
 */

type Provider = "okta" | "entra";
interface Connection {
  provider: Provider;
  enabled: boolean;
  settings: { domain?: string; authMode?: string; clientId?: string | null; tenantId?: string };
  lastPullAt: string | null;
  lastStatus: string | null;
  lastError: string | null;
  lastCount: number;
}

const ERRORS: Record<string, string> = {
  auth_failed: "Authentification refusée : vérifiez le jeton, la clé ou le secret.",
  forbidden: "Accès refusé : la permission de lecture des journaux manque (ou licence Entra ID P1/P2 absente).",
  excessive_permissions: "Refusé : l'application a des droits d'écriture. Ne gardez que la lecture des journaux.",
  rate_limited: "Quota du fournisseur atteint : réessayez dans quelques minutes.",
  network_error: "Fournisseur injoignable.",
  invalid_private_key: "Clé privée illisible (PEM PKCS#8 attendu).",
  invalid_response: "Réponse inattendue du fournisseur.",
  too_soon: "Une synchronisation vient d'avoir lieu : patientez une minute.",
};
const message = (code: string | null) => (code ? (ERRORS[code.split(":")[0]!] ?? `Erreur : ${code}`) : null);

const STATUS: Record<string, string> = {
  ok: "à jour",
  partial: "rattrapage en cours (plafond par passage atteint)",
  rate_limited: "suspendue par le quota, reprise au prochain passage",
  error: "en erreur",
};

const input = "w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none focus:ring-2 focus:ring-ring";

function Field(props: { label: string; value: string; onChange: (v: string) => void; type?: string; placeholder?: string; textarea?: boolean; required?: boolean }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{props.label}</span>
      {props.textarea ? (
        <textarea required={props.required ?? true} rows={5} value={props.value} onChange={(e) => props.onChange(e.target.value)} placeholder={props.placeholder} className={input} />
      ) : (
        <input type={props.type ?? "text"} required={props.required ?? true} value={props.value} onChange={(e) => props.onChange(e.target.value)} placeholder={props.placeholder} className={input} autoComplete="off" />
      )}
    </label>
  );
}

export function IdpLogsCard() {
  const [connections, setConnections] = useState<Connection[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const load = () => {
    api<{ connections: Connection[] }>("/api/v1/integrations/idp-logs")
      .then((r) => setConnections(r.connections))
      .catch(() => setMsg("Impossible de charger les connecteurs de journaux."));
  };
  useEffect(load, []);
  const byProvider = (p: Provider) => connections.find((c) => c.provider === p) ?? null;

  return (
    <Card className="mt-6 max-w-xl p-5">
      <div className="mb-4 flex items-center gap-3">
        <ScrollText className="size-5 text-primary" aria-hidden />
        <div>
          <h2 className="font-semibold">Journaux d&apos;identité (Okta, Entra ID)</h2>
          <p className="text-xs text-muted-foreground">
            Lecture seule des connexions et des actions d&apos;administration, analysées par les règles de détection (force brute puis succès, adresse inhabituelle,
            élévation de privilèges…). Synchronisation périodique, reprise là où elle s&apos;est arrêtée.
          </p>
        </div>
      </div>
      <ProviderSection provider="okta" connection={byProvider("okta")} reload={load} />
      <div className="my-5 border-t border-border" />
      <ProviderSection provider="entra" connection={byProvider("entra")} reload={load} />
      {msg ? <p className="mt-3 text-sm text-muted-foreground">{msg}</p> : null}
    </Card>
  );
}

function ProviderSection({ provider, connection, reload }: { provider: Provider; connection: Connection | null; reload: () => void }) {
  const confirm = useConfirm();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [okta, setOkta] = useState({ authMode: "api_token", domain: "", apiToken: "", clientId: "", privateKey: "", keyId: "" });
  const [entra, setEntra] = useState({ tenantId: "", clientId: "", clientSecret: "" });
  const name = provider === "okta" ? "Okta" : "Microsoft Entra ID";

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
    } catch (err) {
      setMsg(err instanceof ApiError ? (message(err.code) ?? "Échec.") : "Échec.");
    } finally {
      setBusy(false);
    }
  }

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const body =
        provider === "okta"
          ? okta.authMode === "api_token"
            ? { authMode: "api_token", domain: okta.domain, apiToken: okta.apiToken }
            : { authMode: "oauth", domain: okta.domain, clientId: okta.clientId, privateKey: okta.privateKey, ...(okta.keyId ? { keyId: okta.keyId } : {}) }
          : entra;
      await api(`/api/v1/integrations/idp-logs/${provider}`, { method: "PUT", body: JSON.stringify(body) });
      setOkta({ ...okta, apiToken: "", privateKey: "" });
      setEntra({ ...entra, clientSecret: "" });
      setEditing(false);
      setMsg(`${name} enregistré. Testez la connexion avant la première synchronisation.`);
      reload();
    });
  };

  const test = () =>
    run(async () => {
      const r = await api<{ streams: { name: string; sample: number }[]; roles?: string[] }>(`/api/v1/integrations/idp-logs/${provider}/test`, { method: "POST" });
      setMsg(`Connexion réussie — ${r.streams.map((s) => `${s.name} : ${s.sample ? "lisible" : "aucun événement récent"}`).join(" ; ")}${r.roles?.length ? `. Permissions : ${r.roles.join(", ")}` : ""}.`);
    });
  const pull = () =>
    run(async () => {
      const r = await api<{ status: string; stored: number; read: number; error?: string; incidents?: { opened: number } }>(`/api/v1/integrations/idp-logs/${provider}/pull`, { method: "POST" });
      setMsg(r.status === "error" ? message(r.error ?? null) : `${r.stored} nouvel(s) événement(s) sur ${r.read} lu(s)${r.incidents?.opened ? `, ${r.incidents.opened} incident(s) ouvert(s)` : ""}.`);
      reload();
    });
  const toggle = () =>
    run(async () => {
      await api(`/api/v1/integrations/idp-logs/${provider}`, { method: "PATCH", body: JSON.stringify({ enabled: !connection!.enabled }) });
      reload();
    });
  const remove = async () => {
    if (!(await confirm({ title: `Déconnecter ${name} ?`, message: "Le secret est supprimé ; les événements déjà importés restent jusqu'à leur expiration.", confirmLabel: "Déconnecter", tone: "danger" }))) return;
    void run(async () => {
      await api(`/api/v1/integrations/idp-logs/${provider}`, { method: "DELETE" });
      reload();
    });
  };

  const showForm = !connection || editing;
  return (
    <section>
      <h3 className="mb-2 text-sm font-semibold">{name}</h3>
      {connection && !editing ? (
        <div className="space-y-2 text-sm">
          <p className="flex items-center gap-2">
            {connection.lastStatus === "error" ? (
              <AlertTriangle className="size-4 text-destructive" aria-hidden />
            ) : connection.enabled ? (
              <CheckCircle2 className="size-4 text-success" aria-hidden />
            ) : (
              <PauseCircle className="size-4 text-muted-foreground" aria-hidden />
            )}
            <span className="font-mono">{connection.settings.domain ?? connection.settings.tenantId}</span>
            {!connection.enabled ? <span className="text-muted-foreground">(en pause)</span> : null}
          </p>
          <p className="text-xs text-muted-foreground">
            {connection.lastPullAt
              ? `Dernière synchronisation ${new Date(connection.lastPullAt).toLocaleString("fr-FR")} — ${STATUS[connection.lastStatus ?? ""] ?? connection.lastStatus}, ${connection.lastCount} événement(s) ajouté(s).`
              : "Jamais synchronisé."}
          </p>
          {connection.lastStatus === "error" ? <p className="text-xs text-destructive">{message(connection.lastError)}</p> : null}
          <div className="flex flex-wrap gap-2 pt-1">
            <button onClick={test} disabled={busy} className={btn("secondary", "sm")}>
              Tester la connexion
            </button>
            <button onClick={pull} disabled={busy || !connection.enabled} className={btn("secondary", "sm")}>
              Synchroniser maintenant
            </button>
            <button onClick={toggle} disabled={busy} className={btn("ghost", "sm")}>
              {connection.enabled ? "Mettre en pause" : "Reprendre"}
            </button>
            <button onClick={() => setEditing(true)} disabled={busy} className={btn("ghost", "sm")}>
              Remplacer les identifiants
            </button>
            <button onClick={remove} disabled={busy} className={btn("danger", "sm")}>
              Déconnecter
            </button>
          </div>
        </div>
      ) : null}

      {showForm ? (
        <form onSubmit={save} className="space-y-3">
          {provider === "okta" ? (
            <>
              <Field label="Domaine Okta" value={okta.domain} onChange={(v) => setOkta({ ...okta, domain: v })} placeholder="votre-org.okta.com" />
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-muted-foreground">Authentification</span>
                <select value={okta.authMode} onChange={(e) => setOkta({ ...okta, authMode: e.target.value })} className={input}>
                  <option value="api_token">Jeton API (administrateur en lecture seule)</option>
                  <option value="oauth">Application de service OAuth (portée okta.logs.read)</option>
                </select>
              </label>
              {okta.authMode === "api_token" ? (
                <Field label="Jeton API" type="password" value={okta.apiToken} onChange={(v) => setOkta({ ...okta, apiToken: v })} placeholder="00…" />
              ) : (
                <>
                  <Field label="Client ID" value={okta.clientId} onChange={(v) => setOkta({ ...okta, clientId: v })} placeholder="0oa…" />
                  <Field label="Clé privée (PEM)" textarea value={okta.privateKey} onChange={(v) => setOkta({ ...okta, privateKey: v })} placeholder="-----BEGIN PRIVATE KEY-----" />
                  <Field label="Identifiant de clé (kid, facultatif)" required={false} value={okta.keyId} onChange={(v) => setOkta({ ...okta, keyId: v })} />
                </>
              )}
              <p className="text-xs text-muted-foreground">
                Lecture seule : un jeton créé par un compte « Read-Only Administrator », ou une application de service à laquelle seule la portée
                <span className="font-mono"> okta.logs.read</span> est accordée (DPoP désactivé). Toute autre portée est refusée.
              </p>
            </>
          ) : (
            <>
              <Field label="ID de locataire (tenant)" value={entra.tenantId} onChange={(v) => setEntra({ ...entra, tenantId: v })} placeholder="00000000-0000-0000-0000-000000000000" />
              <Field label="ID d'application (client)" value={entra.clientId} onChange={(v) => setEntra({ ...entra, clientId: v })} placeholder="00000000-0000-0000-0000-000000000000" />
              <Field label="Secret client" type="password" value={entra.clientSecret} onChange={(v) => setEntra({ ...entra, clientSecret: v })} />
              <p className="text-xs text-muted-foreground">
                Permissions d&apos;application Microsoft Graph, avec consentement administrateur : <span className="font-mono">AuditLog.Read.All</span> et
                <span className="font-mono"> Directory.Read.All</span> (lecture seule). Une application qui a un droit d&apos;écriture est refusée. Les journaux de
                connexion exigent une licence Entra ID P1 ou P2.
              </p>
            </>
          )}
          <div className="flex gap-2">
            <button type="submit" disabled={busy} className={btn("primary")}>
              {busy ? "Enregistrement…" : `Connecter ${name}`}
            </button>
            {editing ? (
              <button type="button" onClick={() => setEditing(false)} className={btn("ghost")}>
                Annuler
              </button>
            ) : null}
          </div>
        </form>
      ) : null}
      {msg ? <p className="mt-3 text-sm text-muted-foreground">{msg}</p> : null}
    </section>
  );
}
