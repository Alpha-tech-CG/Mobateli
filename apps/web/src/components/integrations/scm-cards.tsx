"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, GitBranch, GitPullRequest } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { Card, btn } from "@/components/ui";

/**
 * Bitbucket Cloud and Azure DevOps (extension plateforme, Phase D). The
 * credentials go to the API once and are never shown again; the webhook
 * secret is displayed a single time, at connection or rotation.
 */

const inputCls =
  "w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none focus:ring-2 focus:ring-ring";

function Field(props: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: string;
  placeholder?: string;
  hint?: string;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{props.label}</span>
      <input
        type={props.type ?? "text"}
        required
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        placeholder={props.placeholder}
        autoComplete="off"
        className={inputCls}
      />
      {props.hint ? <span className="mt-1 block text-xs text-muted-foreground">{props.hint}</span> : null}
    </label>
  );
}

function Secret({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{label}</span>
      <code className="block break-all rounded-md border border-border bg-muted px-3 py-2 font-mono text-xs">{value}</code>
    </div>
  );
}

function AuthToggle<T extends string>(props: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void }) {
  return (
    <div className="flex gap-2" role="radiogroup">
      {props.options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={props.value === o.value}
          onClick={() => props.onChange(o.value)}
          className={btn(props.value === o.value ? "primary" : "secondary")}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

const errorText = (err: unknown, fallback: string) => {
  if (err instanceof ApiError && err.status === 403) return "Action réservée aux administrateurs et responsables sécurité.";
  if (err instanceof ApiError && err.status === 422) return fallback;
  return "Erreur inattendue — réessayez.";
};

// ─── Bitbucket Cloud ────────────────────────────────────

interface BitbucketState {
  connected: boolean;
  workspace: string | null;
  authType: string | null;
  webhookUrl: string;
  repositories: number;
}

export function BitbucketCard() {
  const [state, setState] = useState<BitbucketState | null>(null);
  const [authType, setAuthType] = useState<"access_token" | "oauth_consumer">("access_token");
  const [form, setForm] = useState({ workspace: "", accessToken: "", consumerKey: "", consumerSecret: "" });
  const [secret, setSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  function load() {
    api<BitbucketState>("/api/v1/integrations/bitbucket").then(setState).catch(() => {});
  }
  useEffect(load, []);

  async function connect(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    try {
      const body =
        authType === "access_token"
          ? { authType, workspace: form.workspace, accessToken: form.accessToken }
          : { authType, workspace: form.workspace, consumerKey: form.consumerKey, consumerSecret: form.consumerSecret };
      const r = await api<{ webhookSecret: string; imported: number }>("/api/v1/integrations/bitbucket", {
        method: "POST",
        body: JSON.stringify(body),
      });
      setSecret(r.webhookSecret);
      setForm({ workspace: "", accessToken: "", consumerKey: "", consumerSecret: "" });
      setMsg(`${r.imported} dépôt(s) importé(s).`);
      load();
    } catch (err) {
      setMsg(errorText(err, "Identifiants refusés par Bitbucket, ou workspace inaccessible."));
    } finally {
      setBusy(false);
    }
  }

  async function post(path: string, done: (r: never) => void) {
    setBusy(true);
    setMsg(null);
    try {
      done(await api<never>(path, { method: "POST" }));
      load();
    } catch (err) {
      setMsg(errorText(err, "Bitbucket injoignable."));
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    setBusy(true);
    try {
      await api("/api/v1/integrations/bitbucket", { method: "DELETE" });
      setSecret(null);
      setMsg(null);
      load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mt-6 max-w-xl p-5">
      <div className="mb-4 flex items-center gap-3">
        <GitBranch className="size-5 text-primary" aria-hidden />
        <div>
          <h2 className="font-semibold">Bitbucket Cloud</h2>
          <p className="text-xs text-muted-foreground">
            Analyse les pull requests d&apos;un workspace : statut de build CodeGate et un commentaire mis à jour.
          </p>
        </div>
      </div>

      {state?.connected ? (
        <div className="space-y-3">
          <p className="flex items-center gap-2 text-sm text-success">
            <CheckCircle2 className="size-4" aria-hidden />
            Connecté — workspace <span className="font-mono">{state.workspace}</span> ·{" "}
            {state.authType === "oauth_consumer" ? "consommateur OAuth" : "jeton d'accès"} · {state.repositories} dépôt(s)
          </p>
          <div className="space-y-2 rounded-md border border-border p-3 text-sm">
            <p>
              Dans Bitbucket : <span className="font-medium">Workspace settings → Webhooks → Add webhook</span>, déclencheurs
              « Pull request : Created, Updated, Merged, Declined ».
            </p>
            <Secret label="URL du webhook" value={state.webhookUrl} />
            {secret ? (
              <>
                <Secret label="Secret (champ « Secret »)" value={secret} />
                <p className="text-xs text-muted-foreground">Copiez-le maintenant — il ne sera plus affiché.</p>
              </>
            ) : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => post("/api/v1/integrations/bitbucket/sync", (r: { imported: number }) => setMsg(`${r.imported} dépôt(s) synchronisé(s).`))}
              disabled={busy}
              className={btn("secondary")}
            >
              Synchroniser les dépôts
            </button>
            <button
              onClick={() => post("/api/v1/integrations/bitbucket/webhook-secret", (r: { webhookSecret: string }) => setSecret(r.webhookSecret))}
              disabled={busy}
              className={btn("secondary")}
            >
              Régénérer le secret
            </button>
            <button onClick={disconnect} disabled={busy} className={btn("danger")}>
              Déconnecter
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={connect} className="space-y-3">
          <AuthToggle
            value={authType}
            onChange={setAuthType}
            options={[
              { value: "access_token", label: "Jeton d'accès" },
              { value: "oauth_consumer", label: "Consommateur OAuth" },
            ]}
          />
          <Field label="Workspace" value={form.workspace} onChange={(v) => setForm({ ...form, workspace: v })} placeholder="mon-workspace" />
          {authType === "access_token" ? (
            <Field
              label="Jeton d'accès du workspace"
              type="password"
              value={form.accessToken}
              onChange={(v) => setForm({ ...form, accessToken: v })}
              hint="Portées minimales : repository (lecture), pullrequest:write."
            />
          ) : (
            <>
              <Field label="Clé du consommateur" value={form.consumerKey} onChange={(v) => setForm({ ...form, consumerKey: v })} />
              <Field
                label="Secret du consommateur"
                type="password"
                value={form.consumerSecret}
                onChange={(v) => setForm({ ...form, consumerSecret: v })}
                hint="Consommateur privé, droits : Repositories Read, Pull requests Write."
              />
            </>
          )}
          <button type="submit" disabled={busy} className={btn("primary")}>
            {busy ? "Vérification…" : "Connecter Bitbucket"}
          </button>
        </form>
      )}
      {msg ? <p className="mt-3 text-sm text-muted-foreground">{msg}</p> : null}
    </Card>
  );
}

// ─── Azure DevOps ───────────────────────────────────────

interface AzureState {
  connected: boolean;
  organizationUrl: string | null;
  authType: string | null;
  webhookUrl: string;
  webhookUsername: string | null;
  repositories: number;
}

export function AzureDevopsCard() {
  const [state, setState] = useState<AzureState | null>(null);
  const [authType, setAuthType] = useState<"pat" | "service_principal">("pat");
  const [form, setForm] = useState({ organization: "", pat: "", tenantId: "", clientId: "", clientSecret: "" });
  const [password, setPassword] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  function load() {
    api<AzureState>("/api/v1/integrations/azure-devops").then(setState).catch(() => {});
  }
  useEffect(load, []);

  async function connect(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    try {
      const body =
        authType === "pat"
          ? { authType, organization: form.organization, pat: form.pat }
          : {
              authType,
              organization: form.organization,
              tenantId: form.tenantId,
              clientId: form.clientId,
              clientSecret: form.clientSecret,
            };
      const r = await api<{ webhookPassword: string; imported: number }>("/api/v1/integrations/azure-devops", {
        method: "POST",
        body: JSON.stringify(body),
      });
      setPassword(r.webhookPassword);
      setForm({ organization: "", pat: "", tenantId: "", clientId: "", clientSecret: "" });
      setMsg(`${r.imported} dépôt(s) importé(s).`);
      load();
    } catch (err) {
      setMsg(errorText(err, "Identifiants refusés par Azure DevOps, ou organisation inaccessible."));
    } finally {
      setBusy(false);
    }
  }

  async function post(path: string, done: (r: never) => void) {
    setBusy(true);
    setMsg(null);
    try {
      done(await api<never>(path, { method: "POST" }));
      load();
    } catch (err) {
      setMsg(errorText(err, "Azure DevOps injoignable."));
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    setBusy(true);
    try {
      await api("/api/v1/integrations/azure-devops", { method: "DELETE" });
      setPassword(null);
      setMsg(null);
      load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mt-6 max-w-xl p-5">
      <div className="mb-4 flex items-center gap-3">
        <GitPullRequest className="size-5 text-primary" aria-hidden />
        <div>
          <h2 className="font-semibold">Azure DevOps</h2>
          <p className="text-xs text-muted-foreground">
            Analyse les pull requests Azure Repos : statut de PR CodeGate (utilisable en stratégie de branche) et un fil de
            commentaire mis à jour.
          </p>
        </div>
      </div>

      {state?.connected ? (
        <div className="space-y-3">
          <p className="flex items-center gap-2 text-sm text-success">
            <CheckCircle2 className="size-4" aria-hidden />
            Connecté — <span className="font-mono">{state.organizationUrl}</span> ·{" "}
            {state.authType === "service_principal" ? "principal de service" : "PAT"} · {state.repositories} dépôt(s)
          </p>
          <div className="space-y-2 rounded-md border border-border p-3 text-sm">
            <p>
              Dans Azure DevOps : <span className="font-medium">Project settings → Service hooks → Web Hooks</span>, pour
              « Pull request created » et « Pull request updated », avec l&apos;authentification de base ci-dessous.
            </p>
            <Secret label="URL" value={state.webhookUrl} />
            <Secret label="Nom d'utilisateur" value={state.webhookUsername ?? "codegate"} />
            {password ? (
              <>
                <Secret label="Mot de passe" value={password} />
                <p className="text-xs text-muted-foreground">Copiez-le maintenant — il ne sera plus affiché.</p>
              </>
            ) : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => post("/api/v1/integrations/azure-devops/sync", (r: { imported: number }) => setMsg(`${r.imported} dépôt(s) synchronisé(s).`))}
              disabled={busy}
              className={btn("secondary")}
            >
              Synchroniser les dépôts
            </button>
            <button
              onClick={() =>
                post("/api/v1/integrations/azure-devops/webhook-secret", (r: { webhookPassword: string }) => setPassword(r.webhookPassword))
              }
              disabled={busy}
              className={btn("secondary")}
            >
              Régénérer le mot de passe
            </button>
            <button onClick={disconnect} disabled={busy} className={btn("danger")}>
              Déconnecter
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={connect} className="space-y-3">
          <AuthToggle
            value={authType}
            onChange={setAuthType}
            options={[
              { value: "pat", label: "Jeton personnel (PAT)" },
              { value: "service_principal", label: "Principal de service" },
            ]}
          />
          <Field
            label="Organisation"
            value={form.organization}
            onChange={(v) => setForm({ ...form, organization: v })}
            placeholder="mon-organisation"
            hint="Le nom dans https://dev.azure.com/mon-organisation."
          />
          {authType === "pat" ? (
            <Field
              label="Jeton personnel (PAT)"
              type="password"
              value={form.pat}
              onChange={(v) => setForm({ ...form, pat: v })}
              hint="Portées minimales : Code (Read & write), Code (Status)."
            />
          ) : (
            <>
              <Field label="ID du locataire (tenant)" value={form.tenantId} onChange={(v) => setForm({ ...form, tenantId: v })} />
              <Field label="ID client de l'application" value={form.clientId} onChange={(v) => setForm({ ...form, clientId: v })} />
              <Field
                label="Secret client"
                type="password"
                value={form.clientSecret}
                onChange={(v) => setForm({ ...form, clientSecret: v })}
                hint="Application Entra ajoutée à l'organisation, Contributeur sur les dépôts à analyser."
              />
            </>
          )}
          <button type="submit" disabled={busy} className={btn("primary")}>
            {busy ? "Vérification…" : "Connecter Azure DevOps"}
          </button>
        </form>
      )}
      {msg ? <p className="mt-3 text-sm text-muted-foreground">{msg}</p> : null}
    </Card>
  );
}
