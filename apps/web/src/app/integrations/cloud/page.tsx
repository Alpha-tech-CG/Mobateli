"use client";

import { useEffect, useState } from "react";
import { Cloud, RefreshCw, PlugZap, Trash2, GitCompare } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { Repository } from "@/lib/types";
import { Shell } from "@/components/shell";
import { useConfirm } from "@/components/confirm";
import { Card, EmptyState, Notice, PageHeader, SectionTitle, Table, Th, btn } from "@/components/ui";

type Provider = "aws" | "azure" | "gcp";

interface AwsSetup {
  trustPolicy: unknown;
  managedPolicy: string;
  alternativePolicy: string;
  sessionActions: string[];
  commands: string[];
  principalConfigured: boolean;
}

interface Connection {
  id: string;
  provider: Provider;
  name: string;
  accountId: string;
  settings: { roleArn?: string; externalId?: string; regions?: string[]; tenantId?: string; clientId?: string; clientEmail?: string };
  secretSet: boolean;
  repositoryIds: string[];
  status: "pending" | "ok" | "error";
  lastTestAt: string | null;
  lastError: string | null;
  lastSyncAt: string | null;
  lastSync: { resources: number; failing: number; created: number; fixed: number; retired: number; partial: boolean; warnings: string[]; calls: number; byKind: Record<string, number> } | null;
  setup?: AwsSetup;
}

interface DeclaredRef {
  address: string;
  file: string;
  line: number;
  name: string | null;
}
interface Drift {
  inventoryAt: string | null;
  resources: number;
  repositories: {
    id: string;
    name: string;
    scan: { id: string; finishedAt: string | null; commitSha: string | null; terraformRead: boolean } | null;
    declared: number;
    matched: number;
    missing: DeclaredRef[];
    changed: { address: string; file: string; line: number; name: string; changes: { field: string; severity: string; message: string }[] }[];
    unresolved: DeclaredRef[];
  }[];
  extra: { uid: string; name: string; kind: string; region: string | null }[];
  summary: { missing: number; changed: number; unresolved: number; extra: number };
}

const PROVIDER_LABEL: Record<Provider, string> = { aws: "AWS", azure: "Azure", gcp: "Google Cloud" };
const KIND_LABEL: Record<string, string> = { compute: "Machines", bucket: "Stockages", database: "Bases", firewall: "Pare-feu", iam_user: "Utilisateurs IAM" };
const STATUS: Record<Connection["status"], { label: string; cls: string }> = {
  pending: { label: "À tester", cls: "bg-muted text-muted-foreground" },
  ok: { label: "Connecté", cls: "bg-success/15 text-success" },
  error: { label: "Erreur", cls: "bg-destructive/15 text-destructive" },
};
const ERRORS: Record<string, string> = {
  role_account_mismatch: "L'ARN du rôle n'appartient pas au compte indiqué.",
  connection_exists: "Ce compte est déjà connecté.",
  invalid_service_account_key: "Clé de compte de service invalide (fichier JSON de type service_account).",
  key_project_mismatch: "La clé appartient à un autre projet GCP.",
  validation_error: "Champs invalides : vérifiez les identifiants saisis.",
  unknown_repository: "Un des dépôts choisis n'appartient pas à l'organisation.",
};
const fmt = (d: string | null) => (d ? new Date(d).toLocaleString("fr-FR") : "jamais");

export default function CloudConnectorsPage() {
  return (
    <Shell>
      <CloudConnectors />
    </Shell>
  );
}

function CloudConnectors() {
  const [connections, setConnections] = useState<Connection[] | null>(null);
  const [repos, setRepos] = useState<Repository[]>([]);
  const [msg, setMsg] = useState<string | null>(null);

  function load() {
    api<{ connections: Connection[] }>("/api/v1/cloud/connections")
      .then((r) => setConnections(r.connections))
      .catch(() => setMsg("Impossible de charger les connexions cloud."));
  }
  useEffect(() => {
    load();
    api<{ repositories: Repository[] }>("/api/v1/repositories")
      .then((r) => setRepos(r.repositories))
      .catch(() => setRepos([]));
  }, []);

  return (
    <div>
      <PageHeader
        back={{ href: "/integrations", label: "Intégrations" }}
        icon={<Cloud className="size-6" aria-hidden />}
        title="Connecteurs cloud"
        description={
          <>
            <p>
              Connexion directe en <strong>lecture seule</strong> : rôle IAM avec external id (AWS), principal de service avec le rôle Reader (Azure),
              compte de service avec le rôle Viewer (GCP). CodeGate ne fait que des appels de liste et de lecture, paginés et plafonnés.
            </p>
            <p>
              L&apos;inventaire alimente l&apos;inventaire des actifs et le Vulnerability Hub (source « cloud ») ; la dérive compare ce que déclarent vos
              dépôts Terraform avec ce que le compte contient réellement.
            </p>
          </>
        }
      />
      {msg ? <Notice tone="error" className="mb-4">{msg}</Notice> : null}

      {connections === null ? (
        <p className="text-sm text-muted-foreground">Chargement…</p>
      ) : connections.length === 0 ? (
        <EmptyState title="Aucun compte cloud connecté" description="Ajoutez un compte AWS, un abonnement Azure ou un projet GCP ci-dessous." />
      ) : (
        <div className="space-y-6">
          {connections.map((c) => (
            <ConnectionCard key={c.id} connection={c} repos={repos} onChange={load} />
          ))}
        </div>
      )}

      <AddConnection onDone={load} />
    </div>
  );
}

function ConnectionCard({ connection: c, repos, onChange }: { connection: Connection; repos: Repository[]; onChange: () => void }) {
  const confirm = useConfirm();
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<{ tone: "success" | "error" | "warning"; text: string } | null>(null);
  const [linked, setLinked] = useState<string[]>(c.repositoryIds);
  const [drift, setDrift] = useState<Drift | null>(null);
  const status = STATUS[c.status];

  async function run(kind: string, fn: () => Promise<void>) {
    setBusy(kind);
    setNote(null);
    try {
      await fn();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "";
      // A failed sync records its explanation on the connection (shown above once reloaded).
      setNote({ tone: "error", text: code === "sync_failed" ? "La synchronisation a échoué : voir l'erreur de la connexion." : (ERRORS[code] ?? "L'opération a échoué.") });
    } finally {
      setBusy(null);
      onChange();
    }
  }

  const test = () =>
    run("test", async () => {
      const r = await api<{ ok: boolean; identity?: string; message?: string }>(`/api/v1/cloud/connections/${c.id}/test`, { method: "POST" });
      setNote(r.ok ? { tone: "success", text: `Connexion vérifiée (${r.identity}).` } : { tone: "error", text: r.message ?? "Connexion refusée." });
    });
  const sync = () =>
    run("sync", async () => {
      const r = await api<NonNullable<Connection["lastSync"]>>(`/api/v1/cloud/connections/${c.id}/sync`, { method: "POST" });
      setNote({
        tone: r.partial ? "warning" : "success",
        text: `${r.resources} ressource(s) inventoriée(s), ${r.created} nouveau(x) constat(s), ${r.fixed} corrigé(s)${r.partial ? " — inventaire partiel : aucun constat n'a été clos." : "."}`,
      });
    });
  const saveRepos = () =>
    run("repos", async () => {
      await api(`/api/v1/cloud/connections/${c.id}`, { method: "PATCH", body: JSON.stringify({ repositoryIds: linked }) });
      setNote({ tone: "success", text: "Dépôts liés enregistrés." });
    });
  const loadDrift = () =>
    run("drift", async () => {
      setDrift(await api<Drift>(`/api/v1/cloud/connections/${c.id}/drift`));
    });
  async function remove() {
    if (!(await confirm({ title: "Supprimer cette connexion ?", message: "Les actifs et constats déjà importés restent dans l'inventaire. Pensez à supprimer le rôle ou le secret côté fournisseur.", confirmLabel: "Supprimer", tone: "danger" }))) return;
    await run("delete", async () => {
      await api(`/api/v1/cloud/connections/${c.id}`, { method: "DELETE" });
    });
  }

  return (
    <Card className="p-5">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-semibold">
            {PROVIDER_LABEL[c.provider]} · {c.name}
            <span className={`rounded px-2 py-0.5 text-xs font-medium ${status.cls}`}>{status.label}</span>
          </h2>
          <p className="font-mono text-xs text-muted-foreground">{c.accountId}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            Dernier test : {fmt(c.lastTestAt)} · Dernière synchronisation : {fmt(c.lastSyncAt)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={btn("secondary", "sm")} disabled={!!busy} onClick={test}>
            <PlugZap className="size-4" aria-hidden /> {busy === "test" ? "Test…" : "Tester"}
          </button>
          <button type="button" className={btn("primary", "sm")} disabled={!!busy || c.status === "error"} onClick={sync}>
            <RefreshCw className="size-4" aria-hidden /> {busy === "sync" ? "Synchronisation…" : "Synchroniser"}
          </button>
          <button type="button" className={btn("ghost", "sm")} disabled={!!busy} onClick={remove} aria-label="Supprimer la connexion">
            <Trash2 className="size-4" aria-hidden />
          </button>
        </div>
      </div>

      {c.lastError ? <Notice tone="error" className="mb-3">{c.lastError}</Notice> : null}
      {note ? <Notice tone={note.tone} className="mb-3">{note.text}</Notice> : null}

      {c.provider === "aws" && c.setup ? <AwsSetupPanel connection={c} setup={c.setup} /> : null}
      {c.provider === "azure" ? (
        <p className="mb-3 text-xs text-muted-foreground">
          Tenant <span className="font-mono">{c.settings.tenantId}</span> · client <span className="font-mono">{c.settings.clientId}</span> · secret{" "}
          {c.secretSet ? "enregistré (chiffré)" : "absent"}. Rôle attendu : Reader sur l&apos;abonnement.
        </p>
      ) : null}
      {c.provider === "gcp" ? (
        <p className="mb-3 text-xs text-muted-foreground">
          Compte de service <span className="font-mono">{c.settings.clientEmail}</span> · clé {c.secretSet ? "enregistrée (chiffrée)" : "absente"}. Rôle attendu : Viewer sur le projet.
        </p>
      ) : null}

      {c.lastSync ? (
        <div className="mb-4 flex flex-wrap gap-2 text-xs">
          {Object.entries(c.lastSync.byKind).map(([k, n]) => (
            <span key={k} className="rounded border border-border px-2 py-1">
              {KIND_LABEL[k] ?? k} : <strong>{n}</strong>
            </span>
          ))}
          <span className="rounded border border-border px-2 py-1">
            En défaut : <strong>{c.lastSync.failing}</strong>
          </span>
          <span className="rounded border border-border px-2 py-1">{c.lastSync.calls} appels</span>
          <a href="/vulnerabilities?source=cloud" className="px-2 py-1 text-primary hover:underline">
            Voir les constats
          </a>
          {c.lastSync.partial ? <span className="rounded bg-warning/15 px-2 py-1">Inventaire partiel</span> : null}
        </div>
      ) : null}
      {c.lastSync?.warnings.length ? (
        <details className="mb-4 text-xs text-muted-foreground">
          <summary className="cursor-pointer">{c.lastSync.warnings.length} appel(s) en échec</summary>
          <ul className="mt-1 list-disc pl-5">
            {c.lastSync.warnings.map((w) => (
              <li key={w} className="font-mono">{w}</li>
            ))}
          </ul>
        </details>
      ) : null}

      <SectionTitle>Dérive IaC ↔ réel</SectionTitle>
      <p className="mb-2 text-xs text-muted-foreground">
        Choisissez les dépôts dont le Terraform décrit ce compte. La dérive utilise la dernière analyse complète de chaque dépôt et la dernière synchronisation.
      </p>
      {repos.length === 0 ? (
        <p className="mb-3 text-sm text-muted-foreground">Aucun dépôt connecté.</p>
      ) : (
        <div className="mb-3 flex flex-wrap gap-3">
          {repos.map((r) => (
            <label key={r.id} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={linked.includes(r.id)}
                onChange={(e) => setLinked(e.target.checked ? [...linked, r.id] : linked.filter((x) => x !== r.id))}
              />
              {r.name}
            </label>
          ))}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <button type="button" className={btn("secondary", "sm")} disabled={!!busy || repos.length === 0} onClick={saveRepos}>
          Enregistrer les dépôts
        </button>
        <button type="button" className={btn("secondary", "sm")} disabled={!!busy || c.repositoryIds.length === 0 || !c.lastSyncAt} onClick={loadDrift}>
          <GitCompare className="size-4" aria-hidden /> {busy === "drift" ? "Comparaison…" : "Comparer"}
        </button>
      </div>
      {drift ? <DriftPanel drift={drift} /> : null}
    </Card>
  );
}

function AwsSetupPanel({ connection: c, setup }: { connection: Connection; setup: AwsSetup }) {
  return (
    <details className="mb-4 rounded border border-border p-3 text-sm" open={c.status !== "ok"}>
      <summary className="cursor-pointer font-medium">Création du rôle dans le compte {c.accountId}</summary>
      <ol className="mt-2 list-decimal space-y-2 pl-5">
        <li>
          Enregistrez cette relation d&apos;approbation dans <code>codegate-trust.json</code> (external id unique à cette connexion) :
          <pre className="mt-1 overflow-x-auto rounded bg-muted p-2 text-xs">{JSON.stringify(setup.trustPolicy, null, 2)}</pre>
          {!setup.principalConfigured ? (
            <Notice tone="warning" className="mt-1">Le principal AWS de CodeGate n&apos;est pas configuré sur cette instance (CLOUD_AWS_PRINCIPAL_ARN) : remplacez la valeur indiquée.</Notice>
          ) : null}
        </li>
        <li>
          Créez le rôle et attachez <strong>uniquement</strong> <code>SecurityAudit</code> (ou <code>ReadOnlyAccess</code>) :
          <pre className="mt-1 overflow-x-auto rounded bg-muted p-2 text-xs">{setup.commands.join("\n")}</pre>
        </li>
        <li>
          Cliquez sur « Tester ». La session est en plus restreinte par une politique de session limitée à {setup.sessionActions.length} actions de lecture
          ({setup.sessionActions.slice(0, 4).join(", ")}…) : même un rôle trop large ne peut rien modifier.
        </li>
      </ol>
      <p className="mt-2 text-xs text-muted-foreground">
        Rôle : <span className="font-mono">{c.settings.roleArn}</span> · régions : {c.settings.regions?.join(", ")}
      </p>
    </details>
  );
}

function DriftPanel({ drift }: { drift: Drift }) {
  const sev = (s: string) => (s === "high" ? "text-destructive" : "text-muted-foreground");
  return (
    <div className="mt-4 space-y-4">
      <p className="text-sm">
        <strong>{drift.summary.missing}</strong> manquante(s) · <strong>{drift.summary.changed}</strong> modifiée(s) · <strong>{drift.summary.extra}</strong> hors code
        {drift.summary.unresolved ? <> · {drift.summary.unresolved} non comparable(s) (nom calculé)</> : null} — inventaire du {fmt(drift.inventoryAt)}
      </p>
      {drift.repositories.map((r) => (
        <div key={r.id} className="rounded border border-border p-3">
          <p className="font-medium">
            {r.name}{" "}
            <span className="text-xs font-normal text-muted-foreground">
              {r.scan ? `analyse du ${fmt(r.scan.finishedAt)}${r.scan.commitSha ? ` (${r.scan.commitSha.slice(0, 7)})` : ""} · ${r.declared} ressource(s) déclarée(s), ${r.matched} retrouvée(s)` : "aucune analyse terminée : lancez une analyse du dépôt"}
            </span>
          </p>
          {r.scan && !r.scan.terraformRead ? <p className="text-xs text-muted-foreground">Cette analyse est antérieure à la lecture du Terraform : relancez-la.</p> : null}
          {r.missing.length ? (
            <div className="mt-2">
              <p className="text-xs font-semibold uppercase text-muted-foreground">Déclarées mais absentes du compte</p>
              <ul className="text-sm">
                {r.missing.map((m) => (
                  <li key={m.address}>
                    <span className="font-mono">{m.address}</span> ({m.name}) — <span className="text-xs text-muted-foreground">{m.file}:{m.line}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {r.changed.length ? (
            <div className="mt-2">
              <p className="text-xs font-semibold uppercase text-muted-foreground">Attributs de sécurité différents</p>
              <ul className="space-y-1 text-sm">
                {r.changed.map((c) => (
                  <li key={c.address}>
                    <span className="font-mono">{c.address}</span> <span className="text-xs text-muted-foreground">{c.file}:{c.line}</span>
                    <ul className="pl-4">
                      {c.changes.map((x, i) => (
                        <li key={i} className={sev(x.severity)}>
                          {x.message}
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {!r.missing.length && !r.changed.length && r.scan ? <p className="mt-1 text-sm text-success">Aucune dérive sur les ressources comparables.</p> : null}
        </div>
      ))}
      {drift.extra.length ? (
        <div>
          <p className="mb-1 text-xs font-semibold uppercase text-muted-foreground">Présentes dans le compte, déclarées dans aucun dépôt lié</p>
          <Table>
            <thead>
              <tr>
                <Th>Ressource</Th>
                <Th>Type</Th>
                <Th>Région</Th>
              </tr>
            </thead>
            <tbody>
              {drift.extra.slice(0, 200).map((e) => (
                <tr key={e.uid} className="border-t border-border">
                  <td className="px-4 py-2 font-mono text-xs">{e.name}</td>
                  <td className="px-4 py-2">{KIND_LABEL[e.kind] ?? e.kind}</td>
                  <td className="px-4 py-2">{e.region ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      ) : null}
    </div>
  );
}

function AddConnection({ onDone }: { onDone: () => void }) {
  const [provider, setProvider] = useState<Provider>("aws");
  const [form, setForm] = useState<Record<string, string>>({ regions: "eu-west-3" });
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setForm({ ...form, [k]: e.target.value });
  const input = "w-full rounded-md border border-border bg-background px-3 py-2 text-sm";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    const name = form.name ?? "";
    const payload =
      provider === "aws"
        ? { provider, name, accountId: form.accountId, roleArn: form.roleArn, regions: (form.regions ?? "").split(/[\s,]+/).filter(Boolean) }
        : provider === "azure"
          ? { provider, name, subscriptionId: form.subscriptionId, tenantId: form.tenantId, clientId: form.clientId, clientSecret: form.clientSecret }
          : { provider, name, projectId: form.projectId, serviceAccountKey: form.serviceAccountKey };
    try {
      await api("/api/v1/cloud/connections", { method: "POST", body: JSON.stringify(payload) });
      setForm({ regions: "eu-west-3" });
      setMsg(provider === "aws" ? "Connexion créée : créez le rôle avec la relation d'approbation affichée, puis testez." : "Connexion créée : testez-la.");
      onDone();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "";
      setMsg(ERRORS[code] ?? "Création impossible.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mt-8 max-w-2xl p-5">
      <h2 className="mb-3 font-semibold">Ajouter un compte</h2>
      <div className="mb-4 flex gap-2" role="tablist">
        {(Object.keys(PROVIDER_LABEL) as Provider[]).map((p) => (
          <button key={p} type="button" role="tab" aria-selected={provider === p} className={btn(provider === p ? "primary" : "secondary", "sm")} onClick={() => setProvider(p)}>
            {PROVIDER_LABEL[p]}
          </button>
        ))}
      </div>
      <form onSubmit={submit} className="space-y-3">
        <label className="block text-sm">
          Nom
          <input className={input} required value={form.name ?? ""} onChange={set("name")} placeholder="Production" />
        </label>
        {provider === "aws" ? (
          <>
            <label className="block text-sm">
              Identifiant du compte (12 chiffres)
              <input className={input} required pattern="\d{12}" value={form.accountId ?? ""} onChange={set("accountId")} />
            </label>
            <label className="block text-sm">
              ARN du rôle à créer
              <input className={input} required value={form.roleArn ?? ""} onChange={set("roleArn")} placeholder="arn:aws:iam::111122223333:role/CodeGateReadOnly" />
            </label>
            <label className="block text-sm">
              Régions (6 au plus)
              <input className={input} value={form.regions ?? ""} onChange={set("regions")} placeholder="eu-west-3, eu-west-1" />
            </label>
            <p className="text-xs text-muted-foreground">Aucune clé d&apos;accès : CodeGate assume le rôle avec un external id généré pour cette connexion.</p>
          </>
        ) : provider === "azure" ? (
          <>
            {(["subscriptionId", "tenantId", "clientId"] as const).map((k) => (
              <label key={k} className="block text-sm">
                {k === "subscriptionId" ? "Identifiant d'abonnement" : k === "tenantId" ? "Identifiant de tenant" : "Identifiant d'application (client)"}
                <input className={input} required value={form[k] ?? ""} onChange={set(k)} />
              </label>
            ))}
            <label className="block text-sm">
              Secret client
              <input className={input} required type="password" autoComplete="off" value={form.clientSecret ?? ""} onChange={set("clientSecret")} />
            </label>
            <p className="text-xs text-muted-foreground">Attribuez au principal de service le seul rôle intégré Reader sur l&apos;abonnement. Le secret est chiffré et n&apos;est jamais réaffiché.</p>
          </>
        ) : (
          <>
            <label className="block text-sm">
              Identifiant du projet
              <input className={input} required value={form.projectId ?? ""} onChange={set("projectId")} />
            </label>
            <label className="block text-sm">
              Clé du compte de service (JSON)
              <textarea className={`${input} h-32 font-mono text-xs`} required autoComplete="off" value={form.serviceAccountKey ?? ""} onChange={set("serviceAccountKey")} />
            </label>
            <p className="text-xs text-muted-foreground">Compte de service avec le seul rôle Viewer sur le projet. La clé est chiffrée et n&apos;est jamais réaffichée.</p>
          </>
        )}
        {msg ? <Notice tone="info">{msg}</Notice> : null}
        <button type="submit" className={btn("primary")} disabled={busy}>
          {busy ? "Création…" : "Ajouter"}
        </button>
      </form>
    </Card>
  );
}
