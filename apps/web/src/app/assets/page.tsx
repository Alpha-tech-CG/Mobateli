"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { api, ApiError, apiDownload, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, KpiCard } from "@/components/ui";
import type { Asset, AssetType } from "@/lib/types";
import { ASSET_TYPE_LABEL, CRITICALITY_LABEL, formatDate } from "@/lib/hub-labels";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";
const MANUAL: AssetType[] = ["domain", "url", "api", "cloud_resource", "database", "server", "service"];
const ERRORS: Record<string, string> = {
  asset_exists: "Un actif de ce type porte déjà ce nom.",
  too_many_rows: "Fichier trop long (1 000 lignes maximum).",
  forbidden: "Rôle Owner, Admin ou Security Manager requis.",
  mfa_enrollment_required: "Activez d'abord la MFA (Sécurité du compte).",
};
const errorText = (err: unknown) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible.") : "Action impossible.";

export default function AssetsPage() {
  return (
    <Shell>
      <Inventory />
    </Shell>
  );
}

function Inventory() {
  const session = getSession();
  const canManage = ["owner", "admin", "security_manager", "devops"].includes(session?.role ?? "");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [type, setType] = useState<string>("");
  const [showInactive, setShowInactive] = useState(false);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api<{ assets: Asset[] }>("/api/v1/assets");
      setAssets(r.assets);
      setError(null);
    } catch {
      setError("Impossible de charger l'inventaire.");
    } finally {
      setLoaded(true);
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const byId = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const visible = assets.filter(
    (a) =>
      (showInactive || a.status === "active") &&
      (!type || a.type === type) &&
      (!q || a.name.toLowerCase().includes(q.toLowerCase()) || (a.team ?? "").toLowerCase().includes(q.toLowerCase())),
  );
  const active = assets.filter((a) => a.status === "active");
  const exposed = active.filter((a) => a.internetFacing === true);
  const critical = active.filter((a) => a.criticality <= 2);
  const unowned = active.filter((a) => !a.ownerUserId && !a.team && !a.parentId);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Actifs</h1>
        <p className="text-sm text-muted-foreground">
          Inventaire de ce que votre organisation expose : dépôts, serveurs et leurs conteneurs et services, applications
          vérifiées, sauvegardes — créés automatiquement — et les actifs que vous déclarez. La criticité, l&apos;équipe et
          le propriétaire que vous renseignez pèsent dans la priorité des vulnérabilités.
        </p>
      </header>

      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <KpiCard label="Actifs suivis" value={active.length} />
        <KpiCard label="Exposés à Internet" value={exposed.length} />
        <KpiCard label="Critiques ou importants" value={critical.length} hint="criticité 1 ou 2" />
        <KpiCard label="Sans propriétaire" value={unowned.length} hint="ni personne ni équipe" />
      </div>

      <Card className="flex flex-wrap items-end gap-3 p-4">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-muted-foreground">Type</span>
          <select value={type} onChange={(e) => setType(e.target.value)} className={inputClass}>
            <option value="">Tous</option>
            {(Object.keys(ASSET_TYPE_LABEL) as AssetType[]).map((t) => (
              <option key={t} value={t}>{ASSET_TYPE_LABEL[t]}</option>
            ))}
          </select>
        </label>
        <label className="block min-w-[200px] flex-1">
          <span className="mb-1 block text-xs font-medium text-muted-foreground">Recherche</span>
          <input className={`${inputClass} w-full`} placeholder="Nom ou équipe…" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input type="checkbox" checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} />
          Inclure les actifs disparus
        </label>
      </Card>

      <Card className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
            <tr>
              <th className="px-4 py-2">Actif</th>
              <th className="px-4 py-2">Type</th>
              <th className="px-4 py-2">Criticité</th>
              <th className="px-4 py-2">Exposition</th>
              <th className="px-4 py-2">Équipe</th>
              <th className="px-4 py-2">Vulnérabilités</th>
              <th className="px-4 py-2">Vu le</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((a) => {
              const parent = a.parentId ? byId.get(a.parentId) : null;
              const v = a.vulnerabilities;
              return (
                <tr key={a.id} className={`border-b border-border/60 ${a.status !== "active" ? "opacity-60" : ""}`}>
                  <td className="px-4 py-2">
                    <Link href={`/assets/${a.id}`} className="font-medium hover:underline">{a.name}</Link>
                    {parent ? <p className="text-xs text-muted-foreground">sur {parent.name}</p> : null}
                    {a.tags.length ? <p className="text-xs text-muted-foreground">{a.tags.map((t) => `#${t}`).join(" ")}</p> : null}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">{ASSET_TYPE_LABEL[a.type]}{a.environment ? ` · ${a.environment}` : ""}</td>
                  <td className="px-4 py-2">{CRITICALITY_LABEL[a.criticality]}</td>
                  <td className="px-4 py-2">
                    {a.internetFacing === true ? <span className="text-accent">Internet</span> : a.internetFacing === false ? <span className="text-muted-foreground">interne</span> : <span className="text-muted-foreground">inconnue</span>}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">{a.team ?? "—"}</td>
                  <td className="px-4 py-2">
                    {v && v.open ? (
                      <Link href={`/assets/${a.id}`} className="hover:underline">
                        {v.open} ouverte(s)
                        {v.critical ? <span className="ml-1 text-destructive">· {v.critical} crit.</span> : null}
                        {v.high ? <span className="ml-1 text-accent">· {v.high} hautes</span> : null}
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">{formatDate(a.lastSeenAt)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {loaded && !visible.length ? <p className="p-6 text-center text-sm text-muted-foreground">Aucun actif.</p> : null}
      </Card>

      {canManage ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <AddAsset onDone={load} />
          <ImportCsv onDone={load} />
          <ImportProwler onDone={load} />
          <AdmissionPolicies />
        </div>
      ) : null}
    </div>
  );
}

function AddAsset({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ type: "domain" as AssetType, name: "", environment: "", criticality: 3, team: "", internetFacing: "" });
  const [message, setMessage] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setMessage(null);
    try {
      await api("/api/v1/assets", {
        method: "POST",
        body: JSON.stringify({
          type: form.type,
          name: form.name.trim(),
          environment: form.environment || null,
          criticality: form.criticality,
          team: form.team.trim() || null,
          internetFacing: form.internetFacing === "" ? null : form.internetFacing === "true",
        }),
      });
      setForm({ ...form, name: "" });
      setMessage("Actif ajouté.");
      onDone();
    } catch (err) {
      setMessage(errorText(err));
    }
  }

  return (
    <Card className="p-5">
      <h2 className="font-semibold">Déclarer un actif</h2>
      <p className="mb-3 text-xs text-muted-foreground">Domaines, API, bases ou ressources cloud que CodeGate ne découvre pas encore seul.</p>
      <form onSubmit={submit} className="grid grid-cols-2 gap-3">
        <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as AssetType })} className={inputClass}>
          {MANUAL.map((t) => <option key={t} value={t}>{ASSET_TYPE_LABEL[t]}</option>)}
        </select>
        <input required maxLength={255} placeholder="Nom (ex. api.example.com)" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputClass} />
        <select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })} className={inputClass}>
          <option value="">Environnement…</option>
          <option value="production">production</option>
          <option value="staging">staging</option>
          <option value="development">development</option>
        </select>
        <select value={form.criticality} onChange={(e) => setForm({ ...form, criticality: Number(e.target.value) })} className={inputClass}>
          {[1, 2, 3, 4, 5].map((c) => <option key={c} value={c}>{CRITICALITY_LABEL[c]}</option>)}
        </select>
        <input maxLength={100} placeholder="Équipe" value={form.team} onChange={(e) => setForm({ ...form, team: e.target.value })} className={inputClass} />
        <select value={form.internetFacing} onChange={(e) => setForm({ ...form, internetFacing: e.target.value })} className={inputClass}>
          <option value="">Exposition inconnue</option>
          <option value="true">Exposé à Internet</option>
          <option value="false">Interne</option>
        </select>
        <button className="col-span-2 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90">Ajouter</button>
      </form>
      {message ? <p className="mt-2 text-xs text-muted-foreground">{message}</p> : null}
    </Card>
  );
}

function ImportProwler({ onDone }: { onDone: () => void }) {
  const [report, setReport] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ERR: Record<string, string> = {
    invalid_json: "Le fichier n'est pas du JSON valide.",
    not_prowler: "Ce fichier n'est pas un rapport Prowler (JSON OCSF ou JSON classique).",
    no_findings: "Le rapport ne contient aucun contrôle.",
    report_too_large: "Rapport trop volumineux (20 Mo maximum).",
  };

  async function submit() {
    setBusy(true);
    setMessage(null);
    try {
      const r = await api<{ provider: string; account: string; failed: number; passed: number; resources: number; created: number; fixed: number }>(
        "/api/v1/cloud/prowler-import",
        { method: "POST", body: JSON.stringify({ report }) },
      );
      setMessage(`${r.provider.toUpperCase()} ${r.account} : ${r.failed} contrôle(s) en échec sur ${r.resources} ressource(s), ${r.passed} réussi(s) — ${r.created} nouvelle(s) vulnérabilité(s), ${r.fixed} corrigée(s).`);
      setReport("");
      onDone();
    } catch (err) {
      setMessage(err instanceof ApiError ? (ERR[err.code] ?? errorText(err)) : errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="p-5 lg:col-span-2">
      <h2 className="font-semibold">Importer un rapport cloud (Prowler)</h2>
      <p className="mb-3 text-xs text-muted-foreground">
        Lancez Prowler chez vous avec un rôle en lecture seule (<code>prowler aws --output-formats json-ocsf</code>, ou azure / gcp /
        kubernetes) puis chargez le fichier JSON : vos identifiants cloud ne quittent jamais votre environnement. Chaque import
        remplace l&apos;état précédent du compte ; ce qui ne remonte plus en échec est marqué corrigé.
      </p>
      <input
        type="file"
        accept=".json,.ocsf.json,application/json"
        className="mb-2 block text-sm"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (file) setReport(await file.text());
        }}
      />
      <button disabled={!report || busy} onClick={() => void submit()} className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50">
        {busy ? "Import…" : "Importer"}
      </button>
      {message ? <p className="mt-2 text-xs text-muted-foreground">{message}</p> : null}
    </Card>
  );
}

/** CodeGate's Kubernetes rules as Kyverno admission policies (phase D). */
function AdmissionPolicies() {
  const [error, setError] = useState<string | null>(null);
  async function download(enforce: boolean) {
    setError(null);
    try {
      await apiDownload(`/api/v1/iac/admission-policies${enforce ? "?mode=enforce" : ""}`, null, "codegate-kyverno.yaml");
    } catch {
      setError("Téléchargement impossible.");
    }
  }
  return (
    <Card className="space-y-3 p-5">
      <h2 className="font-semibold">Politiques d&apos;admission Kubernetes (Kyverno)</h2>
      <p className="text-sm text-muted-foreground">
        Les règles Kubernetes que CodeGate vérifie dans les PR (conteneur privilégié, élévation de privilèges, espaces de
        noms et volumes de l&apos;hôte, exécution en root, image :latest), à appliquer au cluster avec Kyverno pour qu&apos;elles
        tiennent aussi au déploiement. Commencez en mode Audit (signalement), passez en Enforce (refus) après revue des
        rapports.
      </p>
      <div className="flex flex-wrap gap-2">
        <button onClick={() => void download(false)} className="rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90">
          Télécharger (Audit)
        </button>
        <button onClick={() => void download(true)} className="rounded-md border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted/50">
          Télécharger (Enforce)
        </button>
      </div>
      {error ? <p className="text-xs text-destructive">{error}</p> : null}
    </Card>
  );
}

function ImportCsv({ onDone }: { onDone: () => void }) {
  const [csv, setCsv] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  async function submit() {
    setMessage(null);
    try {
      const r = await api<{ rows: number; created: number; skipped: number; errors: { row: number; error: string }[] }>(
        "/api/v1/assets/import",
        { method: "POST", body: JSON.stringify({ csv }) },
      );
      setMessage(
        `${r.created} créé(s), ${r.skipped} déjà présent(s)` +
          (r.errors.length ? `, ${r.errors.length} ligne(s) refusée(s) : ${r.errors.slice(0, 5).map((e) => `l.${e.row} ${e.error}`).join(", ")}` : "."),
      );
      if (r.created) onDone();
    } catch (err) {
      setMessage(errorText(err));
    }
  }

  return (
    <Card className="p-5">
      <h2 className="font-semibold">Importer un CSV</h2>
      <p className="mb-3 text-xs text-muted-foreground">
        En-tête : <code>type,name,environment,criticality,team,owner_email,tags,internet_facing,sensitive_data</code> — séparateur
        virgule ou point-virgule, étiquettes séparées par <code>|</code>, 1 000 lignes maximum.
      </p>
      <input
        type="file"
        accept=".csv,text/csv"
        className="mb-2 block text-sm"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (file) setCsv(await file.text());
        }}
      />
      <textarea
        value={csv}
        onChange={(e) => setCsv(e.target.value)}
        rows={5}
        placeholder={"type,name,criticality,team\ndomain,example.com,2,plateforme"}
        className={`${inputClass} w-full font-mono text-xs`}
      />
      <button disabled={!csv.trim()} onClick={() => void submit()} className="mt-2 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50">
        Importer
      </button>
      {message ? <p className="mt-2 text-xs text-muted-foreground">{message}</p> : null}
    </Card>
  );
}
