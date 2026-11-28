"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { useConfirm } from "@/components/confirm";
import { Card, SeverityBadge, PageHeader, Notice } from "@/components/ui";
import type { AssetDetail, MemberRow, Severity, VulnStatus } from "@/lib/types";
import { ASSET_TYPE_LABEL, CRITICALITY_LABEL, formatDate, isOverdue, VULN_SOURCE_LABEL, VULN_STATUS_LABEL } from "@/lib/hub-labels";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

interface VulnRow {
  id: string;
  title: string;
  severity: Severity;
  priorityScore: number;
  status: VulnStatus;
  dueAt: string | null;
  source: keyof typeof VULN_SOURCE_LABEL;
  assetId: string;
}

const FIELD_LABEL: Record<string, string> = {
  status: "Statut",
  criticality: "Criticité",
  environment: "Environnement",
  team: "Équipe",
  ownerUserId: "Propriétaire",
  tags: "Étiquettes",
  sensitiveData: "Données sensibles",
  internetFacing: "Exposition",
  name: "Nom",
};

export default function AssetPage() {
  return (
    <Shell>
      <AssetView />
    </Shell>
  );
}

function show(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "—";
  if (typeof v === "boolean") return v ? "oui" : "non";
  return String(v);
}

function AssetView() {
  const confirm = useConfirm();
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const session = getSession();
  const canManage = ["owner", "admin", "security_manager", "devops"].includes(session?.role ?? "");
  const [asset, setAsset] = useState<AssetDetail | null>(null);
  const [vulns, setVulns] = useState<VulnRow[]>([]);
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [tags, setTags] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await api<{ asset: AssetDetail; vulnerabilities: VulnRow[] }>(`/api/v1/assets/${id}`);
      setAsset(r.asset);
      setVulns(r.vulnerabilities);
      setTags(r.asset.tags.join(" "));
    } catch (err) {
      setError(err instanceof ApiError && err.status === 404 ? "Actif introuvable." : "Impossible de charger l'actif.");
    }
  }, [id]);

  useEffect(() => {
    void load();
    api<{ members: MemberRow[] }>("/api/v1/organization/members")
      .then((r) => setMembers(r.members.filter((m) => m.active)))
      .catch(() => undefined);
  }, [load]);

  async function patch(body: Record<string, unknown>) {
    setMessage(null);
    try {
      await api(`/api/v1/assets/${id}`, { method: "PATCH", body: JSON.stringify(body) });
      setMessage("Enregistré — la priorité des vulnérabilités de cet actif a été recalculée.");
      await load();
    } catch (err) {
      setMessage(err instanceof ApiError && err.code === "validation_error" ? "Valeur refusée (étiquettes : lettres, chiffres, - _ . :)." : "Modification impossible.");
    }
  }

  async function remove() {
    if (!(await confirm({ message: "Supprimer cet actif déclaré et ses vulnérabilités associées ?", tone: "danger" }))) return;
    try {
      await api(`/api/v1/assets/${id}`, { method: "DELETE" });
      router.push("/assets");
    } catch {
      setMessage("Suppression impossible.");
    }
  }

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!asset) return null;
  const memberName = (uid: unknown) => members.find((m) => m.id === uid)?.name ?? show(uid);
  const attrs = Object.entries(asset.attributes ?? {}).filter(([, v]) => v !== null && !(Array.isArray(v) && !v.length));
  const manual = asset.externalKey.startsWith("manual:");

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ href: "/assets", label: "Actifs" }}
        title={asset.name}
        description={
          <>
            {ASSET_TYPE_LABEL[asset.type]}
            {asset.parent ? <> sur <Link href={`/assets/${asset.parent.id}`} className="hover:underline">{asset.parent.name}</Link></> : null}
            {" · "}vu pour la première fois le {formatDate(asset.firstSeenAt)}, dernière fois le {formatDate(asset.lastSeenAt)}
            {asset.status !== "active" ? ` · ${asset.status}` : ""}
          </>
        }
      />

      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <div className="space-y-6">
          <Card className="overflow-x-auto">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <h2 className="font-semibold">Vulnérabilités ouvertes</h2>
              <Link href={`/vulnerabilities`} className="text-xs text-primary hover:underline">Toutes les vulnérabilités</Link>
            </div>
            <table className="w-full text-sm">
              <tbody>
                {vulns.map((v) => (
                  <tr key={v.id} className="border-b border-border/60">
                    <td className="w-12 px-4 py-2 font-mono text-xs font-semibold">{v.priorityScore}</td>
                    <td className="px-4 py-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={v.severity} />
                        <Link href={`/vulnerabilities?id=${v.id}`} className="hover:underline">{v.title}</Link>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {VULN_SOURCE_LABEL[v.source]}
                        {v.assetId !== asset.id ? ` · ${asset.children.find((c) => c.id === v.assetId)?.name ?? "enfant"}` : ""}
                      </p>
                    </td>
                    <td className={`px-4 py-2 text-xs ${isOverdue(v.dueAt, v.status) ? "text-destructive" : "text-muted-foreground"}`}>{formatDate(v.dueAt)}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{VULN_STATUS_LABEL[v.status]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!vulns.length ? <p className="p-4 text-sm text-muted-foreground">Aucune vulnérabilité ouverte.</p> : null}
          </Card>

          {asset.children.length ? (
            <Card className="p-4">
              <h2 className="mb-2 font-semibold">Composants ({asset.children.length})</h2>
              <ul className="divide-y divide-border/60 text-sm">
                {asset.children.map((c) => (
                  <li key={c.id} className={`flex justify-between gap-3 py-1.5 ${c.status !== "active" ? "opacity-60" : ""}`}>
                    <Link href={`/assets/${c.id}`} className="hover:underline">{c.name}</Link>
                    <span className="text-xs text-muted-foreground">
                      {ASSET_TYPE_LABEL[c.type]} · {c.internetFacing === true ? "Internet" : c.internetFacing === false ? "interne" : "exposition inconnue"}
                      {c.status !== "active" ? ` · ${c.status}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}

          {asset.relationsFrom.length || asset.relationsTo.length ? (
            <Card className="p-4">
              <h2 className="mb-2 font-semibold">Relations</h2>
              <ul className="space-y-1 text-sm">
                {asset.relationsFrom.map((r) => (
                  <li key={r.id}>{r.kind === "backs_up" ? "Sauvegarde" : r.kind} → <Link href={`/assets/${r.to.id}`} className="hover:underline">{r.to.name}</Link></li>
                ))}
                {asset.relationsTo.map((r) => (
                  <li key={r.id}><Link href={`/assets/${r.from.id}`} className="hover:underline">{r.from.name}</Link> → {r.kind === "backs_up" ? "sauvegarde cet actif" : r.kind}</li>
                ))}
              </ul>
            </Card>
          ) : null}

          <Card className="p-4">
            <h2 className="mb-2 font-semibold">Historique</h2>
            {asset.changes.length ? (
              <ul className="space-y-1 text-sm">
                {asset.changes.map((c) => (
                  <li key={c.id} className="flex justify-between gap-3">
                    <span>
                      {FIELD_LABEL[c.field] ?? c.field} : {c.field === "ownerUserId" ? memberName(c.before) : show(c.before)} → {c.field === "ownerUserId" ? memberName(c.after) : show(c.after)}
                    </span>
                    <span className="shrink-0 text-xs text-muted-foreground">{c.source} · {formatDate(c.createdAt)}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">Aucun changement enregistré.</p>
            )}
          </Card>
        </div>

        <div className="space-y-6">
          <Card className="space-y-3 p-5">
            <h2 className="font-semibold">Contexte métier</h2>
            <Field label="Criticité">
              <select disabled={!canManage} value={asset.criticality} onChange={(e) => void patch({ criticality: Number(e.target.value) })} className={`${inputClass} w-full`}>
                {[1, 2, 3, 4, 5].map((c) => <option key={c} value={c}>{CRITICALITY_LABEL[c]}</option>)}
              </select>
            </Field>
            <Field label="Environnement">
              <select disabled={!canManage} value={asset.environment ?? ""} onChange={(e) => void patch({ environment: e.target.value || null })} className={`${inputClass} w-full`}>
                <option value="">—</option>
                <option value="production">production</option>
                <option value="staging">staging</option>
                <option value="development">development</option>
              </select>
            </Field>
            <Field label="Exposition">
              <select
                disabled={!canManage}
                value={asset.internetFacing == null ? "" : String(asset.internetFacing)}
                onChange={(e) => void patch({ internetFacing: e.target.value === "" ? null : e.target.value === "true" })}
                className={`${inputClass} w-full`}
              >
                <option value="">Inconnue</option>
                <option value="true">Exposé à Internet</option>
                <option value="false">Interne</option>
              </select>
            </Field>
            <Field label="Propriétaire">
              <select disabled={!canManage} value={asset.ownerUserId ?? ""} onChange={(e) => void patch({ ownerUserId: e.target.value || null })} className={`${inputClass} w-full`}>
                <option value="">—</option>
                {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
              </select>
            </Field>
            <Field label="Équipe">
              <input
                disabled={!canManage}
                defaultValue={asset.team ?? ""}
                maxLength={100}
                onBlur={(e) => {
                  const team = e.target.value.trim() || null;
                  if (team !== asset.team) void patch({ team });
                }}
                className={`${inputClass} w-full`}
              />
            </Field>
            <Field label="Étiquettes (séparées par des espaces)">
              <input
                disabled={!canManage}
                value={tags}
                onChange={(e) => setTags(e.target.value)}
                onBlur={() => {
                  const next = [...new Set(tags.split(/\s+/).map((t) => t.replace(/^#/, "")).filter(Boolean))];
                  if (next.join(" ") !== asset.tags.join(" ")) void patch({ tags: next });
                }}
                className={`${inputClass} w-full`}
              />
            </Field>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" disabled={!canManage} checked={asset.sensitiveData} onChange={(e) => void patch({ sensitiveData: e.target.checked })} />
              Manipule des données sensibles (personnelles, paiement, santé…)
            </label>
            {message ? <p className="text-xs text-muted-foreground">{message}</p> : null}
            {canManage && manual ? (
              <button onClick={() => void remove()} className="text-xs text-destructive hover:underline">Supprimer cet actif déclaré</button>
            ) : null}
          </Card>

          {attrs.length ? (
            <Card className="p-5">
              <h2 className="mb-2 font-semibold">Faits techniques</h2>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                {attrs.map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-muted-foreground">{k}</dt>
                    <dd className="break-words font-mono text-xs">{show(v)}</dd>
                  </div>
                ))}
              </dl>
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{label}</span>
      {children}
    </label>
  );
}
