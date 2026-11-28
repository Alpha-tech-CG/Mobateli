"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card } from "@/components/ui";
import type { ApiKeyRow } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

export default function ApiKeysPage() {
  return (
    <Shell>
      <ApiKeys />
    </Shell>
  );
}

function ApiKeys() {
  const session = getSession();
  const canManage = session?.role === "owner" || session?.role === "admin";
  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [form, setForm] = useState({ name: "", scope: "read" as "read" | "write", expiresInDays: "90" });
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    if (!canManage) return;
    api<{ apiKeys: ApiKeyRow[] }>("/api/v1/api-keys")
      .then((r) => setKeys(r.apiKeys))
      .catch((err) => setError(err instanceof ApiError && err.code === "mfa_enrollment_required" ? "Activez d'abord la MFA (Sécurité du compte)." : "Impossible de charger les clés."));
  }, [canManage]);
  useEffect(load, [load]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const r = await api<{ key: string }>("/api/v1/api-keys", {
        method: "POST",
        body: JSON.stringify({
          name: form.name.trim(),
          scope: form.scope,
          expiresInDays: form.expiresInDays === "never" ? null : Number(form.expiresInDays),
        }),
      });
      setCreated(r.key);
      setForm({ ...form, name: "" });
      load();
    } catch {
      setError("Création impossible.");
    }
  }

  async function revoke(id: string) {
    if (!confirm("Révoquer cette clé ? Les intégrations qui l'utilisent cesseront de fonctionner immédiatement.")) return;
    try {
      await api(`/api/v1/api-keys/${id}`, { method: "DELETE" });
      load();
    } catch {
      setError("Révocation impossible.");
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Clés d&apos;API</h1>
        <p className="text-sm text-muted-foreground">
          Pour vos exports et intégrations. Une clé <strong>lecture</strong> agit comme un Viewer ; une clé{" "}
          <strong>écriture</strong> comme un Security Manager (triage, actifs). Aucune clé ne peut gérer les membres, les
          connecteurs ou d&apos;autres clés. Envoyez-la dans l&apos;en-tête <code>Authorization: Bearer cgk_…</code>.
        </p>
      </header>

      {!canManage ? <Card className="p-4 text-sm text-muted-foreground">Réservé aux rôles Owner et Admin.</Card> : null}
      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}

      {created ? (
        <Card className="space-y-2 border-warning p-4">
          <p className="text-sm font-medium">Copiez cette clé maintenant : elle ne sera plus jamais affichée.</p>
          <code className="block break-all rounded bg-muted p-2 text-xs">{created}</code>
          <button onClick={() => setCreated(null)} className="text-xs text-muted-foreground hover:underline">J&apos;ai copié la clé</button>
        </Card>
      ) : null}

      {canManage ? (
        <Card className="p-5">
          <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
            <label className="block min-w-[220px] flex-1">
              <span className="mb-1 block text-xs font-medium text-muted-foreground">Nom</span>
              <input required maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="ex. Export BI" className={`${inputClass} w-full`} />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-muted-foreground">Droits</span>
              <select value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value as "read" | "write" })} className={inputClass}>
                <option value="read">Lecture</option>
                <option value="write">Écriture</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-muted-foreground">Expiration</span>
              <select value={form.expiresInDays} onChange={(e) => setForm({ ...form, expiresInDays: e.target.value })} className={inputClass}>
                <option value="30">30 jours</option>
                <option value="90">90 jours</option>
                <option value="365">1 an</option>
                <option value="never">Jamais (déconseillé)</option>
              </select>
            </label>
            <button className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90">Créer la clé</button>
          </form>
        </Card>
      ) : null}

      {canManage ? (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
              <tr>
                <th className="px-4 py-2">Nom</th>
                <th className="px-4 py-2">Clé</th>
                <th className="px-4 py-2">Droits</th>
                <th className="px-4 py-2">Expire</th>
                <th className="px-4 py-2">Dernier usage</th>
                <th className="px-4 py-2" />
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => {
                const expired = k.expiresAt && new Date(k.expiresAt).getTime() < Date.now();
                return (
                  <tr key={k.id} className={`border-b border-border/60 ${k.revokedAt || expired ? "opacity-60" : ""}`}>
                    <td className="px-4 py-2 font-medium">{k.name}</td>
                    <td className="px-4 py-2 font-mono text-xs">{k.prefix}…</td>
                    <td className="px-4 py-2">{k.scope === "read" ? "Lecture" : "Écriture"}</td>
                    <td className="px-4 py-2 text-muted-foreground">{k.expiresAt ? formatDate(k.expiresAt) : "jamais"}</td>
                    <td className="px-4 py-2 text-muted-foreground">{formatDate(k.lastUsedAt)}</td>
                    <td className="px-4 py-2 text-right">
                      {k.revokedAt ? (
                        <span className="text-xs text-muted-foreground">révoquée le {formatDate(k.revokedAt)}</span>
                      ) : expired ? (
                        <span className="text-xs text-muted-foreground">expirée</span>
                      ) : (
                        <button onClick={() => void revoke(k.id)} className="text-xs text-destructive hover:underline">Révoquer</button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!keys.length ? <p className="p-6 text-center text-sm text-muted-foreground">Aucune clé.</p> : null}
        </Card>
      ) : null}
    </div>
  );
}
