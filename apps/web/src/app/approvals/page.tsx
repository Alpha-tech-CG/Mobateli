"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, PageHeader, btn, Notice, Th } from "@/components/ui";
import type { ApprovalRow } from "@/lib/types";

const STATUS_STYLE: Record<ApprovalRow["status"], string> = {
  pending: "bg-warning/15 text-warning",
  approved: "bg-success/15 text-success",
  denied: "bg-destructive/15 text-destructive",
  expired: "bg-muted text-muted-foreground",
};
const STATUS_LABEL: Record<ApprovalRow["status"], string> = {
  pending: "en attente",
  approved: "approuvée",
  denied: "refusée",
  expired: "expirée",
};

const KIND_LABEL: Record<string, string> = {
  deployment: "Déploiement",
  agent_action: "Action d'agent IA",
  incident_action: "Action de réponse à incident",
  active_scan: "Scan actif (DAST léger)",
  remediation_pr: "Pull request de correctif",
};

const EXECUTED: Record<string, string> = {
  member_disabled: "Membre désactivé.",
  api_key_revoked: "Clé d'API révoquée.",
  fix_pr_opened: "Pull request de correctif ouverte en brouillon sur GitHub.",
  github_permission_missing: "GitHub refuse : l'App CodeGate n'a pas la permission « Contents: write » sur ce dépôt. Ajoutez-la dans les réglages de l'App GitHub, puis refaites la demande.",
  branch_exists: "Une branche de correctif existe déjà sur le dépôt : rien n'a été modifié.",
  not_direct_dependency: "Aucun manifeste du dépôt ne déclare directement cette dépendance (elle est transitive) : correctif à faire à la main.",
  unsupported_range: "La plage de version de cette dépendance n'est pas modifiable automatiquement.",
  already_fixed: "Les manifestes déclarent déjà une version corrigée.",
  manifest_not_found: "Aucun manifeste de cet écosystème trouvé dans le dépôt.",
  version_from_parent: "La version vient d'un POM parent : corrigez-la dans le POM parent.",
  version_managed_elsewhere: "La version est gérée ailleurs (POM parent ou BOM importé) : corrigez-la à cet endroit.",
  hashes_pinned: "Les dépendances sont épinglées par empreinte (--hash) : régénérez le fichier avec votre outil de résolution.",
  major_version_change: "Le correctif est dans une autre version majeure (autre chemin de module Go) : migration à faire à la main.",
  replaced_module: "Le module est remplacé par une directive replace dans go.mod : correctif à faire à la main.",
  invalid_manifest: "Manifeste illisible : rien n'a été modifié.",
  outside_scan_window: "Approuvé, mais hors de la fenêtre de scan de la cible : relancez la demande dans la fenêtre.",
  scan_in_progress: "Approuvé, mais un scan est déjà en cours sur cette cible.",
  target_not_verified: "La propriété de la cible n'est plus vérifiée : scan non lancé.",
};

function executedText(code: string): string {
  if (code.startsWith("active_scan_started:")) return "Scan actif lancé : suivez-le dans Applications web.";
  return EXECUTED[code] ?? `Résultat : ${code}`;
}

export default function ApprovalsPage() {
  return (
    <Shell>
      <Approvals />
    </Shell>
  );
}

function Approvals() {
  const [rows, setRows] = useState<ApprovalRow[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api<{ approvals: ApprovalRow[] }>("/api/v1/approvals")
      .then((r) => setRows(r.approvals))
      .catch(() => setError("Impossible de charger les approbations."))
      .finally(() => setLoaded(true));
  }, []);
  useEffect(load, [load]);

  const [notice, setNotice] = useState<string | null>(null);

  async function decide(id: string, decision: "approve" | "deny") {
    const reason =
      decision === "deny" ? (prompt("Motif du refus (journal d'audit) :") ?? undefined) : undefined;
    if (decision === "deny" && reason === undefined) return;
    setError(null);
    try {
      const r = await api<{ status: string; executed?: string }>(`/api/v1/approvals/${id}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision, ...(reason ? { reason } : {}) }),
      });
      setNotice(r.executed ? executedText(r.executed) : null);
      load();
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 403
          ? "Seuls les rôles Owner, Admin et Security Manager (avec MFA) peuvent décider."
          : "Décision impossible (déjà traitée ou expirée).",
      );
      load();
    }
  }

  const pending = rows.filter((r) => r.status === "pending");
  const history = rows.filter((r) => r.status !== "pending");

  return (
    <div className="space-y-6">
      <PageHeader
        title="Approbations"
        description={<>Actions sensibles d&apos;agents IA et déploiements en attente d&apos;une décision humaine. Sans réponse sous 24 h, la demande expire et l&apos;action reste bloquée.</>}
      />

      {error ? <Notice tone="error">{error}</Notice> : null}
      {notice ? <Card className="p-4 text-sm">{notice}</Card> : null}

      <section className="space-y-3">
        <h2 className="text-sm font-semibold">En attente ({pending.length})</h2>
        {loaded && !pending.length ? (
          <Card className="p-4 text-sm text-muted-foreground">Rien à valider.</Card>
        ) : null}
        {pending.map((r) => (
          <Card key={r.id} className="p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-xs uppercase tracking-wide text-muted-foreground">
                  {KIND_LABEL[r.kind] ?? r.kind}
                </p>
                <p className="mt-1 font-medium">{r.title}</p>
                {r.detail.reason ? (
                  <p className="mt-1 text-sm text-muted-foreground">{r.detail.reason}</p>
                ) : null}
                <p className="mt-1 font-mono text-xs text-muted-foreground">
                  demandé le {new Date(r.createdAt).toLocaleString("fr-FR")} · expire le{" "}
                  {new Date(r.expiresAt).toLocaleString("fr-FR")}
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => decide(r.id, "approve")}
                  className={btn("primary")}
                >
                  Approuver
                </button>
                <button
                  type="button"
                  onClick={() => decide(r.id, "deny")}
                  className={btn("danger")}
                >
                  Refuser
                </button>
              </div>
            </div>
          </Card>
        ))}
      </section>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold">Historique</h2>
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <Th>Demande</Th>
                  <Th>Statut</Th>
                  <Th>Décision</Th>
                </tr>
              </thead>
              <tbody>
                {history.map((r) => (
                  <tr key={r.id} className="border-b border-border last:border-0">
                    <td className="px-4 py-2">{r.title}</td>
                    <td className="px-4 py-2">
                      <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[r.status]}`}>
                        {STATUS_LABEL[r.status]}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">
                      {r.decidedAt ? new Date(r.decidedAt).toLocaleString("fr-FR") : "—"}
                      {r.reason ? ` · ${r.reason}` : ""}
                    </td>
                  </tr>
                ))}
                {loaded && !history.length ? (
                  <tr>
                    <td colSpan={3} className="px-4 py-6 text-center text-muted-foreground">
                      Aucune décision pour le moment.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </Card>
      </section>
    </div>
  );
}
