"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError, apiDownload, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, KpiCard, SeverityBadge } from "@/components/ui";
import type { MemberRow, Severity, SlaPolicy, Vulnerability, VulnStatus, VulnSummary } from "@/lib/types";
import { formatDate, isOverdue, VULN_SOURCE_LABEL, VULN_STATUS_LABEL } from "@/lib/hub-labels";

const ERRORS: Record<string, string> = {
  forbidden: "Votre rôle ne permet pas cette action.",
  reason_required: "Indiquez une justification (5 caractères minimum).",
  category_required: "Choisissez pourquoi l'alerte est fausse.",
  expiry_required: "Fixez une échéance (dans le futur, un an au plus) pour un risque accepté sur du code.",
  assignee_not_member: "Cette personne n'est pas membre active de l'organisation.",
  linear_not_connected: "Connectez Linear dans Intégrations.",
  jira_not_connected: "Connectez Jira dans Intégrations.",
  github_repository_required: "GitHub Issues n'est disponible que pour un dépôt GitHub connecté à l'App.",
  ticket_exists: "Un ticket existe déjà pour cette vulnérabilité.",
  tracker_unavailable: "L'outil de tickets n'a pas répondu (vérifiez la connexion et, pour GitHub, la permission « Issues »).",
  mfa_enrollment_required: "Activez d'abord la MFA (Sécurité du compte).",
};
const errorText = (err: unknown) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible.") : "Action impossible.";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const FP_CATEGORIES: { value: string; label: string }[] = [
  { value: "wrong_context", label: "Contexte mal compris" },
  { value: "wrong_rule", label: "Règle inadaptée" },
  { value: "wrong_framework", label: "Framework non reconnu" },
  { value: "wrong_file", label: "Mauvais fichier" },
  { value: "wrong_line", label: "Mauvaise ligne" },
  { value: "duplicate", label: "Doublon" },
  { value: "too_vague", label: "Trop vague" },
];

interface Filters {
  status: string;
  severity: string;
  source: string;
  assigneeId: string;
  overdue: boolean;
  q: string;
}

export default function VulnerabilitiesPage() {
  return (
    <Shell>
      <Hub />
    </Shell>
  );
}

function Hub() {
  const session = getSession();
  const canTriage = ["owner", "admin", "security_manager"].includes(session?.role ?? "");
  const canWork = canTriage || session?.role === "developer" || session?.role === "devops";
  const canEditSla = session?.role === "owner" || session?.role === "admin";

  const [filters, setFilters] = useState<Filters>({ status: "active", severity: "", source: "", assigneeId: "", overdue: false, q: "" });
  const [summary, setSummary] = useState<VulnSummary | null>(null);
  const [rows, setRows] = useState<Vulnerability[]>([]);
  const [total, setTotal] = useState(0);
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [selected, setSelected] = useState<Vulnerability | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  // Deep links from tickets and Slack: ?id=… and ?overdue=true.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("overdue") === "true") setFilters((f) => ({ ...f, overdue: true }));
    const id = params.get("id");
    if (id) {
      api<{ vulnerability: Vulnerability }>(`/api/v1/vulnerabilities/${id}`)
        .then((r) => setSelected(r.vulnerability))
        .catch(() => undefined);
    }
    api<{ members: MemberRow[] }>("/api/v1/organization/members")
      .then((r) => setMembers(r.members.filter((m) => m.active)))
      .catch(() => undefined);
  }, []);

  const query = useMemo(() => {
    const p = new URLSearchParams({ status: filters.status, limit: "200" });
    if (filters.severity) p.set("severity", filters.severity);
    if (filters.source) p.set("source", filters.source);
    if (filters.assigneeId) p.set("assigneeId", filters.assigneeId);
    if (filters.overdue) p.set("overdue", "true");
    if (filters.q) p.set("q", filters.q);
    return p.toString();
  }, [filters]);

  const load = useCallback(async () => {
    try {
      const [s, list] = await Promise.all([
        api<VulnSummary>("/api/v1/vulnerabilities/summary"),
        api<{ total: number; vulnerabilities: Vulnerability[] }>(`/api/v1/vulnerabilities?${query}`),
      ]);
      setSummary(s);
      setRows(list.vulnerabilities);
      setTotal(list.total);
      setError(null);
    } catch {
      setError("Impossible de charger les vulnérabilités.");
    } finally {
      setLoaded(true);
    }
  }, [query]);

  useEffect(() => {
    void load();
  }, [load]);

  const memberName = (id: string | null) => (id ? (members.find((m) => m.id === id)?.name ?? "—") : "Non assigné");

  function onChanged(v: Vulnerability) {
    setSelected(v);
    void load();
  }

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Vulnérabilités</h1>
        <p className="text-sm text-muted-foreground">
          Tous les constats de CodeGate — pull requests, analyses de dépôts, serveurs et sauvegardes — regroupés,
          sans doublon, et triés par priorité réelle : sévérité, exploitation connue (EPSS, CISA KEV), exposition à
          Internet et importance de l&apos;actif.
        </p>
      </header>

      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}

      {summary ? (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <KpiCard label="Score global" value={`${summary.score}/100`} hint="100 = aucune vulnérabilité ouverte" />
          <KpiCard label="Ouvertes" value={summary.open} hint={`${summary.bySeverity.critical} critiques · ${summary.bySeverity.high} hautes`} />
          <KpiCard label="Hors délai" value={summary.overdue} hint="échéance SLA dépassée" />
          <KpiCard label="Respect des SLA" value={summary.slaCompliance == null ? "—" : `${summary.slaCompliance} %`} hint="corrigées à temps, 90 j" />
          <KpiCard label="Délai moyen critique" value={summary.mttrCriticalDays == null ? "—" : `${summary.mttrCriticalDays} j`} hint="détection → correction" />
          <KpiCard label="Actifs critiques exposés" value={summary.exposedCriticalAssets} hint={`${summary.assets} actifs suivis`} />
        </div>
      ) : null}

      <Card className="flex flex-wrap items-end gap-3 p-4">
        <Select label="Statut" value={filters.status} onChange={(status) => setFilters({ ...filters, status })}>
          <option value="active">À traiter</option>
          <option value="all">Tous</option>
          {(Object.keys(VULN_STATUS_LABEL) as VulnStatus[]).map((s) => (
            <option key={s} value={s}>{VULN_STATUS_LABEL[s]}</option>
          ))}
        </Select>
        <Select label="Sévérité" value={filters.severity} onChange={(severity) => setFilters({ ...filters, severity })}>
          <option value="">Toutes</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <Select label="Origine" value={filters.source} onChange={(source) => setFilters({ ...filters, source })}>
          <option value="">Toutes</option>
          {Object.entries(VULN_SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </Select>
        <Select label="Responsable" value={filters.assigneeId} onChange={(assigneeId) => setFilters({ ...filters, assigneeId })}>
          <option value="">Tous</option>
          <option value="me">Moi</option>
          <option value="none">Non assigné</option>
          {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
        </Select>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input type="checkbox" checked={filters.overdue} onChange={(e) => setFilters({ ...filters, overdue: e.target.checked })} />
          Hors délai
        </label>
        <div className="flex gap-2 pb-0.5">
          <button
            onClick={() => void apiDownload(`/api/v1/vulnerabilities/export?${query}&format=xlsx`, null, "codegate-vulnerabilites.xlsx").catch(() => setError("Export impossible."))}
            className="rounded-md border border-border px-3 py-2 text-xs font-medium hover:bg-muted"
          >
            Excel
          </button>
          <button
            onClick={() => void apiDownload(`/api/v1/vulnerabilities/export?${query}&format=csv`, null, "codegate-vulnerabilites.csv").catch(() => setError("Export impossible."))}
            className="rounded-md border border-border px-3 py-2 text-xs font-medium hover:bg-muted"
          >
            CSV
          </button>
        </div>
        <label className="block min-w-[200px] flex-1">
          <span className="mb-1 block text-xs font-medium text-muted-foreground">Recherche</span>
          <input
            className={`${inputClass} w-full`}
            placeholder="Titre…"
            defaultValue={filters.q}
            onKeyDown={(e) => {
              if (e.key === "Enter") setFilters({ ...filters, q: (e.target as HTMLInputElement).value.trim() });
            }}
          />
        </label>
      </Card>

      <div className="grid gap-6 xl:grid-cols-[1fr_420px]">
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
              <tr>
                <th className="px-4 py-2">Priorité</th>
                <th className="px-4 py-2">Vulnérabilité</th>
                <th className="px-4 py-2">Actif</th>
                <th className="px-4 py-2">Responsable</th>
                <th className="px-4 py-2">Échéance</th>
                <th className="px-4 py-2">Statut</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((v) => (
                <tr
                  key={v.id}
                  onClick={() => setSelected(v)}
                  className={`cursor-pointer border-b border-border/60 hover:bg-muted/40 ${selected?.id === v.id ? "bg-muted/60" : ""}`}
                >
                  <td className="px-4 py-2">
                    <PriorityPill score={v.priorityScore} />
                  </td>
                  <td className="px-4 py-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={v.severity} />
                      {v.inKev ? <span className="rounded bg-destructive/15 px-1.5 text-[10px] font-semibold text-destructive">KEV</span> : null}
                      <span className="font-medium">{v.title}</span>
                    </div>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      {VULN_SOURCE_LABEL[v.source]}{v.location ? ` · ${v.location}` : ""}
                    </p>
                  </td>
                  <td className="px-4 py-2">
                    <Link href={`/assets/${v.asset.id}`} onClick={(e) => e.stopPropagation()} className="hover:underline">
                      {v.asset.name}
                    </Link>
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">{memberName(v.assigneeId)}</td>
                  <td className={`px-4 py-2 ${isOverdue(v.dueAt, v.status) ? "font-medium text-destructive" : "text-muted-foreground"}`}>
                    {formatDate(v.dueAt)}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">{VULN_STATUS_LABEL[v.status]}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {loaded && !rows.length ? (
            <p className="p-6 text-center text-sm text-muted-foreground">Aucune vulnérabilité pour ces filtres.</p>
          ) : null}
          {total > rows.length ? (
            <p className="p-3 text-center text-xs text-muted-foreground">{rows.length} affichées sur {total} — affinez les filtres.</p>
          ) : null}
        </Card>

        <div className="space-y-6">
          {selected ? (
            <Detail
              key={selected.id}
              v={selected}
              members={members}
              canTriage={canTriage}
              canWork={canWork}
              onChanged={onChanged}
              onClose={() => setSelected(null)}
            />
          ) : (
            <Card className="p-5 text-sm text-muted-foreground">Sélectionnez une vulnérabilité pour voir le détail de sa priorité et la traiter.</Card>
          )}
          {canEditSla ? <SlaEditor onSaved={load} /> : null}
        </div>
      </div>
    </div>
  );
}

function Select({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className={inputClass}>
        {children}
      </select>
    </label>
  );
}

function PriorityPill({ score }: { score: number }) {
  const tone = score >= 80 ? "bg-destructive text-white" : score >= 60 ? "bg-accent/80 text-white" : score >= 35 ? "bg-warning/25 text-warning" : "bg-muted text-muted-foreground";
  return <span className={`inline-flex w-10 justify-center rounded-md py-0.5 font-mono text-xs font-semibold ${tone}`}>{score}</span>;
}

function Detail({
  v,
  members,
  canTriage,
  canWork,
  onChanged,
  onClose,
}: {
  v: Vulnerability;
  members: MemberRow[];
  canTriage: boolean;
  canWork: boolean;
  onChanged: (v: Vulnerability) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const [category, setCategory] = useState("wrong_context");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function patch(body: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ vulnerability: Vulnerability }>(`/api/v1/vulnerabilities/${v.id}`, { method: "PATCH", body: JSON.stringify(body) });
      setReason("");
      onChanged(r.vulnerability);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function ticket(provider: "linear" | "jira" | "github") {
    setBusy(true);
    setError(null);
    try {
      await api(`/api/v1/vulnerabilities/${v.id}/ticket`, { method: "POST", body: JSON.stringify({ provider }) });
      const r = await api<{ vulnerability: Vulnerability }>(`/api/v1/vulnerabilities/${v.id}`);
      onChanged(r.vulnerability);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  const active = v.status === "open" || v.status === "in_progress";
  const onCode = v.source === "pr" || v.source === "repo_scan";
  const expiresAt = until ? new Date(`${until}T23:59:59`).toISOString() : undefined;

  return (
    <Card className="space-y-4 p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <SeverityBadge severity={v.severity} />
            <span className="text-xs text-muted-foreground">{VULN_SOURCE_LABEL[v.source]}</span>
          </div>
          <h2 className="mt-1 font-semibold">{v.title}</h2>
          <p className="text-xs text-muted-foreground">
            <Link href={`/assets/${v.asset.id}`} className="hover:underline">{v.asset.name}</Link>
            {v.location ? ` · ${v.location}` : ""}
          </p>
        </div>
        <button onClick={onClose} className="text-xs text-muted-foreground hover:text-foreground" aria-label="Fermer">✕</button>
      </div>

      <div>
        <p className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Priorité {v.priorityScore}/100</p>
        <ul className="space-y-0.5 text-sm">
          {v.priorityDetail.map((f) => (
            <li key={f.factor} className="flex justify-between gap-3">
              <span>{f.label}</span>
              <span className={`font-mono ${f.points < 0 ? "text-success" : ""}`}>{f.points > 0 ? `+${f.points}` : f.points}</span>
            </li>
          ))}
        </ul>
      </div>

      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        {v.evidence ? (<><dt className="text-muted-foreground">Constat</dt><dd className="break-words">{v.evidence}</dd></>) : null}
        {v.cveIds.length ? (<><dt className="text-muted-foreground">CVE</dt><dd>{v.cveIds.join(", ")}{v.epss ? ` · EPSS ${(Number(v.epss) * 100).toFixed(1)} %` : ""}</dd></>) : null}
        {v.cwe || v.owaspRef ? (<><dt className="text-muted-foreground">Référence</dt><dd>{[v.cwe, v.owaspRef ? `OWASP ${v.owaspRef}` : null].filter(Boolean).join(" · ")}</dd></>) : null}
        <dt className="text-muted-foreground">Détectée</dt><dd>{formatDate(v.firstSeenAt)} · revue {formatDate(v.lastSeenAt)}</dd>
        <dt className="text-muted-foreground">Échéance</dt>
        <dd className={isOverdue(v.dueAt, v.status) ? "font-medium text-destructive" : ""}>{formatDate(v.dueAt)}</dd>
        <dt className="text-muted-foreground">Statut</dt>
        <dd>{VULN_STATUS_LABEL[v.status]}{v.statusReason ? ` — ${v.statusReason}` : ""}</dd>
        {v.fixPrUrl ? (<><dt className="text-muted-foreground">Correctif</dt><dd><a href={v.fixPrUrl} target="_blank" rel="noreferrer noopener" className="text-primary hover:underline">pull request (brouillon)</a></dd></>) : null}
        {v.ticketUrl ? (<><dt className="text-muted-foreground">Ticket</dt><dd><a href={v.ticketUrl} target="_blank" rel="noreferrer noopener" className="text-primary hover:underline">{v.ticketProvider}</a></dd></>) : null}
      </dl>

      {v.remediation ? (
        <div className="rounded-md bg-muted/50 p-3 text-sm">
          <p className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">À faire</p>
          {v.remediation}
        </div>
      ) : null}

      {error ? <p className="text-sm text-destructive">{error}</p> : null}

      {canWork ? (
        <div className="space-y-3 border-t border-border pt-4">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-muted-foreground">Responsable</span>
            <select
              disabled={busy}
              value={v.assigneeId ?? ""}
              onChange={(e) => void patch({ assigneeId: e.target.value || null })}
              className={`${inputClass} w-full`}
            >
              <option value="">Non assigné</option>
              {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
            </select>
          </label>

          <div className="flex flex-wrap gap-2">
            {v.status === "open" ? <Action disabled={busy} onClick={() => void patch({ status: "in_progress" })}>Prendre en charge</Action> : null}
            {active ? <Action disabled={busy} onClick={() => void patch({ status: "fixed" })}>Marquer corrigé</Action> : null}
            {!active ? <Action disabled={busy || (!canTriage && v.status !== "fixed")} onClick={() => void patch({ status: "open" })}>Rouvrir</Action> : null}
          </div>

          {canTriage && active ? (
            <div className="space-y-2">
              <input
                className={`${inputClass} w-full`}
                placeholder="Justification (obligatoire pour accepter ou écarter)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
              <div className="grid grid-cols-2 gap-2">
                <label className="block">
                  <span className="mb-1 block text-xs text-muted-foreground">Accepté jusqu&apos;au{onCode ? "" : " (facultatif)"}</span>
                  <input type="date" value={until} onChange={(e) => setUntil(e.target.value)} className={`${inputClass} w-full`} />
                </label>
                {onCode ? (
                  <label className="block">
                    <span className="mb-1 block text-xs text-muted-foreground">Pourquoi c&apos;est faux</span>
                    <select value={category} onChange={(e) => setCategory(e.target.value)} className={`${inputClass} w-full`}>
                      {FP_CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                    </select>
                  </label>
                ) : null}
              </div>
              <div className="flex flex-wrap gap-2">
                <Action
                  disabled={busy || reason.trim().length < 5 || (onCode && !until)}
                  onClick={() => void patch({ status: "accepted", reason: reason.trim(), ...(expiresAt ? { expiresAt } : {}) })}
                >
                  Accepter le risque
                </Action>
                <Action
                  disabled={busy || reason.trim().length < 5}
                  onClick={() => void patch({ status: "false_positive", reason: reason.trim(), ...(onCode ? { category } : {}) })}
                >
                  Faux positif
                </Action>
              </div>
              <p className="text-xs text-muted-foreground">
                Sur du code, le verdict vaut pour cette alerte dans tout le dépôt et expire (90 jours pour un faux positif) ;
                un risque accepté sur un serveur est reflété dans son score.
              </p>
            </div>
          ) : null}

          {active && !v.fixPrUrl && v.ruleId === "DEPENDENCY_VULNERABLE" ? <FixPr id={v.id} /> : null}

          {active && !v.ticketUrl ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground">Créer un ticket :</span>
              <Action disabled={busy} onClick={() => void ticket("linear")}>Linear</Action>
              <Action disabled={busy} onClick={() => void ticket("jira")}>Jira</Action>
              {v.asset.type === "repository" ? <Action disabled={busy} onClick={() => void ticket("github")}>GitHub Issues</Action> : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

const FIX_REASONS: Record<string, string> = {
  ecosystem_not_supported: "PR automatique disponible pour les dépendances npm uniquement.",
  no_fixed_version: "Aucune version corrigée connue pour toutes les vulnérabilités de ce paquet.",
  github_repository_required: "Le dépôt doit être un dépôt GitHub relié à l'App CodeGate.",
  fix_pr_exists: "Une PR de correctif existe déjà.",
  not_active: "Vulnérabilité déjà traitée.",
};

/** Remediation PR for a vulnerable npm dependency: planned here, opened after approval. */
function FixPr({ id }: { id: string }) {
  const [plan, setPlan] = useState<{ available: boolean; reason?: string; plan?: { repository: string; package: string; from: string; to: string } } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  useEffect(() => {
    api<typeof plan>(`/api/v1/vulnerabilities/${id}/fix-pr`).then(setPlan).catch(() => setPlan(null));
  }, [id]);
  if (!plan) return null;
  if (!plan.available || !plan.plan) {
    return <p className="text-xs text-muted-foreground">PR de correctif : {FIX_REASONS[plan.reason ?? ""] ?? "indisponible."}</p>;
  }
  const p = plan.plan;
  async function request() {
    try {
      await api(`/api/v1/vulnerabilities/${id}/fix-pr`, { method: "POST" });
      setMessage("Demande envoyée : la PR (brouillon) sera ouverte dès qu'un Owner, Admin ou Security Manager l'approuve (page Approbations).");
    } catch (err) {
      setMessage(err instanceof ApiError ? (FIX_REASONS[err.code] ?? "Demande impossible.") : "Demande impossible.");
    }
  }
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        <Action disabled={!!message} onClick={() => void request()}>
          Proposer une PR de correctif ({p.package} {p.from} → {p.to})
        </Action>
      </div>
      <p className="text-xs text-muted-foreground">
        {message ?? `Après approbation, CodeGate ouvre sur ${p.repository} une PR en brouillon qui modifie le package.json racine ; le fichier de verrouillage reste à régénérer par l'équipe.`}
      </p>
    </div>
  );
}

function Action({ children, onClick, disabled }: { children: React.ReactNode; onClick: () => void; disabled?: boolean }) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className="rounded-md border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50"
    >
      {children}
    </button>
  );
}

function SlaEditor({ onSaved }: { onSaved: () => void }) {
  const [policy, setPolicy] = useState<SlaPolicy | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    api<{ policy: SlaPolicy }>("/api/v1/sla-policy").then((r) => setPolicy(r.policy)).catch(() => undefined);
  }, []);
  if (!policy) return null;

  const fields: { key: keyof SlaPolicy; label: string }[] = [
    { key: "criticalDays", label: "Critique" },
    { key: "highDays", label: "Haute" },
    { key: "mediumDays", label: "Moyenne" },
    { key: "lowDays", label: "Basse" },
  ];

  async function save() {
    setMessage(null);
    try {
      const r = await api<{ recomputed: number }>("/api/v1/sla-policy", { method: "PUT", body: JSON.stringify(policy) });
      setMessage(`Enregistré — ${r.recomputed} échéance(s) recalculée(s).`);
      onSaved();
    } catch (err) {
      setMessage(errorText(err));
    }
  }

  return (
    <Card className="space-y-3 p-5">
      <div>
        <h2 className="font-semibold">Délais de correction (SLA)</h2>
        <p className="text-xs text-muted-foreground">
          En jours, depuis la détection. Un changement recalcule toutes les échéances ouvertes, y compris celles fixées à la main.
          Une alerte Slack part le jour du dépassement.
        </p>
      </div>
      <div className="grid grid-cols-4 gap-2">
        {fields.map((f) => (
          <label key={f.key} className="block">
            <span className="mb-1 block text-xs text-muted-foreground">{f.label}</span>
            <input
              type="number"
              min={1}
              max={730}
              value={policy[f.key]}
              onChange={(e) => setPolicy({ ...policy, [f.key]: Number(e.target.value) })}
              className={`${inputClass} w-full`}
            />
          </label>
        ))}
      </div>
      <button onClick={() => void save()} className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90">
        Enregistrer
      </button>
      {message ? <p className="text-xs text-muted-foreground">{message}</p> : null}
    </Card>
  );
}
