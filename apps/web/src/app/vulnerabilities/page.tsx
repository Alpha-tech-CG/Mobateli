"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Download, Search, X } from "lucide-react";
import { api, ApiError, apiDownload, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, KpiCard, SeverityBadge, SEVERITY_LABEL, PageHeader, btn, Notice, Th, EmptyState } from "@/components/ui";
import type { MemberRow, Severity, SlaPolicy, Vulnerability, VulnAssurance, VulnStatus, VulnSummary } from "@/lib/types";
import { ASSURANCE_HINT, ASSURANCE_LABEL, CONFIDENCE_FACTOR_LABEL, ENVIRONMENT_LABEL, formatDate, isOverdue, VULN_SOURCE_LABEL, VULN_STATUS_LABEL } from "@/lib/hub-labels";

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
  not_replayable: "Seules les vulnérabilités d'applications web peuvent être rejouées ici ; les autres sont revérifiées par leur prochaine analyse.",
  zap_not_replayable: "Une alerte ZAP se revérifie en important un nouveau rapport ZAP.",
  replay_cooldown: "Cette vulnérabilité vient d'être rejouée : réessayez dans quelques minutes.",
  target_gone: "La cible web de cette vulnérabilité n'existe plus.",
  target_not_verified: "La cible web n'est plus vérifiée : revalidez sa propriété avant de la rejouer.",
  outside_scan_window: "Hors de la plage horaire autorisée pour cette cible.",
  approval_required: "Une sonde active sur une cible de production passe par l'approbation d'un scan actif.",
  openapi_missing: "La cible n'a plus de document OpenAPI configuré.",
  request_budget_reached: "Le budget de requêtes du rejeu est épuisé.",
  replay_error: "La cible n'a pas répondu au rejeu.",
};
const errorText = (err: unknown) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible.") : "Action impossible.";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-destructive",
  high: "bg-accent",
  medium: "bg-warning",
  low: "bg-secondary",
  info: "bg-muted-foreground/40",
};
const STATUS_STYLE: Record<VulnStatus, string> = {
  open: "bg-destructive/10 text-destructive",
  in_progress: "bg-secondary/15 text-secondary",
  fixed: "bg-success/15 text-success",
  accepted: "bg-warning/15 text-warning",
  false_positive: "bg-muted text-muted-foreground",
  mitigated: "bg-secondary/15 text-secondary",
};
const ASSURANCE_STYLE: Record<VulnAssurance, string> = {
  verified: "border-success/40 text-success",
  likely: "border-warning/40 text-warning",
  uncertain: "border-border text-muted-foreground",
  information: "border-border text-muted-foreground",
};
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
  /** Proof level, or "to_confirm" (high/critical not verified). */
  assurance: string;
  environment: string;
  q: string;
}
const DEFAULT_FILTERS: Filters = { status: "active", severity: "", source: "", assigneeId: "", overdue: false, assurance: "", environment: "", q: "" };

/** Quick views shown as tabs above the list. */
const VIEWS: { key: string; label: string; status: string; overdue: boolean; assurance?: string }[] = [
  { key: "active", label: "À traiter", status: "active", overdue: false },
  { key: "to_confirm", label: "À confirmer", status: "active", overdue: false, assurance: "to_confirm" },
  { key: "overdue", label: "Hors délai", status: "active", overdue: true },
  { key: "fixed", label: "Corrigées", status: "fixed", overdue: false },
  { key: "accepted", label: "Risques acceptés", status: "accepted", overdue: false },
  { key: "mitigated", label: "Atténuées", status: "mitigated", overdue: false },
  { key: "false_positive", label: "Faux positifs", status: "false_positive", overdue: false },
  { key: "all", label: "Toutes", status: "all", overdue: false },
];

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

  const [filters, setFilters] = useState<Filters>(DEFAULT_FILTERS);
  const [search, setSearch] = useState("");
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
    // From the overview's severity bars.
    const severity = params.get("severity");
    if (severity && (SEVERITIES as string[]).includes(severity)) setFilters((f) => ({ ...f, severity }));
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
    if (filters.assurance) p.set("assurance", filters.assurance);
    if (filters.environment) p.set("environment", filters.environment);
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

  // Search as you type, after a short pause.
  useEffect(() => {
    const t = setTimeout(() => setFilters((f) => (f.q === search.trim() ? f : { ...f, q: search.trim() })), 300);
    return () => clearTimeout(t);
  }, [search]);

  const memberName = (id: string | null) => (id ? (members.find((m) => m.id === id)?.name ?? "—") : "Non assigné");
  const toConfirmView = filters.assurance === "to_confirm" ? "to_confirm" : "";
  const view = VIEWS.find((v) => v.status === filters.status && v.overdue === filters.overdue && (v.assurance ?? "") === toConfirmView)?.key ?? "";
  const refined = Boolean(filters.severity || filters.source || filters.assigneeId || filters.q || filters.environment || (filters.assurance && !toConfirmView));
  // With the detail column open, the list is narrower: secondary columns appear later.
  const assetCol = selected ? "hidden 2xl:table-cell" : "hidden lg:table-cell";
  const ownerCol = selected ? "hidden" : "hidden xl:table-cell";

  function onChanged(v: Vulnerability) {
    setSelected(v);
    void load();
  }

  function exportList(format: "xlsx" | "csv") {
    void apiDownload(`/api/v1/vulnerabilities/export?${query}&format=${format}`, null, `codegate-vulnerabilites.${format}`).catch(() =>
      setError("Export impossible."),
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vulnérabilités"
        description="Tous les constats de CodeGate (pull requests, dépôts, serveurs, sauvegardes, applications web, cloud), dédoublonnés et classés par priorité réelle : sévérité, exploitation connue (EPSS, CISA KEV), exposition à Internet et importance de l'actif."
        actions={
          <>
            <button onClick={() => exportList("xlsx")} className={btn("secondary", "sm")}>
              <Download className="size-3.5" aria-hidden /> Excel
            </button>
            <button onClick={() => exportList("csv")} className={btn("secondary", "sm")}>
              <Download className="size-3.5" aria-hidden /> CSV
            </button>
          </>
        }
      />

      {error ? <Notice tone="error">{error}</Notice> : null}

      {summary ? (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <div className="grid grid-cols-2 gap-3">
            <KpiCard label="Score global" value={`${summary.score}/100`} hint="100 = aucune vulnérabilité ouverte" />
            <KpiCard
              label="Hors délai"
              value={<span className={summary.overdue ? "text-destructive" : ""}>{summary.overdue}</span>}
              hint="échéance de correction dépassée"
            />
            <KpiCard
              label="Respect des délais"
              value={summary.slaCompliance == null ? "—" : `${summary.slaCompliance} %`}
              hint="corrigées à temps, sur 90 jours"
            />
            <KpiCard
              label="Correction d'une critique"
              value={summary.mttrCriticalDays == null ? "—" : `${summary.mttrCriticalDays} j`}
              hint="délai moyen, détection → correction"
            />
          </div>
          <SeverityBreakdown
            summary={summary}
            active={filters.severity}
            onPick={(severity) => setFilters({ ...filters, severity: filters.severity === severity ? "" : severity })}
          />
        </div>
      ) : null}

      <div className="space-y-3">
        <div className="flex gap-1 overflow-x-auto overflow-y-hidden border-b border-border" role="tablist" aria-label="Vues">
          {VIEWS.map((v) => (
            <button
              key={v.key}
              role="tab"
              aria-selected={view === v.key}
              onClick={() =>
                setFilters({
                  ...filters,
                  status: v.status,
                  overdue: v.overdue,
                  // Leaving the "to confirm" view drops its filter; a chosen proof level stays.
                  assurance: v.assurance ?? (toConfirmView ? "" : filters.assurance),
                })
              }
              className={`-mb-px shrink-0 border-b-2 px-3 py-2 text-sm transition-colors ${
                view === v.key
                  ? "border-primary font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              }`}
            >
              {v.label}
              {v.key === "to_confirm" && summary?.toConfirm ? (
                <span className="ml-1.5 rounded-full bg-warning/15 px-1.5 text-xs font-semibold text-warning">{summary.toConfirm}</span>
              ) : null}
              {v.key === "overdue" && summary?.overdue ? (
                <span className="ml-1.5 rounded-full bg-destructive/15 px-1.5 text-xs font-semibold text-destructive">{summary.overdue}</span>
              ) : null}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="relative min-w-[220px] flex-1">
            <span className="sr-only">Rechercher</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
            <input
              className={`${inputClass} w-full pl-9`}
              placeholder="Rechercher une vulnérabilité…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </label>
          <Select label="Sévérité" value={filters.severity} onChange={(severity) => setFilters({ ...filters, severity })}>
            <option value="">Toutes sévérités</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
          </Select>
          <Select label="Origine" value={filters.source} onChange={(source) => setFilters({ ...filters, source })}>
            <option value="">Toutes origines</option>
            {Object.entries(VULN_SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          <Select label="Environnement" value={filters.environment} onChange={(environment) => setFilters({ ...filters, environment })}>
            <option value="">Tous environnements</option>
            {(Object.keys(ENVIRONMENT_LABEL) as (keyof typeof ENVIRONMENT_LABEL)[]).map((e) => (
              <option key={e} value={e}>
                {ENVIRONMENT_LABEL[e]}
                {summary?.byEnvironment ? ` (${summary.byEnvironment[e]})` : ""}
              </option>
            ))}
          </Select>
          {!toConfirmView ? (
            <Select label="Preuve" value={filters.assurance} onChange={(assurance) => setFilters({ ...filters, assurance })}>
              <option value="">Toutes preuves</option>
              {(Object.keys(ASSURANCE_LABEL) as VulnAssurance[]).map((a) => <option key={a} value={a}>{ASSURANCE_LABEL[a]}</option>)}
            </Select>
          ) : null}
          <Select label="Responsable" value={filters.assigneeId} onChange={(assigneeId) => setFilters({ ...filters, assigneeId })}>
            <option value="">Tous responsables</option>
            <option value="me">Moi</option>
            <option value="none">Non assigné</option>
            {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </Select>
          {refined ? (
            <button
              onClick={() => {
                setSearch("");
                setFilters({ ...filters, severity: "", source: "", assigneeId: "", q: "", environment: "", assurance: toConfirmView });
              }}
              className={btn("ghost", "sm")}
            >
              <X className="size-3.5" aria-hidden /> Effacer les filtres
            </button>
          ) : null}
        </div>
      </div>

      <div className={`grid items-start gap-6 ${selected ? "xl:grid-cols-[minmax(0,1fr)_400px]" : ""}`}>
        <Card className="overflow-hidden">
          <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2.5 text-xs text-muted-foreground">
            <span>
              <span className="font-semibold text-foreground">{total}</span> vulnérabilité{total > 1 ? "s" : ""}
              {total > rows.length ? ` · ${rows.length} affichées, affinez les filtres` : ""}
            </span>
            <span className="hidden sm:inline">Classées par priorité · cliquez une ligne pour la traiter</span>
          </div>
          {loaded && !error && !rows.length ? (
            <div className="p-6">
              <EmptyState
                title={view === "active" && !refined ? "Aucune vulnérabilité à traiter" : "Aucun résultat"}
                description={view === "active" && !refined ? "Tout est corrigé ou trié. CodeGate ajoutera ici les prochains constats." : "Aucune vulnérabilité ne correspond à ces filtres."}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-border bg-muted/30">
                  <tr>
                    <Th className="w-16">Priorité</Th>
                    <Th>Vulnérabilité</Th>
                    <Th className={assetCol}>Actif</Th>
                    <Th className={ownerCol}>Responsable</Th>
                    <Th className="hidden whitespace-nowrap sm:table-cell">Échéance</Th>
                    <Th className="hidden sm:table-cell">Statut</Th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((v) => {
                    const late = isOverdue(v.dueAt, v.status);
                    return (
                      <tr
                        key={v.id}
                        onClick={() => setSelected(v)}
                        className={`cursor-pointer border-b border-border/60 align-top transition-colors last:border-0 hover:bg-muted/40 ${
                          selected?.id === v.id ? "bg-muted/60" : ""
                        }`}
                      >
                        <td className="px-4 py-3">
                          <PriorityPill score={v.priorityScore} />
                        </td>
                        <td className="px-4 py-3 sm:min-w-[240px]">
                          <p className="line-clamp-2 font-medium leading-snug">{v.title}</p>
                          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
                            <SeverityBadge severity={v.severity} />
                            <ProofBadge assurance={v.assurance} confidence={v.confidence} />
                            <EnvBadge environment={v.asset.environment} />
                            {v.inKev ? (
                              <span
                                title="Exploitée activement (catalogue CISA KEV)"
                                className="rounded bg-destructive/15 px-1.5 text-[10px] font-semibold text-destructive"
                              >
                                KEV
                              </span>
                            ) : null}
                            <span>{VULN_SOURCE_LABEL[v.source]}</span>
                            {v.location ? <span className="break-all font-mono text-[11px]">{v.location}</span> : null}
                            <span className={selected ? "2xl:hidden" : "lg:hidden"}>· {v.asset.name}</span>
                            <span className={`sm:hidden ${late ? "font-medium text-destructive" : ""}`}>
                              · échéance {formatDate(v.dueAt)}
                            </span>
                          </div>
                        </td>
                        <td className={`${assetCol} px-4 py-3`}>
                          <Link
                            href={`/assets/${v.asset.id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="block max-w-[160px] truncate hover:underline"
                          >
                            {v.asset.name}
                          </Link>
                        </td>
                        <td className={`${ownerCol} whitespace-nowrap px-4 py-3 text-muted-foreground`}>{memberName(v.assigneeId)}</td>
                        <td className={`hidden whitespace-nowrap px-4 py-3 sm:table-cell ${late ? "font-medium text-destructive" : "text-muted-foreground"}`}>
                          {formatDate(v.dueAt)}
                          {late ? <span className="block text-[11px] font-normal">en retard</span> : null}
                        </td>
                        <td className="hidden px-4 py-3 sm:table-cell">
                          <StatusBadge status={v.status} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Detail: a side column on wide screens, a drawer over the page below. */}
        {selected ? (
          <aside
            className="fixed inset-0 z-40 flex justify-end bg-black/40 xl:static xl:z-auto xl:block xl:self-stretch xl:bg-transparent"
            onClick={(e) => {
              if (e.target === e.currentTarget) setSelected(null);
            }}
          >
            <div className="h-full w-full max-w-md overflow-y-auto bg-background shadow-xl xl:sticky xl:top-4 xl:h-auto xl:max-h-[calc(100vh-2rem)] xl:max-w-none xl:bg-transparent xl:shadow-none">
              <Detail
                key={selected.id}
                v={selected}
                members={members}
                canTriage={canTriage}
                canWork={canWork}
                onChanged={onChanged}
                onClose={() => setSelected(null)}
              />
            </div>
          </aside>
        ) : null}
      </div>

      {canEditSla ? <SlaEditor onSaved={load} /> : null}
    </div>
  );
}

function SeverityBreakdown({ summary, active, onPick }: { summary: VulnSummary; active: string; onPick: (s: Severity) => void }) {
  const total = SEVERITIES.reduce((n, s) => n + (summary.bySeverity[s] ?? 0), 0);
  return (
    <Card className="flex flex-col p-4">
      <div className="flex items-baseline justify-between gap-3">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Ouvertes par sévérité</p>
        <p className="font-mono text-2xl font-semibold">{summary.open}</p>
      </div>
      <div className="mt-3 flex h-2.5 overflow-hidden rounded-full bg-muted" aria-hidden>
        {total
          ? SEVERITIES.map((s) =>
              summary.bySeverity[s] ? (
                <div key={s} className={SEVERITY_BAR[s]} style={{ width: `${(summary.bySeverity[s] / total) * 100}%` }} />
              ) : null,
            )
          : null}
      </div>
      <div className="mt-3 grid grid-cols-3 gap-1.5 sm:grid-cols-5">
        {SEVERITIES.map((s) => (
          <button
            key={s}
            onClick={() => onPick(s)}
            aria-pressed={active === s}
            title={`Filtrer : ${SEVERITY_LABEL[s]}`}
            className={`rounded-md border px-2 py-1.5 text-left transition-colors ${
              active === s ? "border-primary bg-primary/10" : "border-transparent hover:bg-muted"
            }`}
          >
            <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
              <span className={`size-2 shrink-0 rounded-full ${SEVERITY_BAR[s]}`} />
              <span className="truncate">{SEVERITY_LABEL[s]}</span>
            </span>
            <span className="font-mono text-lg font-semibold">{summary.bySeverity[s] ?? 0}</span>
          </button>
        ))}
      </div>
      <p className="mt-auto pt-3 text-xs text-muted-foreground">
        {summary.exposedCriticalAssets
          ? `${summary.exposedCriticalAssets} actif${summary.exposedCriticalAssets > 1 ? "s" : ""} critique${summary.exposedCriticalAssets > 1 ? "s" : ""} exposé${summary.exposedCriticalAssets > 1 ? "s" : ""} à Internet`
          : "Aucun actif critique exposé à Internet"}{" "}
        · {summary.assets} actifs suivis
      </p>
    </Card>
  );
}

function Select({ label, value, onChange, children }: { label: string; value: string; onChange: (v: string) => void; children: ReactNode }) {
  return (
    <label>
      <span className="sr-only">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className={inputClass}>
        {children}
      </select>
    </label>
  );
}

function StatusBadge({ status }: { status: VulnStatus }) {
  return (
    <span className={`inline-flex whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[status]}`}>
      {VULN_STATUS_LABEL[status]}
    </span>
  );
}

function ProofBadge({ assurance, confidence }: { assurance: VulnAssurance; confidence: number }) {
  return (
    <span
      title={`${ASSURANCE_HINT[assurance]} Confiance ${confidence}/100.`}
      className={`inline-flex whitespace-nowrap rounded border px-1.5 text-[10px] font-semibold ${ASSURANCE_STYLE[assurance]}`}
    >
      {ASSURANCE_LABEL[assurance]} · {confidence}
    </span>
  );
}

/** Shown only outside production: a dev or staging issue must not read as a production risk. */
function EnvBadge({ environment }: { environment?: string | null }) {
  if (environment !== "staging" && environment !== "development") return null;
  return (
    <span
      title="Hors production : priorité et poids dans le score global réduits."
      className="inline-flex whitespace-nowrap rounded border border-secondary/40 px-1.5 text-[10px] font-semibold text-secondary"
    >
      {ENVIRONMENT_LABEL[environment]}
    </span>
  );
}

function priorityTone(score: number) {
  return score >= 80
    ? "bg-destructive text-white"
    : score >= 60
      ? "bg-accent/80 text-white"
      : score >= 35
        ? "bg-warning/25 text-warning"
        : "bg-muted text-muted-foreground";
}

function PriorityPill({ score }: { score: number }) {
  return (
    <span title="Score de priorité sur 100" className={`inline-flex w-10 justify-center rounded-md py-0.5 font-mono text-xs font-semibold ${priorityTone(score)}`}>
      {score}
    </span>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2 border-t border-border pt-4">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{title}</h3>
      {children}
    </section>
  );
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
  const [proofNote, setProofNote] = useState("");
  const canReplay = canTriage || getSession()?.role === "devops";

  async function replay() {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ vulnerability: Vulnerability }>(`/api/v1/vulnerabilities/${v.id}/replay`, { method: "POST" });
      onChanged(r.vulnerability);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function validate(decision: "confirmed" | "needs_review") {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ vulnerability: Vulnerability }>(`/api/v1/vulnerabilities/${v.id}/validation`, {
        method: "POST",
        body: JSON.stringify({ decision, note: proofNote.trim() }),
      });
      setProofNote("");
      onChanged(r.vulnerability);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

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
  const late = isOverdue(v.dueAt, v.status);
  const maxPoints = Math.max(1, ...v.priorityDetail.map((f) => Math.abs(f.points)));

  return (
    <Card className="space-y-4 p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={v.severity} />
            <StatusBadge status={v.status} />
            <ProofBadge assurance={v.assurance} confidence={v.confidence} />
            <EnvBadge environment={v.asset.environment} />
            {v.inKev ? <span className="rounded bg-destructive/15 px-1.5 text-[10px] font-semibold text-destructive">KEV</span> : null}
          </div>
          <h2 className="mt-2 break-words font-semibold leading-snug">{v.title}</h2>
          <p className="mt-1 break-words text-xs text-muted-foreground">
            {VULN_SOURCE_LABEL[v.source]} ·{" "}
            <Link href={`/assets/${v.asset.id}`} className="hover:underline">{v.asset.name}</Link>
            {v.location ? ` · ${v.location}` : ""}
          </p>
        </div>
        <button onClick={onClose} className={btn("ghost", "sm")} aria-label="Fermer le détail">
          <X className="size-4" aria-hidden />
        </button>
      </div>

      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="rounded-md bg-muted/50 px-2 py-2">
          <p className="text-[11px] text-muted-foreground">Priorité</p>
          <p className="font-mono text-lg font-semibold">{v.priorityScore}</p>
        </div>
        <div className={`rounded-md px-2 py-2 ${late ? "bg-destructive/10" : "bg-muted/50"}`}>
          <p className="text-[11px] text-muted-foreground">Échéance</p>
          <p className={`text-sm font-medium ${late ? "text-destructive" : ""}`}>{formatDate(v.dueAt)}</p>
        </div>
        <div className="rounded-md bg-muted/50 px-2 py-2">
          <p className="text-[11px] text-muted-foreground">Détectée</p>
          <p className="text-sm font-medium">{formatDate(v.firstSeenAt)}</p>
        </div>
      </div>

      {(v.severity === "high" || v.severity === "critical") && v.assurance !== "verified" && active ? (
        <Notice tone="warning">
          Sévérité {SEVERITY_LABEL[v.severity].toLowerCase()} sans preuve vérifiée : à reproduire avant de la traiter comme certaine.
          {v.assurance === "uncertain" ? " Elle ne déclenche pas d'alerte de délai tant qu'elle n'est pas confirmée." : ""}
        </Notice>
      ) : null}

      {v.remediation ? (
        <div className="rounded-md border border-primary/30 bg-primary/5 p-3 text-sm">
          <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-primary">Comment corriger</p>
          {v.remediation}
        </div>
      ) : null}

      {v.priorityDetail.length ? (
        <Section title={`Pourquoi ${v.priorityScore}/100`}>
          <ul className="space-y-1.5 text-sm">
            {v.priorityDetail.map((f) => (
              <li key={f.factor}>
                <div className="flex justify-between gap-3">
                  <span>{f.label}</span>
                  <span className={`font-mono text-xs ${f.points < 0 ? "text-success" : ""}`}>{f.points > 0 ? `+${f.points}` : f.points}</span>
                </div>
                <div className="mt-0.5 h-1 rounded-full bg-muted">
                  <div
                    className={`h-1 rounded-full ${f.points < 0 ? "bg-success" : priorityTone(v.priorityScore).split(" ")[0]}`}
                    style={{ width: `${(Math.abs(f.points) / maxPoints) * 100}%` }}
                  />
                </div>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      <Section title={`Preuve · ${v.confidence}/100`}>
        <p className="text-sm">
          <span className="font-medium">{ASSURANCE_LABEL[v.assurance]}</span>
          <span className="text-muted-foreground"> — {ASSURANCE_HINT[v.assurance]}</span>
        </p>
        {v.confidenceDetail?.length ? (
          <ul className="space-y-1 text-sm">
            {v.confidenceDetail.map((f) => (
              <li key={f.factor} className="flex justify-between gap-3">
                <span>{CONFIDENCE_FACTOR_LABEL[f.factor]}</span>
                <span className={`font-mono text-xs ${f.points < 0 ? "text-destructive" : ""}`}>{f.points > 0 ? `+${f.points}` : f.points}</span>
              </li>
            ))}
          </ul>
        ) : null}
        {v.replay ? (
          <div className={`rounded-md border p-2.5 text-xs ${v.replay.outcome === "reproduced" ? "border-success/40" : "border-warning/40"}`}>
            <p className="font-medium">
              Rejouée le {formatDate(v.replay.at)} : {v.replay.outcome === "reproduced" ? "toujours présente" : "n'apparaît plus"}
              <span className="font-normal text-muted-foreground"> · {v.replay.requests} requête{v.replay.requests > 1 ? "s" : ""}</span>
            </p>
            <p className="mt-1 break-words font-mono text-[11px] text-muted-foreground">{v.replay.request}</p>
            <p className="mt-1 break-words font-mono text-[11px]">{v.replay.evidence}</p>
            {v.replay.outcome === "not_reproduced" ? (
              <p className="mt-1 text-muted-foreground">Elle sera fermée par le prochain scan complet si elle reste absente.</p>
            ) : null}
          </div>
        ) : null}
        {canReplay && active && v.source === "web" && !v.ruleId.startsWith("ZAP_") ? (
          <Action disabled={busy} onClick={() => void replay()}>
            Rejouer la requête
          </Action>
        ) : null}
        {v.validatedAt ? (
          <p className="text-xs text-muted-foreground">
            Décision humaine du {formatDate(v.validatedAt)}
            {v.validatedById ? ` par ${members.find((m) => m.id === v.validatedById)?.name ?? "un membre"}` : ""}
            {v.validationNote ? ` : « ${v.validationNote} »` : ""}. Elle reste valable aux prochaines analyses.
          </p>
        ) : null}
        {canTriage && active ? (
          <div className="space-y-2">
            <input
              className={`${inputClass} w-full`}
              placeholder="Comment vous l'avez vérifiée (requête rejouée, commande…)"
              value={proofNote}
              onChange={(e) => setProofNote(e.target.value)}
            />
            <div className="flex flex-wrap gap-2">
              <Action disabled={busy || proofNote.trim().length < 3 || v.confidence === 100} onClick={() => void validate("confirmed")}>
                Confirmer (reproduite)
              </Action>
              <Action disabled={busy || proofNote.trim().length < 3 || v.assurance === "uncertain"} onClick={() => void validate("needs_review")}>
                Preuve insuffisante
              </Action>
            </div>
          </div>
        ) : null}
      </Section>

      <Section title="Détails">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
          {v.evidence ? (<><dt className="text-muted-foreground">Constat</dt><dd className="break-words font-mono text-xs leading-5">{v.evidence}</dd></>) : null}
          {v.cveIds.length ? (<><dt className="text-muted-foreground">CVE</dt><dd className="break-words">{v.cveIds.join(", ")}{v.epss ? ` · EPSS ${(Number(v.epss) * 100).toFixed(1)} %` : ""}</dd></>) : null}
          {v.cwe || v.owaspRef ? (<><dt className="text-muted-foreground">Référence</dt><dd>{[v.cwe, v.owaspRef ? `OWASP ${v.owaspRef}` : null].filter(Boolean).join(" · ")}</dd></>) : null}
          <dt className="text-muted-foreground">Revue</dt><dd>{formatDate(v.lastSeenAt)}</dd>
          {v.statusReason ? (<><dt className="text-muted-foreground">Motif</dt><dd className="break-words">{v.statusReason}</dd></>) : null}
          {v.fixPrUrl ? (<><dt className="text-muted-foreground">Correctif</dt><dd><a href={v.fixPrUrl} target="_blank" rel="noreferrer noopener" className="text-primary hover:underline">pull request (brouillon)</a></dd></>) : null}
          {v.ticketUrl ? (<><dt className="text-muted-foreground">Ticket</dt><dd><a href={v.ticketUrl} target="_blank" rel="noreferrer noopener" className="text-primary hover:underline">{v.ticketProvider}</a></dd></>) : null}
        </dl>
      </Section>

      {error ? <Notice tone="error">{error}</Notice> : null}

      {canWork ? (
        <Section title="Traitement">
          <label className="block">
            <span className="mb-1 block text-xs text-muted-foreground">Responsable</span>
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
            {v.status === "open" ? (
              <button disabled={busy} onClick={() => void patch({ status: "in_progress" })} className={btn("secondary", "sm")}>
                Prendre en charge
              </button>
            ) : null}
            {active ? (
              <button disabled={busy} onClick={() => void patch({ status: "fixed" })} className={btn("primary", "sm")}>
                Marquer corrigé
              </button>
            ) : null}
            {!active ? (
              <button
                disabled={busy || (!canTriage && v.status !== "fixed")}
                onClick={() => void patch({ status: "open" })}
                className={btn("secondary", "sm")}
              >
                Rouvrir
              </button>
            ) : null}
          </div>

          {active && !v.fixPrUrl && v.ruleId === "DEPENDENCY_VULNERABLE" ? <FixPr id={v.id} /> : null}

          {active && !v.ticketUrl ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground">Créer un ticket</span>
              <Action disabled={busy} onClick={() => void ticket("linear")}>Linear</Action>
              <Action disabled={busy} onClick={() => void ticket("jira")}>Jira</Action>
              {v.asset.type === "repository" ? <Action disabled={busy} onClick={() => void ticket("github")}>GitHub Issues</Action> : null}
            </div>
          ) : null}
        </Section>
      ) : null}

      {canTriage && active ? (
        <Section title="Écarter l'alerte">
          <input
            className={`${inputClass} w-full`}
            placeholder="Justification (5 caractères minimum)"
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
            <Action disabled={busy || reason.trim().length < 5} onClick={() => void patch({ status: "mitigated", reason: reason.trim() })}>
              Atténuée (mesure compensatoire)
            </Action>
          </div>
          <p className="text-xs text-muted-foreground">
            Sur du code, le verdict vaut pour cette alerte dans tout le dépôt et expire (90 jours pour un faux positif) ;
            un risque accepté sur un serveur est reflété dans son score.
          </p>
        </Section>
      ) : null}
    </Card>
  );
}

const FIX_REASONS: Record<string, string> = {
  ecosystem_not_supported: "PR automatique disponible pour les dépendances npm, PyPI, Maven et Go uniquement.",
  no_fixed_version: "Aucune version corrigée connue pour toutes les vulnérabilités de ce paquet.",
  github_repository_required: "Le dépôt doit être un dépôt GitHub relié à l'App CodeGate.",
  fix_pr_exists: "Une PR de correctif existe déjà.",
  not_active: "Vulnérabilité déjà traitée.",
};

/** Remediation PR for a vulnerable dependency (npm, PyPI, Maven, Go): planned here, opened after approval. */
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
      <Action disabled={!!message} onClick={() => void request()}>
        Proposer une PR de correctif ({p.package} {p.from} → {p.to})
      </Action>
      <p className="text-xs text-muted-foreground">
        {message ?? `Après approbation, CodeGate ouvre sur ${p.repository} une PR en brouillon qui modifie le package.json racine ; le fichier de verrouillage reste à régénérer par l'équipe.`}
      </p>
    </div>
  );
}

function Action({ children, onClick, disabled }: { children: ReactNode; onClick: () => void; disabled?: boolean }) {
  return (
    <button onClick={onClick} disabled={disabled} className={btn("secondary", "sm")}>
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
    { key: "highDays", label: "Élevée" },
    { key: "mediumDays", label: "Moyenne" },
    { key: "lowDays", label: "Faible" },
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
    <Card>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-5 py-4">
          <span>
            <span className="font-semibold">Délais de correction (SLA)</span>
            <span className="ml-2 text-xs text-muted-foreground">
              Critique {policy.criticalDays} j · Élevée {policy.highDays} j · Moyenne {policy.mediumDays} j · Faible {policy.lowDays} j
            </span>
          </span>
          <span className="text-xs text-muted-foreground group-open:hidden">Modifier</span>
        </summary>
        <div className="space-y-3 border-t border-border px-5 py-4">
          <p className="text-xs text-muted-foreground">
            En jours, depuis la détection. Un changement recalcule toutes les échéances ouvertes, y compris celles fixées à la main.
            Une alerte Slack part le jour du dépassement.
          </p>
          <div className="grid max-w-xl grid-cols-2 gap-2 sm:grid-cols-4">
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
          <div className="flex items-center gap-3">
            <button onClick={() => void save()} className={btn("primary", "sm")}>
              Enregistrer
            </button>
            {message ? <p className="text-xs text-muted-foreground">{message}</p> : null}
          </div>
        </div>
      </details>
    </Card>
  );
}
