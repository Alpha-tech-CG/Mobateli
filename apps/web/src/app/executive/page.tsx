"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, KpiCard, SeverityBadge, PageHeader, Notice } from "@/components/ui";
import type { Severity } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";
import { ChartCard, Donut, HBars, LineChart, StackedColumns, shortDay, type Series } from "@/components/charts";

interface Executive {
  current: {
    score: number;
    open: number;
    openBySeverity: Record<Severity, number>;
    overdue: number;
    slaCompliance: number | null;
    exposedCritical: number;
    incidentsOpen: number;
    compliance: { id: string; name: string; score: number | null }[];
  };
  trend: { day: string; score: number; overdue: number; incidentsOpen: number; openBySeverity?: Partial<Record<Severity, number>> }[];
  topRisks: { id: string; title: string; severity: Severity; priorityScore: number; dueAt: string | null; asset: { name: string } }[];
  incidents: { id: string; title: string; severity: Severity; status: string; lastEventAt: string }[];
  actionsInProgress: number;
}

export default function ExecutivePage() {
  return (
    <Shell>
      <ExecutiveView />
    </Shell>
  );
}

const SCORE: Series[] = [{ key: "score", label: "Score de sécurité", color: "var(--chart-1)" }];
const PRESSURE: Series[] = [
  { key: "overdue", label: "Hors délai", color: "var(--chart-1)" },
  { key: "incidents", label: "Incidents en cours", color: "var(--chart-2)" },
];
/** Severity reads as a level of danger: status colors, each named in the legend. */
const SEVERITY: Series[] = [
  { key: "critical", label: "Critiques", color: "var(--status-critical)" },
  { key: "high", label: "Hautes", color: "var(--status-serious)" },
  { key: "medium", label: "Moyennes", color: "var(--status-warning)" },
  { key: "low", label: "Basses", color: "var(--status-neutral)" },
];

/** Snapshots are daily: a chart needs at least two of them. */
function NotEnough() {
  return <p className="text-sm text-muted-foreground">La courbe apparaît après deux jours de mesure (un relevé par jour).</p>;
}

function ExecutiveView() {
  const [data, setData] = useState<Executive | null>(null);
  const [sub, setSub] = useState<{ frequency: string | null; emailConfigured: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [d, s] = await Promise.all([
        api<Executive>("/api/v1/dashboard/executive"),
        api<{ frequency: string | null; emailConfigured: boolean }>("/api/v1/reports/subscription"),
      ]);
      setData(d);
      setSub(s);
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403 ? "Réservé aux rôles Owner, Admin, Security Manager et Auditeur." : "Impossible de charger le tableau de bord.");
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  async function subscribe(frequency: string | null) {
    try {
      await api("/api/v1/reports/subscription", { method: "PUT", body: JSON.stringify({ frequency }) });
      setSub((s) => (s ? { ...s, frequency } : s));
    } catch {
      setError("Abonnement impossible.");
    }
  }

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!data) return null;
  const c = data.current;
  const first = data.trend[0]?.score;
  const scorePoints = data.trend.map((t) => ({ x: t.day.slice(0, 10), values: { score: t.score } }));
  const pressurePoints = data.trend.map((t) => ({ x: t.day.slice(0, 10), values: { overdue: t.overdue, incidents: t.incidentsOpen } }));
  const severityPoints = data.trend.map((t) => ({
    x: t.day.slice(0, 10),
    values: { critical: t.openBySeverity?.critical ?? 0, high: t.openBySeverity?.high ?? 0, medium: t.openBySeverity?.medium ?? 0, low: t.openBySeverity?.low ?? 0 },
  }));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Direction"
        description={<>L&apos;essentiel du niveau de sécurité, de son évolution et de la conformité.</>}
        actions={sub ? (
          <label className="flex items-center gap-2 text-sm">
            Synthèse par e-mail
            <select value={sub.frequency ?? ""} onChange={(e) => void subscribe(e.target.value || null)} className="rounded-md border border-border bg-background px-2 py-1 text-sm">
              <option value="">jamais</option>
              <option value="weekly">chaque lundi</option>
              <option value="monthly">le 1er du mois</option>
            </select>
            {!sub.emailConfigured ? <span className="text-xs text-warning">(envoi d&apos;e-mails non configuré)</span> : null}
          </label>
        ) : null}
      />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <KpiCard label="Score de sécurité" value={`${c.score}/100`} hint={first != null ? `${c.score - first >= 0 ? "+" : ""}${c.score - first} sur 90 j` : "100 = aucun point ouvert"} />
        <KpiCard label="Vulnérabilités critiques" value={c.openBySeverity.critical} hint={`${c.openBySeverity.high} hautes · ${c.open} au total`} />
        <KpiCard label="Délais respectés" value={c.slaCompliance == null ? "—" : `${c.slaCompliance} %`} hint={`${c.overdue} hors délai`} />
        <KpiCard label="Actifs critiques exposés" value={c.exposedCritical} />
        <KpiCard label="Incidents en cours" value={c.incidentsOpen} />
        <KpiCard label="Corrections en cours" value={data.actionsInProgress} />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <ChartCard
          title="Évolution du score de sécurité"
          subtitle="90 jours, un relevé par jour (100 = aucun point ouvert)"
          table={{ columns: ["Jour", "Score"], rows: scorePoints.map((p) => [shortDay(p.x), p.values.score]) }}
        >
          {scorePoints.length < 2 ? <NotEnough /> : (
            <LineChart data={scorePoints} series={SCORE} yMax={100} label={`Score de sécurité sur ${scorePoints.length} jours, dernier relevé ${c.score} sur 100`} />
          )}
        </ChartCard>
        <ChartCard
          title="Retards et incidents"
          subtitle="Vulnérabilités hors délai et incidents en cours, chaque jour"
          series={PRESSURE}
          legendShape="line"
          table={{ columns: ["Jour", "Hors délai", "Incidents en cours"], rows: pressurePoints.map((p) => [shortDay(p.x), p.values.overdue, p.values.incidents]) }}
        >
          {pressurePoints.length < 2 ? <NotEnough /> : (
            <LineChart data={pressurePoints} series={PRESSURE} label="Vulnérabilités hors délai et incidents en cours sur 90 jours" />
          )}
        </ChartCard>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <ChartCard
          className="lg:col-span-2"
          title="Vulnérabilités ouvertes par sévérité"
          subtitle="Nombre de vulnérabilités ouvertes chaque jour"
          series={SEVERITY}
          table={{ columns: ["Jour", ...SEVERITY.map((s) => s.label)], rows: severityPoints.map((p) => [shortDay(p.x), ...SEVERITY.map((s) => (p.values as Record<string, number>)[s.key] ?? 0)]) }}
        >
          {severityPoints.length < 2 ? <NotEnough /> : (
            <StackedColumns data={severityPoints} series={SEVERITY} label="Vulnérabilités ouvertes par sévérité sur 90 jours" />
          )}
        </ChartCard>
        <ChartCard
          title="Répartition aujourd'hui"
          subtitle="Vulnérabilités ouvertes par sévérité"
          table={{ columns: ["Sévérité", "Ouvertes"], rows: SEVERITY.map((s) => [s.label, c.openBySeverity[s.key as Severity] ?? 0]) }}
        >
          <Donut
            segments={[
              { label: "Critiques", value: c.openBySeverity.critical, className: "text-[color:var(--status-critical)]" },
              { label: "Hautes", value: c.openBySeverity.high, className: "text-[color:var(--status-serious)]" },
              { label: "Moyennes", value: c.openBySeverity.medium, className: "text-[color:var(--status-warning)]" },
              { label: "Basses", value: c.openBySeverity.low, className: "text-[color:var(--status-neutral)]" },
            ]}
            centerValue={c.open}
            centerLabel="ouvertes"
            empty="Aucune vulnérabilité ouverte."
          />
        </ChartCard>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <ChartCard
          title="Conformité"
          subtitle="Part des exigences satisfaites par référentiel"
          table={{ columns: ["Référentiel", "Score (%)"], rows: c.compliance.map((f) => [f.name, f.score == null ? "non évaluée" : f.score]) }}
        >
          <HBars
            items={c.compliance.filter((f) => f.score != null).map((f) => ({ label: f.name, value: f.score ?? 0, href: "/compliance" }))}
            max={100}
            formatValue={(n) => `${n} %`}
            emptyText="Aucun référentiel évalué."
          />
          {c.compliance.some((f) => f.score == null) ? (
            <p className="mt-3 text-xs text-muted-foreground">
              Non évalués : {c.compliance.filter((f) => f.score == null).map((f) => f.name).join(", ")}
            </p>
          ) : null}
        </ChartCard>
        <Card className="p-5">
          <h2 className="mb-3 font-semibold">Principaux risques</h2>
          <ul className="space-y-2 text-sm">
            {data.topRisks.map((v) => (
              <li key={v.id}>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={v.severity} />
                  <Link href={`/vulnerabilities?id=${v.id}`} className="hover:underline">{v.title}</Link>
                </div>
                <p className="text-xs text-muted-foreground">{v.asset.name} · priorité {v.priorityScore} · échéance {formatDate(v.dueAt)}</p>
              </li>
            ))}
            {!data.topRisks.length ? <li className="text-muted-foreground">Aucun risque ouvert.</li> : null}
          </ul>
        </Card>
        <Card className="p-5">
          <h2 className="mb-3 font-semibold">Incidents majeurs (30 j)</h2>
          <ul className="space-y-2 text-sm">
            {data.incidents.map((i) => (
              <li key={i.id}>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={i.severity} />
                  <Link href={`/incidents?id=${i.id}`} className="hover:underline">{i.title}</Link>
                </div>
                <p className="text-xs text-muted-foreground">{i.status} · {formatDate(i.lastEventAt)}</p>
              </li>
            ))}
            {!data.incidents.length ? <li className="text-muted-foreground">Aucun incident majeur.</li> : null}
          </ul>
        </Card>
      </div>
    </div>
  );
}
