"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, KpiCard, SeverityBadge, PageHeader, Notice } from "@/components/ui";
import { Donut } from "@/components/charts";
import type { Severity } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";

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
  trend: { day: string; score: number; overdue: number; incidentsOpen: number }[];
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

function Trend({ points }: { points: { day: string; score: number }[] }) {
  if (points.length < 2) {
    return <p className="text-sm text-muted-foreground">La courbe apparaît après deux jours de mesure (un relevé par jour).</p>;
  }
  const w = 640;
  const h = 140;
  const pad = 24;
  const x = (i: number) => pad + (i * (w - 2 * pad)) / (points.length - 1);
  const y = (v: number) => h - pad - (v * (h - 2 * pad)) / 100;
  const path = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p.score).toFixed(1)}`).join(" ");
  const last = points[points.length - 1]!;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-40 w-full" role="img" aria-label={`Score de sécurité sur ${points.length} jours, dernier relevé ${last.score} sur 100`}>
      {[0, 50, 100].map((v) => (
        <g key={v}>
          <line x1={pad} x2={w - pad} y1={y(v)} y2={y(v)} className="stroke-border" strokeDasharray="3 3" />
          <text x={4} y={y(v) + 4} className="fill-muted-foreground text-[10px]">{v}</text>
        </g>
      ))}
      <path d={path} fill="none" className="stroke-primary" strokeWidth={2} />
      <circle cx={x(points.length - 1)} cy={y(last.score)} r={3} className="fill-primary" />
      <text x={pad} y={h - 4} className="fill-muted-foreground text-[10px]">{formatDate(points[0]!.day)}</text>
      <text x={w - pad} y={h - 4} textAnchor="end" className="fill-muted-foreground text-[10px]">{formatDate(last.day)}</text>
    </svg>
  );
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

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <h2 className="mb-2 font-semibold">Évolution du score (90 jours)</h2>
          <Trend points={data.trend} />
        </Card>
        <Card className="p-5">
          <h2 className="mb-4 font-semibold">Vulnérabilités ouvertes par gravité</h2>
          <Donut
            segments={[
              { label: "Critiques", value: c.openBySeverity.critical, className: "text-destructive" },
              { label: "Élevées", value: c.openBySeverity.high, className: "text-accent" },
              { label: "Moyennes", value: c.openBySeverity.medium, className: "text-warning" },
              { label: "Faibles", value: c.openBySeverity.low, className: "text-secondary" },
            ]}
            centerValue={c.open}
            centerLabel="ouvertes"
            empty="Aucune vulnérabilité ouverte."
          />
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="p-5">
          <h2 className="mb-3 font-semibold">Conformité</h2>
          <ul className="space-y-2 text-sm">
            {c.compliance.map((f) => (
              <li key={f.id} className="flex items-center justify-between gap-3">
                <Link href="/compliance" className="hover:underline">{f.name}</Link>
                <span className="font-mono">{f.score == null ? "non évaluée" : `${f.score} %`}</span>
              </li>
            ))}
          </ul>
        </Card>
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
