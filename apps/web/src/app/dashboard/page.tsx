"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Shell } from "@/components/shell";
import { useConfirm } from "@/components/confirm";
import { Card, KpiCard, PageHeader, Notice, Th, SEVERITY_LABEL } from "@/components/ui";
import { ChartCard, Donut, HBars, LineChart, SegmentedBar, StackedBars, StackedColumns, fmt, shortDay, type Series } from "@/components/charts";
import { ASSURANCE_LABEL, VULN_SOURCE_LABEL } from "@/lib/hub-labels";
import type { Member, Organization, Policy, RuleQualityReport, Severity, VulnSource, VulnSummary } from "@/lib/types";

interface Activity {
  days: number;
  series: {
    day: string;
    vulnerabilitiesFound: number;
    vulnerabilitiesFixed: number;
    pullRequests: { passed: number; warning: number; blocked: number; escalated: number; pending: number };
  }[];
}

const PERIODS = [
  { days: 7, label: "7 jours" },
  { days: 30, label: "30 jours" },
  { days: 90, label: "90 jours" },
];

const VULN_SERIES: Series[] = [
  { key: "found", label: "Nouvelles", color: "var(--chart-1)" },
  { key: "fixed", label: "Corrigées", color: "var(--chart-2)" },
];

/** A PR decision is a state: status colors, always with their name in the legend. */
const PR_SERIES: Series[] = [
  { key: "passed", label: "Validées", color: "var(--status-good)" },
  { key: "warning", label: "Avertissement", color: "var(--status-warning)" },
  { key: "escalated", label: "Revue humaine", color: "var(--status-serious)" },
  { key: "blocked", label: "Bloquées", color: "var(--status-critical)" },
  { key: "pending", label: "En attente", color: "var(--status-neutral)" },
];

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export default function OverviewPage() {
  return (
    <Shell>
      <Overview />
    </Shell>
  );
}

function Overview() {
  const confirm = useConfirm();
  const [org, setOrg] = useState<Organization | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [quality, setQuality] = useState<RuleQualityReport | null>(null);
  const [summary, setSummary] = useState<VulnSummary | null>(null);
  const [activity, setActivity] = useState<Activity | null>(null);
  const [days, setDays] = useState(30);
  const [error, setError] = useState<string | null>(null);
  const [reset, setReset] = useState<{ email: string; tempPassword?: string; error?: string } | null>(
    null,
  );

  async function resetPassword(m: Member) {
    if (!(await confirm({ message: `Réinitialiser le mot de passe de ${m.email} ?`, tone: "danger" }))) return;
    try {
      const r = await api<{ tempPassword: string }>(
        `/api/v1/organization/members/${m.id}/reset-password`,
        { method: "POST" },
      );
      setReset({ email: m.email, tempPassword: r.tempPassword });
    } catch {
      setReset({ email: m.email, error: "Réinitialisation refusée (droits insuffisants ?)." });
    }
  }

  useEffect(() => {
    Promise.all([
      api<Organization>("/api/v1/organization"),
      api<{ members: Member[] }>("/api/v1/organization/members"),
      api<{ policies: Policy[] }>("/api/v1/policies"),
    ])
      .then(([o, m, p]) => {
        setOrg(o);
        setMembers(m.members);
        setPolicies(p.policies);
      })
      .catch(() => setError("Impossible de charger les données. L'API est-elle démarrée ?"));
    api<VulnSummary>("/api/v1/vulnerabilities/summary")
      .then(setSummary)
      .catch(() => setSummary(null));
  }, []);

  // Everything below the period filter follows it.
  useEffect(() => {
    api<Activity>(`/api/v1/dashboard/activity?days=${days}`)
      .then(setActivity)
      .catch(() => setActivity(null));
    // Pilot metric — optional: the overview still renders without it.
    api<RuleQualityReport>(`/api/v1/metrics/rule-quality?days=${days}`)
      .then(setQuality)
      .catch(() => setQuality(null));
  }, [days]);

  const vulnPoints = (activity?.series ?? []).map((d) => ({ x: d.day, values: { found: d.vulnerabilitiesFound, fixed: d.vulnerabilitiesFixed } }));
  const prPoints = (activity?.series ?? []).map((d) => ({ x: d.day, values: { ...d.pullRequests } }));
  const totalFound = vulnPoints.reduce((s, p) => s + p.values.found, 0);
  const totalFixed = vulnPoints.reduce((s, p) => s + p.values.fixed, 0);
  const totalPrs = prPoints.reduce((s, p) => s + Object.values(p.values).reduce((a, b) => a + b, 0), 0);
  const blockedPrs = prPoints.reduce((s, p) => s + p.values.blocked, 0);
  const severityItems = SEVERITIES.map((sev) => ({ label: SEVERITY_LABEL[sev], value: summary?.bySeverity[sev] ?? 0, href: `/vulnerabilities?severity=${sev}` }));
  const sourceItems = Object.entries(summary?.bySource ?? {})
    .map(([k, v]) => ({ label: VULN_SOURCE_LABEL[k as VulnSource] ?? k, value: v ?? 0 }))
    .sort((a, b) => b.value - a.value);
  const proofParts = [
    { key: "verified", label: ASSURANCE_LABEL.verified, value: summary?.byAssurance?.verified ?? 0, color: "var(--chart-1)" },
    { key: "likely", label: ASSURANCE_LABEL.likely, value: summary?.byAssurance?.likely ?? 0, color: "var(--chart-2)" },
    { key: "uncertain", label: ASSURANCE_LABEL.uncertain, value: summary?.byAssurance?.uncertain ?? 0, color: "var(--chart-3)" },
    { key: "information", label: ASSURANCE_LABEL.information, value: summary?.byAssurance?.information ?? 0, color: "var(--chart-4)", dark: true },
  ];
  // Alert reliability (charts from PR #28): verdicts are states, so status colours.
  const RELIABILITY: Series[] = [
    { key: "confirmed", label: "Confirmées", color: "var(--status-good)" },
    { key: "false", label: "Fausses alertes", color: "var(--status-warning)" },
    { key: "unreviewed", label: "Non qualifiées", color: "var(--status-neutral)" },
  ];
  const confirmedTotal = quality ? Math.max(0, quality.reviewed - quality.falsePositives) : 0;
  const topRules = [...(quality?.rules ?? [])].sort((a, b) => b.alerts - a.alerts).slice(0, 10);

  return (
    <div>
      <PageHeader
        title="Vue d'ensemble"
        description={<>{org ? org.name : "Chargement…"} · plan {org?.plan ?? "—"} · hébergement {org?.region.toUpperCase() ?? "—"} · {members.length} membre{members.length > 1 ? "s" : ""} · {policies.length} politique{policies.length > 1 ? "s" : ""}</>}
      />

      {error ? (
        <Notice tone="error">{error}</Notice>
      ) : (
        <>
          {/* Filters: one row, above everything they scope. */}
          <div className="mb-4 flex flex-wrap items-center gap-2" role="group" aria-label="Période">
            <span className="text-sm text-muted-foreground">Période</span>
            {PERIODS.map((p) => (
              <button
                key={p.days}
                type="button"
                onClick={() => setDays(p.days)}
                aria-pressed={days === p.days}
                className={`cursor-pointer rounded-md border px-3 py-1 text-sm transition-colors ${
                  days === p.days ? "border-primary bg-primary/10 font-medium text-foreground" : "border-border text-muted-foreground hover:bg-muted"
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
            <Card className="col-span-2 flex flex-col justify-center p-5 lg:col-span-1">
              <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Score de sécurité</p>
              <p className="mt-1 text-5xl font-semibold leading-none">{summary ? summary.score : "—"}<span className="text-lg text-muted-foreground">/100</span></p>
              <p className="mt-2 text-xs text-muted-foreground">100 = aucune vulnérabilité ouverte</p>
            </Card>
            <KpiCard label="Vulnérabilités ouvertes" value={summary?.open ?? "—"} hint={summary ? `${summary.bySeverity.critical} critiques · ${summary.bySeverity.high} hautes` : undefined} />
            <KpiCard label="Hors délai" value={summary?.overdue ?? "—"} hint="échéance de correction dépassée" />
            <KpiCard label="À confirmer" value={summary?.toConfirm ?? "—"} hint="critiques / hautes sans preuve vérifiée" />
            <KpiCard label="Délais respectés" value={summary?.slaCompliance == null ? "—" : `${summary.slaCompliance} %`} hint="corrections à temps, 90 j" />
          </div>

          <div className={`mt-4 grid gap-4 lg:grid-cols-2 ${activity ? "" : "opacity-60"}`}>
            <ChartCard
              title="Vulnérabilités nouvelles et corrigées"
              subtitle={`${fmt(totalFound)} nouvelles · ${fmt(totalFixed)} corrigées sur ${days} jours`}
              series={VULN_SERIES}
              legendShape="line"
              table={{ columns: ["Jour", "Nouvelles", "Corrigées"], rows: vulnPoints.map((p) => [shortDay(p.x), p.values.found, p.values.fixed]) }}
            >
              <LineChart data={vulnPoints} series={VULN_SERIES} label={`Vulnérabilités sur ${days} jours : ${totalFound} nouvelles, ${totalFixed} corrigées`} />
            </ChartCard>
            <ChartCard
              title="Pull requests analysées"
              subtitle={`${fmt(totalPrs)} analysées · ${fmt(blockedPrs)} bloquées sur ${days} jours`}
              series={PR_SERIES}
              table={{ columns: ["Jour", ...PR_SERIES.map((s) => s.label)], rows: prPoints.map((p) => [shortDay(p.x), ...PR_SERIES.map((s) => p.values[s.key as keyof typeof p.values])]) }}
            >
              <StackedColumns data={prPoints} series={PR_SERIES} label={`Pull requests analysées par jour sur ${days} jours : ${totalPrs} au total, ${blockedPrs} bloquées`} />
            </ChartCard>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <ChartCard
              title="Ouvertes par sévérité"
              table={{ columns: ["Sévérité", "Ouvertes"], rows: severityItems.map((i) => [i.label, i.value]) }}
            >
              <HBars items={severityItems} />
            </ChartCard>
            <ChartCard
              title="Ouvertes par origine"
              table={{ columns: ["Origine", "Ouvertes"], rows: sourceItems.map((i) => [i.label, i.value]) }}
            >
              <HBars items={sourceItems} emptyText="Aucune vulnérabilité ouverte." />
            </ChartCard>
            <ChartCard
              title="Niveau de preuve"
              subtitle="Les vulnérabilités ouvertes, selon la solidité de leur preuve"
              series={proofParts.map((p) => ({ key: p.key, label: p.label, color: p.color }))}
              table={{ columns: ["Preuve", "Ouvertes"], rows: proofParts.map((p) => [p.label, p.value]) }}
            >
              <SegmentedBar parts={proofParts} label="Vulnérabilités ouvertes par niveau de preuve" />
              <Link href="/vulnerabilities" className="mt-4 inline-block text-sm text-primary hover:underline">
                Voir les vulnérabilités à confirmer
              </Link>
            </ChartCard>
          </div>

          <h2 className="mt-8 mb-3 text-sm font-semibold uppercase tracking-wide text-muted-foreground">
            Fiabilité des alertes — {days} jours
          </h2>
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="grid grid-cols-3 gap-4 lg:grid-cols-1">
              <KpiCard label="Alertes" value={quality?.alerts ?? "—"} />
              <KpiCard label="Qualifiées" value={quality?.reviewed ?? "—"} hint="fausse alerte ou confirmée" />
              <KpiCard
                label="Taux de fausses alertes"
                value={quality?.falsePositiveRate == null ? "—" : `${Math.round(quality.falsePositiveRate * 100)} %`}
                hint="sur les alertes qualifiées"
              />
            </div>
            <ChartCard
              title="Alertes qualifiées"
              subtitle="Confirmées ou fausses, sur les alertes qu'un humain a jugées"
              table={{ columns: ["Verdict", "Alertes"], rows: [["Confirmées", confirmedTotal], ["Fausses alertes", quality?.falsePositives ?? 0]] }}
            >
              <Donut
                segments={[
                  { label: "Confirmées", value: confirmedTotal, className: "text-[color:var(--status-good)]" },
                  { label: "Fausses alertes", value: quality?.falsePositives ?? 0, className: "text-[color:var(--status-warning)]" },
                ]}
                centerValue={quality?.falsePositiveRate == null ? "—" : `${Math.round(quality.falsePositiveRate * 100)} %`}
                centerLabel="fausses alertes"
                empty="Aucune alerte qualifiée sur la période."
              />
            </ChartCard>
            <ChartCard
              title="Volume par règle"
              subtitle="Les 10 règles qui alertent le plus"
              series={RELIABILITY}
              table={{
                columns: ["Règle", "Alertes", "Confirmées", "Fausses", "Taux de fausses (%)"],
                rows: (quality?.rules ?? []).map((r) => [r.ruleId, r.alerts, r.confirmed, r.falsePositives, r.falsePositiveRate == null ? "—" : Math.round(r.falsePositiveRate * 100)]),
              }}
            >
              <StackedBars
                rows={topRules.map((r) => ({
                  label: r.ruleId,
                  hint: `${r.alerts} alertes`,
                  segments: [
                    { label: "Confirmées", value: r.confirmed, className: "text-[color:var(--status-good)]" },
                    { label: "Fausses", value: r.falsePositives, className: "text-[color:var(--status-warning)]" },
                    { label: "Non qualifiées", value: Math.max(0, r.alerts - r.confirmed - r.falsePositives), className: "text-[color:var(--status-neutral)]" },
                  ],
                }))}
                empty="Aucune alerte sur la période."
              />
            </ChartCard>
          </div>

          <h2 className="mt-8 mb-3 text-sm font-semibold uppercase tracking-wide text-muted-foreground">
            Membres
          </h2>
          {reset ? (
            <Card className="mb-3 p-4 text-sm">
              {reset.tempPassword ? (
                <>
                  <p>
                    Mot de passe temporaire de <span className="font-mono">{reset.email}</span> —
                    transmettez-le par un canal sûr, il ne sera plus affiché :
                  </p>
                  <code className="mt-2 block break-all rounded bg-muted px-2 py-1 font-mono">
                    {reset.tempPassword}
                  </code>
                </>
              ) : (
                <p className="text-destructive">{reset.error}</p>
              )}
            </Card>
          ) : null}
          <Card>
            <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <Th>Email</Th>
                  <Th>Rôle</Th>
                  <Th>MFA</Th>
                  <th className="px-4 py-2 font-medium">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id} className="border-b border-border last:border-0 hover:bg-muted/50">
                    <td className="px-4 py-2 font-mono text-xs">{m.email}</td>
                    <td className="px-4 py-2">{m.role}</td>
                    <td className="px-4 py-2">{m.mfaEnabled ? "activé" : "—"}</td>
                    <td className="px-4 py-2 text-right">
                      <button
                        onClick={() => resetPassword(m)}
                        className="cursor-pointer whitespace-nowrap text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
                      >
                        Réinitialiser le mot de passe
                      </button>
                    </td>
                  </tr>
                ))}
                {!members.length ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-muted-foreground">
                      Aucun membre.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
