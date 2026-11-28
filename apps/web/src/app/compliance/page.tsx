"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, SeverityBadge } from "@/components/ui";
import type { Severity } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";

type Status = "compliant" | "partial" | "non_compliant" | "not_assessed" | "not_applicable";

interface FrameworkSummary {
  id: string;
  name: string;
  version: string;
  score: number | null;
  counts: Record<Status, number>;
}

interface ControlRow {
  code: string;
  title: string;
  status: Status;
  reasons: string[];
  gaps: { id: string; title: string; severity: Severity }[];
  guidance: string;
  manual: boolean;
  attestation: { status: string; reviewBy: string | null; note: string | null; evidenceUrl: string | null } | null;
}

interface FrameworkDetail extends FrameworkSummary {
  description: string;
  controls: ControlRow[];
}

const STATUS: Record<Status, { label: string; tone: string }> = {
  compliant: { label: "Conforme", tone: "bg-success/15 text-success" },
  partial: { label: "Partiel", tone: "bg-warning/15 text-warning" },
  non_compliant: { label: "Non conforme", tone: "bg-destructive/15 text-destructive" },
  not_assessed: { label: "Non évalué", tone: "bg-muted text-muted-foreground" },
  not_applicable: { label: "Non applicable", tone: "bg-muted text-muted-foreground" },
};

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

export default function CompliancePage() {
  return (
    <Shell>
      <Compliance />
    </Shell>
  );
}

function Compliance() {
  const session = getSession();
  const canAttest = ["owner", "admin", "security_manager"].includes(session?.role ?? "");
  const [frameworks, setFrameworks] = useState<FrameworkSummary[]>([]);
  const [selected, setSelected] = useState<string>("iso27001");
  const [detail, setDetail] = useState<FrameworkDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [list, one] = await Promise.all([
        api<{ frameworks: FrameworkSummary[] }>("/api/v1/compliance"),
        api<{ framework: FrameworkDetail }>(`/api/v1/compliance/${selected}`),
      ]);
      setFrameworks(list.frameworks);
      setDetail(one.framework);
    } catch {
      setError("Impossible de charger la conformité.");
    }
  }, [selected]);
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Conformité</h1>
        <p className="text-sm text-muted-foreground">
          Chaque contrôle est mesuré à partir de ce que CodeGate voit (vulnérabilités ouvertes, MFA, journaux, analyses
          récentes) ou attesté par vous avec une preuve. Un contrôle sans source de données reste « non évalué » : il
          n&apos;est jamais compté comme conforme par défaut.
        </p>
      </header>
      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {frameworks.map((f) => (
          <button
            key={f.id}
            onClick={() => setSelected(f.id)}
            className={`rounded-lg border p-4 text-left shadow-sm transition ${selected === f.id ? "border-primary bg-primary/5" : "border-border bg-card hover:bg-muted/40"}`}
          >
            <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{f.name}</p>
            <p className="mt-1 font-mono text-2xl font-semibold">{f.score == null ? "—" : `${f.score} %`}</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {f.counts.non_compliant} écart(s) · {f.counts.not_assessed} non évalué(s)
            </p>
          </button>
        ))}
      </div>

      {detail ? (
        <Card className="space-y-4 p-5">
          <div>
            <h2 className="font-semibold">
              {detail.name} <span className="font-normal text-muted-foreground">— {detail.version}</span>
            </h2>
            <p className="text-xs text-muted-foreground">{detail.description}</p>
          </div>
          <ul className="divide-y divide-border/60">
            {detail.controls.map((c) => (
              <ControlItem key={c.code} framework={detail.id} control={c} canAttest={canAttest} onSaved={load} />
            ))}
          </ul>
        </Card>
      ) : null}
    </div>
  );
}

function ControlItem({ framework, control: c, canAttest, onSaved }: { framework: string; control: ControlRow; canAttest: boolean; onSaved: () => void }) {
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ status: c.attestation?.status ?? "compliant", note: c.attestation?.note ?? "", evidenceUrl: c.attestation?.evidenceUrl ?? "", reviewBy: c.attestation?.reviewBy?.slice(0, 10) ?? "" });
  const [message, setMessage] = useState<string | null>(null);

  async function save() {
    setMessage(null);
    try {
      await api(`/api/v1/compliance/${framework}/controls/${encodeURIComponent(c.code)}`, {
        method: "PUT",
        body: JSON.stringify({
          status: form.status,
          note: form.note.trim() || null,
          evidenceUrl: form.evidenceUrl.trim() || null,
          reviewBy: form.reviewBy ? new Date(`${form.reviewBy}T12:00:00Z`).toISOString() : null,
        }),
      });
      setOpen(false);
      onSaved();
    } catch (err) {
      setMessage(err instanceof ApiError && err.code === "review_too_far" ? "Revue à deux ans au plus." : err instanceof ApiError && err.code === "validation_error" ? "Lien de preuve invalide (URL complète attendue)." : "Enregistrement impossible.");
    }
  }

  return (
    <li className="py-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-sm">
            <span className="mr-2 font-mono text-xs text-muted-foreground">{c.code}</span>
            <span className="font-medium">{c.title}</span>
          </p>
          <ul className="mt-1 text-xs text-muted-foreground">
            {c.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          {c.status === "non_compliant" || c.status === "partial" ? <p className="mt-1 text-xs">À faire : {c.guidance}</p> : null}
          {c.gaps.length ? (
            <ul className="mt-2 space-y-1">
              {c.gaps.slice(0, 5).map((g) => (
                <li key={g.id} className="flex items-center gap-2 text-xs">
                  <SeverityBadge severity={g.severity} />
                  <Link href={`/vulnerabilities?id=${g.id}`} className="hover:underline">{g.title}</Link>
                </li>
              ))}
              {c.gaps.length > 5 ? <li className="text-xs text-muted-foreground">… et {c.gaps.length - 5} autre(s)</li> : null}
            </ul>
          ) : null}
          {c.attestation ? (
            <p className="mt-1 text-xs text-muted-foreground">
              Attestation : {c.attestation.status}
              {c.attestation.reviewBy ? ` · à revoir le ${formatDate(c.attestation.reviewBy)}` : ""}
              {c.attestation.evidenceUrl ? (
                <>
                  {" · "}
                  <a href={c.attestation.evidenceUrl} target="_blank" rel="noreferrer noopener" className="text-primary hover:underline">preuve</a>
                </>
              ) : null}
            </p>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS[c.status].tone}`}>{STATUS[c.status].label}</span>
          {canAttest ? (
            <button onClick={() => setOpen(!open)} className="text-xs text-primary hover:underline">
              {c.manual ? "Attester" : "Déclarer"}
            </button>
          ) : null}
        </div>
      </div>
      {open ? (
        <div className="mt-3 grid gap-2 rounded-md bg-muted/40 p-3 md:grid-cols-2">
          <select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })} className={inputClass}>
            {c.manual ? (
              <>
                <option value="compliant">Conforme</option>
                <option value="partial">Partiel</option>
                <option value="non_compliant">Non conforme</option>
              </>
            ) : null}
            <option value="not_applicable">Non applicable</option>
          </select>
          <input type="date" value={form.reviewBy} onChange={(e) => setForm({ ...form, reviewBy: e.target.value })} className={inputClass} title="À revoir le (défaut : dans un an)" />
          <input placeholder="Lien vers la preuve (https://…)" value={form.evidenceUrl} onChange={(e) => setForm({ ...form, evidenceUrl: e.target.value })} className={`${inputClass} md:col-span-2`} />
          <textarea placeholder="Commentaire (périmètre, justification)" value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} rows={2} className={`${inputClass} md:col-span-2`} />
          <div className="flex items-center gap-2 md:col-span-2">
            <button onClick={() => void save()} className="rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90">Enregistrer</button>
            {!c.manual ? <span className="text-xs text-muted-foreground">Un contrôle mesuré automatiquement ne peut être que déclaré non applicable.</span> : null}
            {message ? <span className="text-xs text-destructive">{message}</span> : null}
          </div>
        </div>
      ) : null}
    </li>
  );
}
