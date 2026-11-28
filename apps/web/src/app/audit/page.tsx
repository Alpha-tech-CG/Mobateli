"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Download, FileSignature } from "lucide-react";
import { api, apiDownload } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, PageHeader, Button, Notice, Th } from "@/components/ui";
import type { AuditEvent } from "@/lib/types";

interface IssuedReport {
  id: string;
  kind: string;
  subjectLabel: string | null;
  createdAt: string;
}

const KIND_LABELS: Record<string, string> = {
  organization: "Audit de l'organisation",
  pull_request: "Pull request",
  repository_scan: "Audit de dépôt",
  server: "Serveur",
  bruteforce: "Brute force",
  backup: "Sauvegarde",
};

export default function AuditPage() {
  return (
    <Shell>
      <Audit />
    </Shell>
  );
}

function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [reports, setReports] = useState<IssuedReport[]>([]);

  function loadReports() {
    api<{ reports: IssuedReport[] }>("/api/v1/reports")
      .then((r) => setReports(r.reports))
      .catch(() => {});
  }

  useEffect(() => {
    api<{ events: AuditEvent[] }>("/api/v1/audit-events")
      .then((r) => setEvents(r.events))
      .catch(() => setError("Impossible de charger le journal d'audit."));
    loadReports();
  }, []);

  async function exportAs(format: "json" | "csv" | "pdf") {
    setBusy(format);
    try {
      const stamp = new Date().toISOString().slice(0, 10);
      const name = format === "pdf" ? `codegate-rapport-audit-${stamp}.pdf` : `codegate-evidence-${stamp}.${format}`;
      await apiDownload("/api/v1/audit/export", { format }, name);
      if (format === "pdf") loadReports();
    } catch {
      setError("Export impossible.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div>
      <PageHeader
        title="Audit"
        description="Journal immuable des décisions. Exportez le dossier de preuves."
        actions={(["json", "csv", "pdf"] as const).map((f) => (
          <Button
            key={f}
            variant={f === "pdf" ? "primary" : "secondary"}
            onClick={() => void exportAs(f)}
            disabled={busy !== null}
          >
            {f === "pdf" ? <FileSignature className="size-4" aria-hidden /> : <Download className="size-4" aria-hidden />}
            {busy === f ? "…" : f === "pdf" ? "Rapport PDF signé" : f.toUpperCase()}
          </Button>
        ))}
      />

      {error ? <Notice tone="error">{error}</Notice> : null}

      {reports.length ? (
        <section className="mb-6">
          <h2 className="mb-2 text-sm font-semibold">Rapports signés émis</h2>
          <Card>
            <ul className="divide-y divide-border text-sm">
              {reports.slice(0, 15).map((r) => (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                  <span>
                    <span className="font-medium">{KIND_LABELS[r.kind] ?? r.kind}</span>
                    {r.subjectLabel ? <span className="text-muted-foreground"> · {r.subjectLabel}</span> : null}
                    <span className="ml-2 font-mono text-xs text-muted-foreground">N° {r.id.slice(0, 8).toUpperCase()}</span>
                    <span className="text-muted-foreground"> · {new Date(r.createdAt).toLocaleString("fr-FR")}</span>
                  </span>
                  <Link href={`/verify/${r.id}`} className="text-xs text-primary hover:underline">
                    Page de vérification
                  </Link>
                </li>
              ))}
            </ul>
          </Card>
        </section>
      ) : null}

      <Card>
        <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted-foreground">
              <Th>Horodatage</Th>
              <Th>Acteur</Th>
              <Th>Action</Th>
              <Th>Ressource</Th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id} className="border-b border-border last:border-0 hover:bg-muted/50">
                <td className="px-4 py-2 font-mono text-xs text-muted-foreground">
                  {new Date(e.createdAt).toLocaleString("fr-FR")}
                </td>
                <td className="px-4 py-2 text-xs">{e.actorType}</td>
                <td className="px-4 py-2 font-mono text-xs">{e.action}</td>
                <td className="px-4 py-2 text-xs text-muted-foreground">{e.resourceType}</td>
              </tr>
            ))}
            {!events.length ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">
                  Aucun événement d&apos;audit.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
        </div>
      </Card>
    </div>
  );
}
