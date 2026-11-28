"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError, apiDownload, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, SeverityBadge } from "@/components/ui";
import type { MemberRow, Severity } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";

interface IncidentRow {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  mitre: string[];
  ruleCode: string | null;
  assigneeId: string | null;
  firstEventAt: string;
  lastEventAt: string;
  eventCount: number;
}

interface TimelineEntry {
  at: string;
  kind: string;
  actor?: string | null;
  text: string;
  data?: Record<string, unknown>;
}

interface IncidentDetail {
  incident: IncidentRow & { timeline: TimelineEntry[]; resolution: string | null; eventIds: string[] };
  events: { id: string; eventTime: string; source: string; eventType: string; outcome: string | null; sourceIp: string | null; destinationPort: number | null; userRef: string | null; hostRef: string | null; message: string | null }[];
  rule: { code: string; name: string; playbook: string | null; mitre: string[] } | null;
}

interface RuleRow {
  code: string;
  name: string;
  severity: Severity;
  mitre: string[];
  builtin: boolean;
  enabled: boolean;
  definition: { kind: string };
}

const STATUS: Record<string, string> = {
  open: "Ouvert",
  investigating: "En analyse",
  contained: "Contenu",
  closed: "Clos",
  false_positive: "Faux positif",
};

const ERRORS: Record<string, string> = {
  resolution_required: "Indiquez la conclusion avant de clore.",
  no_tracker_connected: "Connectez Linear ou Jira dans Intégrations.",
  target_required: "Choisissez la cible de l'action.",
  target_not_found: "Cible introuvable.",
  cannot_disable_owner: "Un owner ne peut pas être désactivé par cette action.",
  cannot_target_self: "Vous ne pouvez pas vous viser vous-même.",
  action_failed: "L'action a échoué côté outil externe.",
  forbidden: "Rôle Analyste SOC ou supérieur requis.",
};
const errorText = (err: unknown) => (err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible.") : "Action impossible.");
const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

const RULE_KIND: Record<string, string> = {
  single: "événement",
  threshold: "seuil",
  distinct: "valeurs distinctes",
  sequence: "séquence",
  novelty: "comportement : jamais vu",
  spike: "comportement : pic",
};

export default function IncidentsPage() {
  return (
    <Shell>
      <Incidents />
    </Shell>
  );
}

function Incidents() {
  const session = getSession();
  const canWork = ["owner", "admin", "security_manager", "soc_analyst"].includes(session?.role ?? "");
  const canRules = ["owner", "admin", "security_manager"].includes(session?.role ?? "");
  const [status, setStatus] = useState("active");
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [rules, setRules] = useState<RuleRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [i, r] = await Promise.all([
        api<{ incidents: IncidentRow[] }>(`/api/v1/incidents?status=${status}`),
        api<{ rules: RuleRow[] }>("/api/v1/detection-rules"),
      ]);
      setIncidents(i.incidents);
      setRules(r.rules);
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403 ? "Accès réservé aux rôles SOC, sécurité, audit et lecture." : "Impossible de charger les incidents.");
    }
  }, [status]);

  const open = useCallback(async (id: string) => {
    try {
      setDetail(await api<IncidentDetail>(`/api/v1/incidents/${id}`));
    } catch (err) {
      setError(errorText(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    api<{ members: MemberRow[] }>("/api/v1/organization/members").then((r) => setMembers(r.members.filter((m) => m.active))).catch(() => undefined);
    const id = new URLSearchParams(window.location.search).get("id");
    if (id) void open(id);
  }, [open]);

  const name = (id: string | null | undefined) => (id ? (members.find((m) => m.id === id)?.name ?? "—") : "—");

  async function toggleRule(r: RuleRow) {
    try {
      await api(`/api/v1/detection-rules/${encodeURIComponent(r.code)}`, { method: "PATCH", body: JSON.stringify({ enabled: !r.enabled }) });
      void load();
    } catch (err) {
      setError(errorText(err));
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Incidents</h1>
        <p className="text-sm text-muted-foreground">
          Les événements reçus (IdP, WAF, CloudTrail, applications…) sont analysés par des règles de détection mappées sur
          MITRE ATT&amp;CK. Une même attaque qui continue enrichit l&apos;incident existant. Les actions qui coupent un accès
          passent toujours par une approbation humaine.
        </p>
      </header>
      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}

      <div className="grid gap-6 xl:grid-cols-[1fr_460px]">
        <Card className="overflow-x-auto">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <h2 className="font-semibold">Incidents</h2>
            <select value={status} onChange={(e) => setStatus(e.target.value)} className={`${inputClass} py-1`}>
              <option value="active">En cours</option>
              <option value="all">Tous</option>
              {Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          <table className="w-full text-sm">
            <tbody>
              {incidents.map((i) => (
                <tr key={i.id} onClick={() => void open(i.id)} className={`cursor-pointer border-b border-border/60 hover:bg-muted/40 ${detail?.incident.id === i.id ? "bg-muted/60" : ""}`}>
                  <td className="px-4 py-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={i.severity} />
                      <span className="font-medium">{i.title}</span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {i.ruleCode ?? "manuel"} · {i.mitre.join(", ") || "—"} · {i.eventCount} événement(s)
                    </p>
                  </td>
                  <td className="px-4 py-2 text-xs text-muted-foreground">{STATUS[i.status] ?? i.status}</td>
                  <td className="px-4 py-2 text-xs text-muted-foreground">{name(i.assigneeId)}</td>
                  <td className="px-4 py-2 text-xs text-muted-foreground">{formatDate(i.lastEventAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!incidents.length ? <p className="p-6 text-center text-sm text-muted-foreground">Aucun incident.</p> : null}
        </Card>

        <div className="space-y-6">
          {detail ? <IncidentView detail={detail} members={members} canWork={canWork} onChanged={(id) => { void open(id); void load(); }} onError={setError} name={name} /> : (
            <Card className="p-5 text-sm text-muted-foreground">Sélectionnez un incident pour voir sa chronologie et y répondre.</Card>
          )}
          <IngestHelp />
        </div>
      </div>

      <Card className="overflow-x-auto">
        <div className="border-b border-border px-4 py-3">
          <h2 className="font-semibold">Règles de détection</h2>
          <p className="text-xs text-muted-foreground">Règles fournies par CodeGate et les vôtres (via l&apos;API). Une règle désactivée n&apos;ouvre plus d&apos;incident.</p>
        </div>
        <table className="w-full text-sm">
          <tbody>
            {rules.map((r) => (
              <tr key={r.code} className={`border-b border-border/60 ${r.enabled ? "" : "opacity-60"}`}>
                <td className="px-4 py-2 font-mono text-xs">{r.code}</td>
                <td className="px-4 py-2">{r.name}{r.builtin ? "" : <span className="ml-2 text-xs text-muted-foreground">(personnalisée)</span>}</td>
                <td className="px-4 py-2"><SeverityBadge severity={r.severity} /></td>
                <td className="px-4 py-2 text-xs text-muted-foreground">{r.mitre.join(", ")}</td>
                <td className="px-4 py-2 text-xs text-muted-foreground">{RULE_KIND[r.definition.kind] ?? r.definition.kind}</td>
                <td className="px-4 py-2 text-right">
                  {canRules ? (
                    <button onClick={() => void toggleRule(r)} className="text-xs text-primary hover:underline">{r.enabled ? "Désactiver" : "Activer"}</button>
                  ) : r.enabled ? "active" : "inactive"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

function IncidentView({ detail, members, canWork, onChanged, onError, name }: { detail: IncidentDetail; members: MemberRow[]; canWork: boolean; onChanged: (id: string) => void; onError: (m: string) => void; name: (id: string | null | undefined) => string }) {
  const i = detail.incident;
  const [note, setNote] = useState("");
  const [resolution, setResolution] = useState(i.resolution ?? "");
  const [target, setTarget] = useState("");
  const [info, setInfo] = useState<string | null>(null);

  async function patch(body: Record<string, unknown>) {
    try {
      await api(`/api/v1/incidents/${i.id}`, { method: "PATCH", body: JSON.stringify(body) });
      onChanged(i.id);
    } catch (err) {
      onError(errorText(err));
    }
  }

  async function action(name: string, needsTarget = false) {
    setInfo(null);
    try {
      if (name === "export_evidence") {
        await apiDownload(`/api/v1/incidents/${i.id}/actions`, { action: name }, `incident-${i.id}.json`);
      } else {
        const r = await api<{ done: boolean; approvalId?: string }>(`/api/v1/incidents/${i.id}/actions`, {
          method: "POST",
          body: JSON.stringify({ action: name, ...(needsTarget ? { target } : {}) }),
        });
        setInfo(r.done ? "Action effectuée." : "Demande envoyée : elle sera exécutée après approbation (page Approbations).");
      }
      onChanged(i.id);
    } catch (err) {
      onError(errorText(err));
    }
  }

  const active = ["open", "investigating", "contained"].includes(i.status);

  return (
    <Card className="space-y-4 p-5">
      <div>
        <div className="flex items-center gap-2">
          <SeverityBadge severity={i.severity} />
          <span className="text-xs text-muted-foreground">{STATUS[i.status] ?? i.status} · {i.mitre.join(", ")}</span>
        </div>
        <h2 className="mt-1 font-semibold">{i.title}</h2>
        <p className="text-xs text-muted-foreground">du {formatDate(i.firstEventAt)} au {formatDate(i.lastEventAt)} · responsable {name(i.assigneeId)}</p>
      </div>
      {detail.rule?.playbook ? (
        <div className="rounded-md bg-muted/50 p-3 text-sm">
          <p className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Premières vérifications</p>
          {detail.rule.playbook}
        </div>
      ) : null}

      {canWork ? (
        <div className="space-y-2 border-t border-border pt-4">
          <div className="flex flex-wrap gap-2">
            <select value={i.assigneeId ?? ""} onChange={(e) => void patch({ assigneeId: e.target.value || null })} className={`${inputClass} py-1`}>
              <option value="">Non assigné</option>
              {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
            </select>
            {i.status === "open" ? <Btn onClick={() => void patch({ status: "investigating" })}>Prendre en charge</Btn> : null}
            {active && i.status !== "contained" ? <Btn onClick={() => void patch({ status: "contained" })}>Marquer contenu</Btn> : null}
          </div>
          {active ? (
            <div className="flex flex-wrap gap-2">
              <input value={resolution} onChange={(e) => setResolution(e.target.value)} placeholder="Conclusion (obligatoire pour clore)" className={`${inputClass} flex-1 py-1`} />
              <Btn disabled={resolution.trim().length < 3} onClick={() => void patch({ status: "closed", resolution: resolution.trim() })}>Clore</Btn>
              <Btn disabled={resolution.trim().length < 3} onClick={() => void patch({ status: "false_positive", resolution: resolution.trim() })}>Faux positif</Btn>
            </div>
          ) : (
            <Btn onClick={() => void patch({ status: "open" })}>Rouvrir</Btn>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-muted-foreground">Répondre :</span>
            <Btn onClick={() => void action("notify_slack")}>Alerter sur Slack</Btn>
            <Btn onClick={() => void action("create_ticket")}>Créer un ticket</Btn>
            <Btn onClick={() => void action("export_evidence")}>Exporter les preuves</Btn>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select value={target} onChange={(e) => setTarget(e.target.value)} className={`${inputClass} py-1`}>
              <option value="">Membre CodeGate visé…</option>
              {members.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.email})</option>)}
            </select>
            <Btn disabled={!target} onClick={() => void action("disable_member", true)}>Désactiver (sous approbation)</Btn>
          </div>
          {info ? <p className="text-xs text-muted-foreground">{info}</p> : null}
          <p className="text-xs text-muted-foreground">
            Bloquer une adresse ou isoler une machine se fait dans vos outils (pare-feu, WAF, EDR) : CodeGate n&apos;agit pas sur des
            systèmes qu&apos;il n&apos;opère pas.
          </p>
        </div>
      ) : null}

      <div>
        <p className="mb-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">Chronologie</p>
        <ol className="space-y-2 border-l border-border pl-3 text-sm">
          {i.timeline.map((t, k) => (
            <li key={k}>
              <span className="text-xs text-muted-foreground">{new Date(t.at).toLocaleString("fr-FR")} · {t.kind}{t.actor ? ` · ${name(t.actor)}` : ""}</span>
              <p>{t.text}</p>
            </li>
          ))}
        </ol>
        {canWork ? (
          <div className="mt-2 flex gap-2">
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Ajouter une note" className={`${inputClass} flex-1 py-1`} />
            <Btn
              disabled={!note.trim()}
              onClick={async () => {
                try {
                  await api(`/api/v1/incidents/${i.id}/notes`, { method: "POST", body: JSON.stringify({ text: note.trim() }) });
                  setNote("");
                  onChanged(i.id);
                } catch (err) {
                  onError(errorText(err));
                }
              }}
            >
              Ajouter
            </Btn>
          </div>
        ) : null}
      </div>

      <div>
        <p className="mb-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">Événements ({detail.events.length})</p>
        <ul className="max-h-64 space-y-1 overflow-y-auto font-mono text-xs">
          {detail.events.map((e) => (
            <li key={e.id}>
              {new Date(e.eventTime).toLocaleTimeString("fr-FR")} {e.source} {e.eventType}
              {e.outcome ? ` ${e.outcome}` : ""}
              {e.sourceIp ? ` from ${e.sourceIp}` : ""}
              {e.userRef ? ` user ${e.userRef}` : ""}
              {e.destinationPort != null ? ` port ${e.destinationPort}` : ""}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function Btn({ children, onClick, disabled }: { children: React.ReactNode; onClick: () => void; disabled?: boolean }) {
  return (
    <button onClick={onClick} disabled={disabled} className="rounded-md border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50">
      {children}
    </button>
  );
}

function IngestHelp() {
  return (
    <Card className="space-y-2 p-5 text-sm">
      <h2 className="font-semibold">Envoyer des événements</h2>
      <p className="text-xs text-muted-foreground">
        Avec une clé d&apos;API en écriture (Clés d&apos;API), envoyez vos journaux par lots de 1 000 au plus. Formats acceptés : CodeGate,
        export AWS CloudTrail (<code>{"{ Records: [...] }"}</code>), Elastic Common Schema. Les champs ressemblant à des secrets sont
        masqués à la réception ; les événements sont conservés 90 jours.
      </p>
      <pre className="overflow-x-auto rounded bg-muted p-2 text-xs">{`POST /api/v1/events
Authorization: Bearer cgk_…
{ "format": "codegate", "payload": { "events": [
  { "timestamp": "2026-11-28T10:00:00Z", "source": "app",
    "type": "authentication_failed", "sourceIp": "203.0.113.7",
    "user": "ana@acme.io" } ] } }`}</pre>
    </Card>
  );
}
