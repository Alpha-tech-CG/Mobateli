"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, getSession } from "@/lib/api";
import { Shell } from "@/components/shell";
import { Card, SeverityBadge } from "@/components/ui";
import type { ScanTargetRow, Severity, WebFindingRow, WebScanDetail } from "@/lib/types";
import { formatDate } from "@/lib/hub-labels";

const inputClass =
  "rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";

const ERRORS: Record<string, string> = {
  target_exists: "Cette origine est déjà déclarée.",
  verification_not_found: "Preuve introuvable : vérifiez l'enregistrement DNS ou le fichier, puis réessayez (le DNS peut mettre quelques minutes).",
  target_not_verified: "Prouvez d'abord que ce site vous appartient.",
  outside_scan_window: "Hors de la fenêtre de scan autorisée pour cette cible.",
  scan_in_progress: "Un scan est déjà en cours sur cette cible.",
  https_required: "HTTPS uniquement.",
  private_address: "Cette adresse résout vers un réseau privé : refusé.",
  unresolvable_host: "Ce nom d'hôte ne résout pas.",
  ct_unavailable: "Les journaux Certificate Transparency (crt.sh) ne répondent pas ; réessayez plus tard.",
  yaml_not_supported: "Seuls les documents OpenAPI au format JSON sont acceptés.",
  invalid_json: "Le document n'est pas du JSON valide.",
  not_openapi: "Ce document n'est pas un OpenAPI / Swagger.",
  no_paths: "Le document ne décrit aucune route.",
  document_too_large: "Document trop volumineux (2 Mo maximum).",
  forbidden: "Rôle Owner, Admin, Security Manager ou DevOps requis.",
  mfa_enrollment_required: "Activez d'abord la MFA (Sécurité du compte).",
  validation_error: "Valeur refusée : vérifiez l'origine (https://hôte, sans chemin).",
  not_zap_report: "Ce fichier n'est pas un rapport ZAP au format JSON (traditional-json).",
  no_site: "Le rapport ZAP ne contient aucun site.",
  origin_mismatch: "Le rapport ZAP porte sur un autre site que cette cible : rien n'a été importé.",
};
const errorText = (err: unknown) => (err instanceof ApiError ? (ERRORS[err.code] ?? "Action impossible.") : "Action impossible.");

const STATUS: Record<WebScanDetail["status"], string> = {
  queued: "en attente",
  running: "en cours",
  done: "terminé",
  stopped: "arrêté",
  failed: "échec",
};
const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function WebTargetsPage() {
  return (
    <Shell>
      <WebShield />
    </Shell>
  );
}

function WebShield() {
  const session = getSession();
  const canManage = ["owner", "admin", "security_manager", "devops"].includes(session?.role ?? "");
  const [targets, setTargets] = useState<ScanTargetRow[]>([]);
  const [scan, setScan] = useState<WebScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await api<{ targets: ScanTargetRow[] }>("/api/v1/scan-targets");
      setTargets(r.targets);
    } catch {
      setError("Impossible de charger les cibles.");
    } finally {
      setLoaded(true);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [load]);

  const follow = useCallback(
    (scanId: string) => {
      if (timer.current) clearTimeout(timer.current);
      const tick = async () => {
        try {
          const r = await api<{ scan: WebScanDetail }>(`/api/v1/web-scans/${scanId}`);
          setScan(r.scan);
          if (r.scan.status === "queued" || r.scan.status === "running") timer.current = setTimeout(tick, 1500);
          else void load();
        } catch {
          timer.current = setTimeout(tick, 3000);
        }
      };
      void tick();
    },
    [load],
  );

  async function action(fn: () => Promise<unknown>, ok?: string) {
    setError(null);
    setNotice(null);
    try {
      await fn();
      if (ok) setNotice(ok);
      await load();
    } catch (err) {
      setError(errorText(err));
    }
  }

  const running = scan && (scan.status === "queued" || scan.status === "running");

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold">Applications web</h1>
        <p className="text-sm text-muted-foreground">
          Contrôle passif de vos sites et API : en-têtes de sécurité, cookies, CORS, redirection HTTPS, TLS et certificats,
          fichiers sensibles exposés (.env, .git, sauvegardes), document OpenAPI. Uniquement sur un site dont vous avez
          prouvé la propriété ; quelques dizaines de requêtes GET espacées, aucune charge utile, aucun formulaire soumis.
        </p>
        <p className="mt-2 text-sm text-muted-foreground">
          Le <strong>scan actif</strong> (DAST léger) envoie en plus des marqueurs inertes dans les paramètres des routes GET
          (XSS réfléchie, erreur SQL, redirection ouverte) — toujours en GET, sans formulaire ni écriture. Il démarre
          directement sur une cible de staging ou de développement ; sur toute autre cible, il attend l&apos;approbation
          d&apos;un Owner, Admin ou Security Manager. Pour un test complet, lancez OWASP ZAP de votre côté et importez son
          rapport JSON.
        </p>
      </header>

      {error ? <Card className="p-4 text-sm text-destructive">{error}</Card> : null}
      {notice ? <Card className="p-4 text-sm">{notice}</Card> : null}

      {canManage ? <AddTarget onDone={(m) => void action(async () => undefined, m)} onError={setError} /> : null}

      <div className="space-y-4">
        {targets.map((t) => (
          <Card key={t.id} className="space-y-3 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-semibold">{t.name}</h2>
                <p className="font-mono text-xs text-muted-foreground">{t.origin}</p>
                <p className="text-xs text-muted-foreground">
                  {t.environment}
                  {t.windowStartHour != null ? ` · fenêtre ${t.windowStartHour} h–${t.windowEndHour} h UTC` : ""} · {t.maxRequests} requêtes max
                  {t.openapiPath ? ` · OpenAPI ${t.openapiPath}` : ""}
                </p>
              </div>
              <div className="text-right text-xs text-muted-foreground">
                {t.verifiedAt ? (
                  <span className="text-success">Propriété vérifiée le {formatDate(t.verifiedAt)}</span>
                ) : (
                  <span className="text-warning">Propriété non vérifiée</span>
                )}
                {t.lastScan ? (
                  <p>
                    Dernier scan : {STATUS[t.lastScan.status as WebScanDetail["status"]] ?? t.lastScan.status}
                    {t.lastScan.score != null ? ` · ${t.lastScan.score}/100` : ""} · {formatDate(t.lastScan.createdAt)}
                  </p>
                ) : null}
              </div>
            </div>

            {!t.verifiedAt && t.verificationToken ? (
              <div className="rounded-md bg-muted/50 p-3 text-sm">
                <p className="mb-1 font-medium">Prouvez que ce site vous appartient (au choix) :</p>
                <ul className="list-disc space-y-1 pl-5 text-xs">
                  <li>
                    Enregistrement DNS TXT <code className="font-mono">_codegate-verification.{new URL(t.origin).hostname}</code> ={" "}
                    <code className="font-mono">codegate-verification={t.verificationToken}</code>
                  </li>
                  <li>
                    ou fichier <code className="font-mono">{t.origin}/.well-known/codegate-verification.txt</code> contenant{" "}
                    <code className="font-mono">{t.verificationToken}</code>
                  </li>
                </ul>
              </div>
            ) : null}

            {canManage ? (
              <div className="flex flex-wrap gap-2">
                {!t.verifiedAt ? (
                  <Btn onClick={() => void action(() => api(`/api/v1/scan-targets/${t.id}/verify`, { method: "POST" }), "Propriété vérifiée.")}>Vérifier la propriété</Btn>
                ) : (
                  <>
                    <Btn
                      primary
                      disabled={!!running}
                      onClick={() =>
                        void action(async () => {
                          const r = await api<{ scanId: string }>(`/api/v1/scan-targets/${t.id}/scans`, { method: "POST" });
                          follow(r.scanId);
                        })
                      }
                    >
                      Lancer un scan passif
                    </Btn>
                    <Btn
                      disabled={!!running}
                      onClick={() => {
                        const production = t.environment !== "staging" && t.environment !== "development";
                        const text = production
                          ? `Scan actif sur ${t.origin} (environnement ${t.environment}) : la demande part en approbation. Continuer ?`
                          : `Scan actif sur ${t.origin} : des marqueurs inertes seront envoyés dans les paramètres GET (${t.maxRequests} requêtes max). Continuer ?`;
                        if (!confirm(text)) return;
                        void action(async () => {
                          const r = await api<{ scanId?: string; approvalId?: string }>(`/api/v1/scan-targets/${t.id}/active-scans`, { method: "POST" });
                          if (r.scanId) follow(r.scanId);
                          else setNotice("Demande envoyée : le scan actif démarrera dès qu'un Owner, Admin ou Security Manager l'approuve (page Approbations, 24 h).");
                        });
                      }}
                    >
                      Scan actif (DAST léger)
                    </Btn>
                    <ZapImport targetId={t.id} onDone={(m) => void action(async () => undefined, m)} onError={(m) => setError(m)} />
                    <Btn
                      onClick={() =>
                        void action(async () => {
                          const r = await api<{ found: number; added: number }>(`/api/v1/scan-targets/${t.id}/discover`, { method: "POST" });
                          setNotice(`${r.found} sous-domaine(s) trouvé(s) dans les journaux Certificate Transparency, ${r.added} nouveau(x) dans l'inventaire (non vérifiés, jamais scannés automatiquement).`);
                        })
                      }
                    >
                      Découvrir les sous-domaines
                    </Btn>
                  </>
                )}
                {t.lastScan ? <Btn onClick={() => follow(t.lastScan!.id)}>Voir le dernier scan</Btn> : null}
                <Btn
                  danger
                  onClick={() => {
                    if (confirm("Retirer cette cible et ses résultats ?")) void action(() => api(`/api/v1/scan-targets/${t.id}`, { method: "DELETE" }));
                  }}
                >
                  Retirer
                </Btn>
              </div>
            ) : null}
          </Card>
        ))}
        {loaded && !targets.length ? <Card className="p-6 text-center text-sm text-muted-foreground">Aucune cible déclarée.</Card> : null}
      </div>

      {scan ? (
        <ScanView
          scan={scan}
          canManage={canManage}
          onStop={() => void action(() => api(`/api/v1/web-scans/${scan.id}/stop`, { method: "POST" }), "Arrêt demandé : le scan s'arrête avant sa prochaine requête.")}
        />
      ) : null}

      <OpenApiCard />
    </div>
  );
}

function Btn({ children, onClick, disabled, primary, danger }: { children: React.ReactNode; onClick: () => void; disabled?: boolean; primary?: boolean; danger?: boolean }) {
  const tone = primary
    ? "bg-primary text-primary-foreground hover:opacity-90"
    : danger
      ? "border border-border text-destructive hover:bg-muted"
      : "border border-border hover:bg-muted";
  return (
    <button onClick={onClick} disabled={disabled} className={`rounded-md px-3 py-1.5 text-xs font-medium disabled:opacity-50 ${tone}`}>
      {children}
    </button>
  );
}

function AddTarget({ onDone, onError }: { onDone: (msg: string) => void; onError: (msg: string) => void }) {
  const [form, setForm] = useState({ name: "", origin: "https://", environment: "production", openapiPath: "", start: "", end: "" });

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      const r = await api<{ target: ScanTargetRow }>("/api/v1/scan-targets", {
        method: "POST",
        body: JSON.stringify({
          name: form.name.trim(),
          origin: form.origin.trim(),
          environment: form.environment,
          openapiPath: form.openapiPath.trim() || null,
          windowStartHour: form.start === "" ? null : Number(form.start),
          windowEndHour: form.end === "" ? null : Number(form.end),
        }),
      });
      setForm({ ...form, name: "", origin: "https://", openapiPath: "" });
      onDone(r.target.verifiedAt ? "Cible ajoutée — sa propriété était déjà prouvée (BruteForce Shield)." : "Cible ajoutée : prouvez maintenant sa propriété.");
    } catch (err) {
      onError(errorText(err));
    }
  }

  return (
    <Card className="p-5">
      <h2 className="mb-3 font-semibold">Déclarer un site ou une API</h2>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-3">
        <input required maxLength={120} placeholder="Nom (ex. Application client)" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputClass} />
        <input required placeholder="https://app.example.com" value={form.origin} onChange={(e) => setForm({ ...form, origin: e.target.value })} className={`${inputClass} font-mono`} />
        <select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })} className={inputClass}>
          <option value="production">production</option>
          <option value="staging">staging</option>
          <option value="development">development</option>
        </select>
        <input placeholder="Chemin OpenAPI (facultatif, ex. /openapi.json)" value={form.openapiPath} onChange={(e) => setForm({ ...form, openapiPath: e.target.value })} className={`${inputClass} font-mono`} />
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          Fenêtre UTC
          <input type="number" min={0} max={23} placeholder="début" value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} className={`${inputClass} w-20`} />
          <input type="number" min={0} max={23} placeholder="fin" value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} className={`${inputClass} w-20`} />
        </div>
        <button className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90">Ajouter</button>
      </form>
    </Card>
  );
}

function ZapImport({ targetId, onDone, onError }: { targetId: string; onDone: (msg: string) => void; onError: (msg: string) => void }) {
  const [busy, setBusy] = useState(false);
  async function upload(file: File) {
    setBusy(true);
    try {
      if (file.size > 20_000_000) throw new Error("too_large");
      const r = await api<{ alerts: number; ignored: number; created: number; fixed: number }>(`/api/v1/scan-targets/${targetId}/zap-import`, {
        method: "POST",
        body: JSON.stringify({ report: await file.text() }),
      });
      onDone(`Rapport ZAP importé : ${r.alerts} alerte(s) retenue(s), ${r.ignored} ignorée(s) (informatives, faux positifs ou autre site) · ${r.created} nouvelle(s), ${r.fixed} corrigée(s) depuis le dernier import.`);
    } catch (err) {
      onError(err instanceof Error && err.message === "too_large" ? "Rapport trop volumineux (20 Mo maximum)." : errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <label className={`cursor-pointer rounded-md border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted/50 ${busy ? "opacity-50" : ""}`}>
      {busy ? "Import…" : "Importer un rapport ZAP"}
      <input
        type="file"
        accept="application/json,.json"
        className="sr-only"
        disabled={busy}
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) void upload(f);
        }}
      />
    </label>
  );
}

function ScanView({ scan, canManage, onStop }: { scan: WebScanDetail; canManage: boolean; onStop: () => void }) {
  const running = scan.status === "queued" || scan.status === "running";
  const findings = [...(scan.findings ?? [])].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  return (
    <Card className="space-y-4 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="font-semibold">
            Scan {scan.mode === "active" ? "actif" : "passif"} de {scan.target.name}
          </h2>
          <p className="text-xs text-muted-foreground">
            {STATUS[scan.status]} · {scan.requests} requête(s) · démarré le {formatDate(scan.createdAt)}
            {scan.error ? ` · ${scan.error}` : ""}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {scan.score != null ? <span className="font-mono text-2xl font-semibold">{scan.score}/100</span> : null}
          {running && canManage ? (
            <button onClick={onStop} className="rounded-md border border-destructive px-3 py-1.5 text-xs font-medium text-destructive hover:bg-destructive/10">
              Arrêter le scan
            </button>
          ) : null}
        </div>
      </div>
      {running ? <p className="text-sm text-muted-foreground">Scan en cours…</p> : null}
      {!running && !findings.length && scan.status === "done" ? <p className="text-sm text-success">{scan.mode === "active" ? "Aucune injection détectée par les tests actifs légers (ce n'est pas un test d'intrusion complet)." : "Aucun problème détecté par les contrôles passifs."}</p> : null}
      <ul className="space-y-3">
        {findings.map((f: WebFindingRow, i) => (
          <li key={`${f.checkId}-${f.subject ?? i}`} className="rounded-md border border-border p-3 text-sm">
            <div className="flex items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <span className="font-medium">{f.title}</span>
            </div>
            <p className="mt-1 text-muted-foreground">{f.detail}</p>
            {f.evidence ? <p className="mt-1 break-words font-mono text-xs">{f.evidence}</p> : null}
            <p className="mt-1">
              <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">À faire · </span>
              {f.recommendation}
            </p>
          </li>
        ))}
      </ul>
      {!running && scan.status === "done" ? (
        <p className="text-xs text-muted-foreground">Les problèmes trouvés sont aussi suivis dans Vulnérabilités, avec priorité, responsable et échéance.</p>
      ) : null}
    </Card>
  );
}

function OpenApiCard() {
  const [doc, setDoc] = useState("");
  const [result, setResult] = useState<{ operations: number; anonymous: number; score: number; findings: WebFindingRow[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setError(null);
    setResult(null);
    try {
      setResult(await api("/api/v1/openapi/analyze", { method: "POST", body: JSON.stringify({ document: doc }) }));
    } catch (err) {
      setError(errorText(err));
    }
  }

  return (
    <Card className="space-y-3 p-5">
      <div>
        <h2 className="font-semibold">Analyser un document OpenAPI</h2>
        <p className="text-xs text-muted-foreground">
          Collez ou chargez un OpenAPI 3 / Swagger 2 au format JSON : opérations sans authentification, routes
          d&apos;administration exposées, serveurs en HTTP, clé d&apos;API dans l&apos;URL, champs sans limite. Le document est lu, jamais
          appelé ni conservé.
        </p>
      </div>
      <input
        type="file"
        accept=".json,application/json"
        className="block text-sm"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (file) setDoc(await file.text());
        }}
      />
      <textarea value={doc} onChange={(e) => setDoc(e.target.value)} rows={5} placeholder='{"openapi": "3.0.0", "paths": {…}}' className={`${inputClass} w-full font-mono text-xs`} />
      <button disabled={doc.trim().length < 2} onClick={() => void run()} className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50">
        Analyser
      </button>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {result ? (
        <div className="space-y-2 text-sm">
          <p>
            {result.operations} opération(s), dont {result.anonymous} sans authentification · score {result.score}/100
          </p>
          {result.findings.length ? (
            <ul className="space-y-2">
              {result.findings.map((f) => (
                <li key={f.checkId + (f.subject ?? "")} className="rounded-md border border-border p-3">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-medium">{f.title}</span>
                  </div>
                  <p className="mt-1 text-muted-foreground">{f.detail}</p>
                  {f.evidence ? <p className="mt-1 break-words font-mono text-xs">{f.evidence}</p> : null}
                  <p className="mt-1">{f.recommendation}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-success">Aucun problème détecté.</p>
          )}
        </div>
      ) : null}
    </Card>
  );
}
