"use client";

import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError } from "@/lib/api";
import { Shell } from "@/components/shell";
import { useConfirm } from "@/components/confirm";
import { ReportButton } from "@/components/report-button";
import { Card, PageHeader, Notice } from "@/components/ui";
import type {
  BruteForcePolicy,
  BruteForceResult,
  BruteForceTarget,
  BruteForceTestRow,
} from "@/lib/types";

const inputClass =
  "w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";
const primaryButton =
  "cursor-pointer rounded-md bg-primary px-3 py-2 text-sm font-medium text-on-primary transition-colors duration-150 hover:opacity-90 disabled:opacity-50";
const secondaryButton =
  "cursor-pointer rounded-md border border-border px-3 py-2 text-sm transition-colors duration-150 hover:bg-muted disabled:opacity-50";

const RESULT_STYLE: Record<BruteForceResult, string> = {
  pass: "bg-success/15 text-success",
  warn: "bg-warning/15 text-warning",
  fail: "bg-destructive/15 text-destructive",
  pending: "bg-muted text-muted-foreground",
};
const RESULT_LABEL: Record<BruteForceResult, string> = {
  pass: "conforme",
  warn: "à renforcer",
  fail: "vulnérable",
  pending: "en cours",
};

const ERRORS: Record<string, string> = {
  target_not_verified: "La cible n'est pas encore vérifiée.",
  production_confirmation_required: "Confirmez explicitement le test sur la production.",
  test_quota_exceeded: "Limite de 10 tests par heure atteinte.",
  verification_not_found: "Preuve introuvable : vérifiez l'enregistrement DNS ou le fichier.",
  private_address: "Cette adresse pointe vers un réseau privé : refusée.",
  unresolvable_host: "Nom de domaine introuvable.",
  https_required: "HTTPS obligatoire.",
  validation_error: "Champs invalides.",
};
const errorText = (err: unknown, fallback: string) =>
  err instanceof ApiError ? (ERRORS[err.code] ?? fallback) : fallback;

export default function BruteForcePage() {
  return (
    <Shell>
      <BruteForce />
    </Shell>
  );
}

function BruteForce() {
  const [policies, setPolicies] = useState<BruteForcePolicy[]>([]);
  const [targets, setTargets] = useState<BruteForceTarget[]>([]);
  const [tests, setTests] = useState<BruteForceTestRow[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useCallback(() => {
    void api<{ policies: BruteForcePolicy[] }>("/api/v1/bruteforce/policies").then((r) =>
      setPolicies(r.policies),
    ).catch(() => setLoadError("Chargement impossible. Réessayez dans un instant."));
    void api<{ targets: BruteForceTarget[] }>("/api/v1/bruteforce/targets").then((r) =>
      setTargets(r.targets),
    ).catch(() => setLoadError("Chargement impossible. Réessayez dans un instant."));
    void api<{ tests: BruteForceTestRow[] }>("/api/v1/bruteforce/tests").then((r) =>
      setTests(r.tests),
    ).catch(() => setLoadError("Chargement impossible. Réessayez dans un instant."));
  }, []);
  useEffect(load, [load]);
  // A background test (OTP expiry) is running: refresh until it is done.
  const running = tests.some((t) => t.status === "running");
  useEffect(() => {
    if (!running) return;
    const id = setInterval(load, 15_000);
    return () => clearInterval(id);
  }, [running, load]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="BruteForce Shield"
        description={<>Vérifiez que vos endpoints de connexion résistent aux tentatives répétées. Tests uniquement sur des domaines dont vous avez prouvé la propriété, avec un compte de test, en faible volume (20 tentatives au plus ; rafales API plafonnées à 150 requêtes).</>}
      />

      {loadError ? <Notice tone="error">{loadError}</Notice> : null}

      <Card className="p-4 text-sm">
        <p className="font-medium">Votre accès à CodeGate est protégé</p>
        <p className="mt-1 text-muted-foreground">
          5 échecs en 10 min verrouillent le compte (5 min, puis délai doublé), 20 échecs bloquent
          l&apos;IP, 3 codes MFA faux bloquent le second facteur. Un CAPTCHA (Cloudflare Turnstile)
          est demandé dès le 3ᵉ échec quand il est configuré (seuil réglable par la politique
          « /api/v1/auth/login »). Réponses identiques que le compte existe ou non.
        </p>
      </Card>

      <TestRunner targets={targets} onDone={load} />
      <Results tests={tests} />
      <Targets targets={targets} onChange={load} />
      <Policies policies={policies} onChange={load} />
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <h2 className="text-sm font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted-foreground">{label}</span>
      {children}
    </label>
  );
}

// ── Lancer un test ──

const TEST_LABEL: Record<string, string> = {
  login_lockout: "Verrouillage",
  account_enumeration: "Énumération",
  otp: "Code OTP",
  reset_password: "Réinitialisation",
  distributed_attack: "Attaque distribuée",
  api_abuse: "Abus d'API",
  otp_expiry: "Expiration OTP",
};

const DEFAULT_ENDPOINT: Record<string, string> = {
  login_lockout: "/api/auth/login",
  account_enumeration: "/api/auth/login",
  otp: "/api/auth/verify-otp",
  reset_password: "/api/auth/forgot-password",
  distributed_attack: "/api/auth/login",
  api_abuse: "/api/v1/items",
  otp_expiry: "/api/auth/verify-otp",
};

const TEST_NOTE: Record<string, string> = {
  login_lockout: "Chaque tentative utilise un mot de passe aléatoire : le compte de test sera probablement verrouillé à la fin du test, c'est le résultat attendu.",
  account_enumeration: "Trois tentatives sur le compte de test et trois sur un compte inexistant, comparées entre elles.",
  otp: "Des codes faux aléatoires jusqu'au blocage (10 au plus). Avec un code valide tout juste reçu, CodeGate vérifie aussi qu'il ne sert qu'une fois. Le code et les champs supplémentaires sont envoyés, jamais enregistrés. Pour l'expiration, utilisez le test « Expiration OTP ».",
  reset_password: "Jusqu'à 8 demandes pour le compte de test (il recevra autant d'e-mails), comparées à un compte inexistant. Avec un jeton déjà utilisé, CodeGate vérifie qu'il est refusé ; s'il était accepté, le mot de passe du compte de test serait changé. Le jeton n'est jamais enregistré.",
  distributed_attack: "Des échecs sur le compte de test, répartis à tour de rôle sur plusieurs identités simulées (User-Agent différents). X-Forwarded-For n'est modifié que si vous déclarez la cible derrière un proxy qui lui fait confiance (adresses de documentation 203.0.113.x, à personne) ; sinon toutes les requêtes partent de l'IP de CodeGate, et le rapport le dit. Mesure si le compteur est lié au compte (OWASP).",
  api_abuse: "Une rafale cadencée (5 requêtes à la fois, 150 au plus) jusqu'à la première réponse 429 ; arrêt immédiat si la cible renvoie des erreurs. Avec une seconde clé, CodeGate vérifie que la limite est par clé. Les clés sont envoyées, jamais enregistrées (seul le nom de l'en-tête l'est).",
  otp_expiry: "Demandez un code neuf, ne l'utilisez pas, puis lancez le test : CodeGate attend le délai choisi (10 min au plus, en arrière-plan) et soumet le code une seule fois. Accepté après 5 min = validité trop longue. Le code n'est jamais enregistré.",
};

function TestRunner({ targets, onDone }: { targets: BruteForceTarget[]; onDone: () => void }) {
  const verified = targets.filter((t) => t.verifiedAt);
  const [form, setForm] = useState({
    targetId: "",
    testType: "login_lockout",
    endpoint: "/api/auth/login",
    testAccount: "",
    emailField: "email",
    passwordField: "password",
    maxAttempts: 12,
    codeField: "code",
    otpAccountField: "email",
    validCode: "",
    extraKey: "",
    extraValue: "",
    confirmEndpoint: "",
    tokenField: "token",
    usedToken: "",
    identities: 4,
    trustForwardedFor: false,
    apiMethod: "GET",
    burst: 120,
    authHeader: "",
    authValue: "",
    secondAuthValue: "",
    expiryMinutes: 5,
    confirmProduction: false,
  });
  const isOtp = form.testType === "otp" || form.testType === "otp_expiry";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const targetId = form.targetId || verified[0]?.id || "";
  const target = verified.find((t) => t.id === targetId);

  async function run(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const {
        validCode,
        extraKey,
        extraValue,
        confirmEndpoint,
        usedToken,
        authHeader,
        authValue,
        secondAuthValue,
        expiryMinutes,
        testAccount,
        ...base
      } = form;
      // Optional fields are sent only when filled in.
      const payload = {
        ...base,
        targetId,
        ...(form.testType === "api_abuse" ? {} : { testAccount }),
        expiryDelaySeconds: expiryMinutes * 60,
        ...(authHeader.trim() ? { authHeader: authHeader.trim() } : {}),
        ...(authValue ? { authValue } : {}),
        ...(secondAuthValue ? { secondAuthValue } : {}),
        ...(validCode.trim() ? { validCode: validCode.trim() } : {}),
        ...(extraKey.trim() ? { extraFields: { [extraKey.trim()]: extraValue } } : {}),
        ...(confirmEndpoint.trim() ? { confirmEndpoint: confirmEndpoint.trim() } : {}),
        ...(usedToken.trim() ? { usedToken: usedToken.trim() } : {}),
      };
      await api("/api/v1/bruteforce/tests", { method: "POST", body: JSON.stringify(payload) });
      onDone();
    } catch (err) {
      setError(errorText(err, "Le test n'a pas pu être lancé."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="Lancer un test autorisé">
      <Card className="p-4">
        {!verified.length ? (
          <p className="text-sm text-muted-foreground">
            Ajoutez et vérifiez d&apos;abord une cible (section « Cibles » ci-dessous).
          </p>
        ) : (
          <form onSubmit={run} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Cible vérifiée">
                <select
                  value={targetId}
                  onChange={(e) => setForm({ ...form, targetId: e.target.value })}
                  className={inputClass}
                >
                  {verified.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} — {t.origin} ({t.environment})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Type de test">
                <select
                  value={form.testType}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      testType: e.target.value,
                      // Follow the type unless the user typed their own endpoint.
                      endpoint: Object.values(DEFAULT_ENDPOINT).includes(form.endpoint) ? DEFAULT_ENDPOINT[e.target.value]! : form.endpoint,
                    })
                  }
                  className={inputClass}
                >
                  <option value="login_lockout">Verrouillage du login</option>
                  <option value="account_enumeration">Énumération de comptes</option>
                  <option value="otp">Code OTP (2FA)</option>
                  <option value="reset_password">Réinitialisation du mot de passe</option>
                  <option value="distributed_attack">Attaque distribuée (plusieurs identités)</option>
                  <option value="api_abuse">Abus d&apos;API (limitation de débit)</option>
                  <option value="otp_expiry">Expiration du code OTP</option>
                </select>
              </Field>
              <Field
                label={
                  isOtp
                    ? "Endpoint de vérification du code (POST JSON)"
                    : form.testType === "reset_password"
                      ? "Endpoint de demande de réinitialisation (POST JSON)"
                      : form.testType === "api_abuse"
                        ? "Endpoint d'API à solliciter"
                        : "Endpoint de connexion (POST JSON)"
                }
              >
                <input
                  required
                  value={form.endpoint}
                  onChange={(e) => setForm({ ...form, endpoint: e.target.value })}
                  className={`${inputClass} font-mono`}
                />
              </Field>
              {form.testType !== "api_abuse" ? (
                <Field label="Compte de test dédié (jamais un vrai utilisateur)">
                  <input
                    required
                    value={form.testAccount}
                    onChange={(e) => setForm({ ...form, testAccount: e.target.value })}
                    placeholder="qa-bruteforce@votre-domaine.com"
                    className={inputClass}
                  />
                </Field>
              ) : null}
              {form.testType === "api_abuse" ? (
                <>
                  <Field label="Méthode / taille de la rafale (10–150)">
                    <div className="flex gap-2">
                      <select
                        value={form.apiMethod}
                        onChange={(e) => setForm({ ...form, apiMethod: e.target.value })}
                        className={`${inputClass} w-28`}
                      >
                        <option value="GET">GET</option>
                        <option value="POST">POST</option>
                      </select>
                      <input
                        type="number"
                        min={10}
                        max={150}
                        value={form.burst}
                        onChange={(e) => setForm({ ...form, burst: Number(e.target.value) })}
                        className={inputClass}
                      />
                    </div>
                  </Field>
                  <Field label="En-tête de la clé (facultatif, ex. x-api-key, authorization)">
                    <input
                      value={form.authHeader}
                      onChange={(e) => setForm({ ...form, authHeader: e.target.value })}
                      placeholder="x-api-key"
                      className={`${inputClass} font-mono`}
                    />
                  </Field>
                  <Field label="Clé de test / seconde clé de test (facultatives, jamais enregistrées)">
                    <div className="flex gap-2">
                      <input
                        type="password"
                        autoComplete="off"
                        value={form.authValue}
                        onChange={(e) => setForm({ ...form, authValue: e.target.value })}
                        className={`${inputClass} font-mono`}
                      />
                      <input
                        type="password"
                        autoComplete="off"
                        value={form.secondAuthValue}
                        onChange={(e) => setForm({ ...form, secondAuthValue: e.target.value })}
                        className={`${inputClass} font-mono`}
                      />
                    </div>
                  </Field>
                </>
              ) : isOtp ? (
                <>
                  <Field label="Champ identifiant (vide si inutile) / champ du code">
                    <div className="flex gap-2">
                      <input
                        value={form.otpAccountField}
                        onChange={(e) => setForm({ ...form, otpAccountField: e.target.value })}
                        className={`${inputClass} font-mono`}
                      />
                      <input
                        value={form.codeField}
                        onChange={(e) => setForm({ ...form, codeField: e.target.value })}
                        className={`${inputClass} font-mono`}
                      />
                    </div>
                  </Field>
                  <Field
                    label={
                      form.testType === "otp_expiry"
                        ? "Code valide tout juste reçu, jamais utilisé (obligatoire)"
                        : "Code valide tout juste reçu (facultatif, test de réutilisation)"
                    }
                  >
                    <input
                      required={form.testType === "otp_expiry"}
                      value={form.validCode}
                      onChange={(e) => setForm({ ...form, validCode: e.target.value })}
                      autoComplete="one-time-code"
                      className={`${inputClass} font-mono`}
                    />
                  </Field>
                  <Field label="Champ supplémentaire (facultatif, ex. identifiant de défi)">
                    <div className="flex gap-2">
                      <input
                        value={form.extraKey}
                        onChange={(e) => setForm({ ...form, extraKey: e.target.value })}
                        placeholder="challengeId"
                        className={`${inputClass} font-mono`}
                      />
                      <input
                        value={form.extraValue}
                        onChange={(e) => setForm({ ...form, extraValue: e.target.value })}
                        placeholder="valeur"
                        className={`${inputClass} font-mono`}
                      />
                    </div>
                  </Field>
                </>
              ) : form.testType === "reset_password" ? (
                <>
                  <Field label="Champ identifiant">
                    <input
                      value={form.emailField}
                      onChange={(e) => setForm({ ...form, emailField: e.target.value })}
                      className={`${inputClass} font-mono`}
                    />
                  </Field>
                  <Field label="Endpoint de nouveau mot de passe (facultatif)">
                    <input
                      value={form.confirmEndpoint}
                      onChange={(e) => setForm({ ...form, confirmEndpoint: e.target.value })}
                      placeholder="/api/auth/reset-password"
                      className={`${inputClass} font-mono`}
                    />
                  </Field>
                  <Field label="Jeton déjà utilisé (facultatif) / champ du jeton / champ du mot de passe">
                    <div className="flex gap-2">
                      <input
                        value={form.usedToken}
                        onChange={(e) => setForm({ ...form, usedToken: e.target.value })}
                        className={`${inputClass} font-mono`}
                      />
                      <input
                        value={form.tokenField}
                        onChange={(e) => setForm({ ...form, tokenField: e.target.value })}
                        className={`${inputClass} w-24 font-mono`}
                      />
                      <input
                        value={form.passwordField}
                        onChange={(e) => setForm({ ...form, passwordField: e.target.value })}
                        className={`${inputClass} w-28 font-mono`}
                      />
                    </div>
                  </Field>
                </>
              ) : (
                <Field label="Champ identifiant / champ mot de passe">
                  <div className="flex gap-2">
                    <input
                      value={form.emailField}
                      onChange={(e) => setForm({ ...form, emailField: e.target.value })}
                      className={`${inputClass} font-mono`}
                    />
                    <input
                      value={form.passwordField}
                      onChange={(e) => setForm({ ...form, passwordField: e.target.value })}
                      className={`${inputClass} font-mono`}
                    />
                  </div>
                </Field>
              )}
              {form.testType === "otp_expiry" ? (
                <Field label="Délai avant de soumettre le code">
                  <select
                    value={form.expiryMinutes}
                    onChange={(e) => setForm({ ...form, expiryMinutes: Number(e.target.value) })}
                    className={inputClass}
                  >
                    {[1, 2, 5, 10].map((m) => (
                      <option key={m} value={m}>
                        {m} min{m === 5 ? " (recommandation)" : ""}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {form.testType === "distributed_attack" ? (
                <>
                  <Field label="Identités simulées (2–8)">
                    <input
                      type="number"
                      min={2}
                      max={8}
                      value={form.identities}
                      onChange={(e) => setForm({ ...form, identities: Number(e.target.value) })}
                      className={inputClass}
                    />
                  </Field>
                  <label className="flex items-start gap-2 self-end text-sm">
                    <input
                      type="checkbox"
                      checked={form.trustForwardedFor}
                      onChange={(e) => setForm({ ...form, trustForwardedFor: e.target.checked })}
                      className="mt-1"
                    />
                    <span>
                      La cible est derrière un proxy qui fait confiance à X-Forwarded-For : faire varier
                      aussi cet en-tête.
                    </span>
                  </label>
                </>
              ) : null}
              {form.testType === "login_lockout" || form.testType === "distributed_attack" ? (
                <Field label="Tentatives maximum (1–20)">
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={form.maxAttempts}
                    onChange={(e) => setForm({ ...form, maxAttempts: Number(e.target.value) })}
                    className={inputClass}
                  />
                </Field>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground">{TEST_NOTE[form.testType]}</p>
            {target?.environment === "production" ? (
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.confirmProduction}
                  onChange={(e) => setForm({ ...form, confirmProduction: e.target.checked })}
                  className="mt-1"
                />
                <span>
                  Je confirme lancer ce test sur un environnement de <strong>production</strong>{" "}
                  avec un compte de test dédié.
                </span>
              </label>
            ) : null}
            {error ? <p className="text-sm text-destructive">{error}</p> : null}
            <button type="submit" disabled={busy} className={primaryButton}>
              {busy ? "Test en cours…" : form.testType === "otp_expiry" ? "Lancer la mesure" : "Lancer le test"}
            </button>
          </form>
        )}
      </Card>
    </Section>
  );
}

// ── Résultats ──

function Results({ tests }: { tests: BruteForceTestRow[] }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Section title="Résultats">
      <Card>
        {!tests.length ? (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">
            Aucun test lancé pour le moment.
          </p>
        ) : (
          <ul className="divide-y divide-border">
            {tests.map((t) => (
              <li key={t.id} className="px-4 py-3">
                <button
                  type="button"
                  onClick={() => setOpen(open === t.id ? null : t.id)}
                  className="w-full cursor-pointer text-left"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${RESULT_STYLE[t.result]}`}
                    >
                      {RESULT_LABEL[t.result]}
                    </span>
                    <span className="text-sm font-medium">
                      {TEST_LABEL[t.testType] ?? t.testType}
                    </span>
                    <span className="font-mono text-xs text-muted-foreground">
                      {t.target.origin}
                      {t.endpoint}
                    </span>
                    <span className="ml-auto font-mono text-xs text-muted-foreground">
                      {new Date(t.createdAt).toLocaleString("fr-FR")}
                    </span>
                  </div>
                  <p className="mt-1 text-sm text-muted-foreground">{t.summary}</p>
                </button>
                {open === t.id ? <Evidence test={t} /> : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </Section>
  );
}

function Evidence({ test }: { test: BruteForceTestRow }) {
  const rows =
    test.evidence.observations ??
    [...(test.evidence.existing ?? []), ...(test.evidence.missing ?? [])].sort(
      (a, b) => a.attempt - b.attempt,
    );
  return (
    <div className="mt-3 overflow-x-auto">
      <p className="mb-2 text-xs text-muted-foreground">
        Compte de test : {test.evidence.testAccount ?? "—"} · {test.attempts} requête(s)
        {test.scope ? ` · blocage ${test.scope === "account" ? "par compte" : "par IP"}` : ""}
        {test.evidence.headersRotated ? ` · en-têtes variés : ${test.evidence.headersRotated.join(", ")}` : ""}
        {test.evidence.delaySeconds ? ` · délai : ${Math.round(test.evidence.delaySeconds / 60)} min` : ""}
      </p>
      {test.evidence.statuses ? (
        <p className="mb-2 font-mono text-xs">
          {Object.entries(test.evidence.statuses)
            .map(([status, n]) => `HTTP ${status === "0" ? "erreur" : status} × ${n}`)
            .join(" · ")}
          {test.evidence.retryAfter ? ` · Retry-After ${test.evidence.retryAfter}` : ""}
          {test.evidence.secondKey ? ` · seconde clé : HTTP ${test.evidence.secondKey.status}` : ""}
        </p>
      ) : null}
      {rows.length ? (
      <table className="w-full min-w-[360px] text-xs">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th className="py-1 pr-4 font-medium">#</th>
            {rows.some((o) => "identity" in o) ? <th className="py-1 pr-4 font-medium">Identité</th> : null}
            <th className="py-1 pr-4 font-medium">HTTP</th>
            <th className="py-1 pr-4 font-medium">Temps</th>
            <th className="py-1 font-medium">Bloqué</th>
          </tr>
        </thead>
        <tbody className="font-mono">
          {rows.map((o) => (
            <tr key={o.attempt}>
              <td className="py-0.5 pr-4">{o.attempt}</td>
              {"identity" in o ? <td className="py-0.5 pr-4">{String(o.identity ?? "")}</td> : null}
              <td className="py-0.5 pr-4">{o.status || "erreur"}</td>
              <td className="py-0.5 pr-4">{o.ms} ms</td>
              <td className="py-0.5">{"blocked" in o && o.blocked ? "oui" : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
      ) : null}
    </div>
  );
}

// ── Cibles ──

function Targets({ targets, onChange }: { targets: BruteForceTarget[]; onChange: () => void }) {
  const confirm = useConfirm();
  const [form, setForm] = useState({ name: "", origin: "https://", environment: "staging" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function add(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/api/v1/bruteforce/targets", { method: "POST", body: JSON.stringify(form) });
      setForm({ name: "", origin: "https://", environment: "staging" });
      onChange();
    } catch (err) {
      setError(errorText(err, "Ajout impossible."));
    }
  }

  async function verify(id: string) {
    setBusy(id);
    setError(null);
    try {
      await api(`/api/v1/bruteforce/targets/${id}/verify`, { method: "POST" });
      onChange();
    } catch (err) {
      setError(errorText(err, "Vérification impossible."));
    } finally {
      setBusy(null);
    }
  }

  async function remove(id: string) {
    if (!(await confirm({ message: "Retirer cette cible et ses résultats ?", tone: "danger" }))) return;
    await api(`/api/v1/bruteforce/targets/${id}`, { method: "DELETE" });
    onChange();
  }

  return (
    <Section title="Cibles (preuve de propriété)">
      <Card className="space-y-4 p-4">
        <form onSubmit={add} className="grid gap-3 sm:grid-cols-[1fr_1.5fr_160px_auto] sm:items-end">
          <Field label="Nom">
            <input
              required
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="App staging"
              className={inputClass}
            />
          </Field>
          <Field label="Origine HTTPS">
            <input
              required
              value={form.origin}
              onChange={(e) => setForm({ ...form, origin: e.target.value })}
              className={`${inputClass} font-mono`}
            />
          </Field>
          <Field label="Environnement">
            <select
              value={form.environment}
              onChange={(e) => setForm({ ...form, environment: e.target.value })}
              className={inputClass}
            >
              <option value="staging">staging</option>
              <option value="development">development</option>
              <option value="production">production</option>
            </select>
          </Field>
          <button type="submit" className={primaryButton}>
            Ajouter
          </button>
        </form>
        {error ? <p className="text-sm text-destructive">{error}</p> : null}

        {targets.map((t) => (
          <div key={t.id} className="rounded-md border border-border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{t.name}</span>
              <span className="font-mono text-xs text-muted-foreground">{t.origin}</span>
              <span className="text-xs text-muted-foreground">· {t.environment}</span>
              <span
                className={`ml-auto inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${
                  t.verifiedAt ? "bg-success/15 text-success" : "bg-warning/15 text-warning"
                }`}
              >
                {t.verifiedAt ? "vérifiée" : "non vérifiée"}
              </span>
            </div>
            {!t.verifiedAt ? (
              <div className="mt-3 space-y-2 text-xs">
                <p className="text-muted-foreground">Prouvez la propriété avec l&apos;une des deux méthodes :</p>
                <p>
                  <span className="font-medium">DNS TXT</span> sur{" "}
                  <code className="font-mono">_codegate-verification.{new URL(t.origin).hostname}</code>
                </p>
                <pre className="overflow-x-auto rounded bg-muted p-2 font-mono">
                  codegate-verification={t.verificationToken}
                </pre>
                <p>
                  <span className="font-medium">ou fichier</span>{" "}
                  <code className="font-mono">{t.origin}/.well-known/codegate-verification.txt</code>{" "}
                  contenant :
                </p>
                <pre className="overflow-x-auto rounded bg-muted p-2 font-mono">{t.verificationToken}</pre>
              </div>
            ) : null}
            <div className="mt-3 flex gap-2">
              {!t.verifiedAt ? (
                <button
                  type="button"
                  onClick={() => verify(t.id)}
                  disabled={busy === t.id}
                  className={secondaryButton}
                >
                  {busy === t.id ? "Vérification…" : "Vérifier"}
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => remove(t.id)}
                className={`${secondaryButton} text-destructive`}
              >
                Retirer
              </button>
              {t.verifiedAt ? <ReportButton type="bruteforce" id={t.id} name={t.name} compact /> : null}
            </div>
          </div>
        ))}
      </Card>
    </Section>
  );
}

// ── Politiques ──

function Policies({ policies, onChange }: { policies: BruteForcePolicy[]; onChange: () => void }) {
  const [form, setForm] = useState({
    endpoint: "/api/auth/login",
    maxAttempts: 5,
    windowSeconds: 600,
    lockoutSeconds: 300,
  });
  const [error, setError] = useState<string | null>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/api/v1/bruteforce/policies", { method: "POST", body: JSON.stringify(form) });
      onChange();
    } catch (err) {
      setError(errorText(err, "Enregistrement impossible."));
    }
  }

  async function remove(id: string) {
    await api(`/api/v1/bruteforce/policies/${id}`, { method: "DELETE" });
    onChange();
  }

  const num = (k: keyof typeof form) => (e: { target: { value: string } }) =>
    setForm({ ...form, [k]: Number(e.target.value) });

  return (
    <Section title="Politiques attendues">
      <Card className="space-y-4 p-4">
        <p className="text-xs text-muted-foreground">
          Les tests sont notés par rapport à ces seuils. Sans politique, la référence est 5 échecs
          en 10 minutes (§4.4).
        </p>
        <form onSubmit={save} className="grid gap-3 sm:grid-cols-[1.5fr_1fr_1fr_1fr_auto] sm:items-end">
          <Field label="Endpoint">
            <input
              required
              value={form.endpoint}
              onChange={(e) => setForm({ ...form, endpoint: e.target.value })}
              className={`${inputClass} font-mono`}
            />
          </Field>
          <Field label="Tentatives">
            <input type="number" min={1} value={form.maxAttempts} onChange={num("maxAttempts")} className={inputClass} />
          </Field>
          <Field label="Fenêtre (s)">
            <input type="number" min={1} value={form.windowSeconds} onChange={num("windowSeconds")} className={inputClass} />
          </Field>
          <Field label="Blocage (s)">
            <input type="number" min={0} value={form.lockoutSeconds} onChange={num("lockoutSeconds")} className={inputClass} />
          </Field>
          <button type="submit" className={primaryButton}>
            Enregistrer
          </button>
        </form>
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        {policies.length ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[480px] text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-4 font-medium">Endpoint</th>
                  <th className="py-2 pr-4 font-medium">Seuil</th>
                  <th className="py-2 pr-4 font-medium">Blocage</th>
                  <th className="py-2 font-medium" />
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.id} className="border-b border-border last:border-0">
                    <td className="py-2 pr-4 font-mono text-xs">{p.endpoint}</td>
                    <td className="py-2 pr-4 text-xs">
                      {p.maxAttempts} échecs / {Math.round(p.windowSeconds / 60)} min
                    </td>
                    <td className="py-2 pr-4 text-xs">
                      {Math.round(p.lockoutSeconds / 60)} min ({p.strategy})
                    </td>
                    <td className="py-2 text-right">
                      <button
                        type="button"
                        onClick={() => remove(p.id)}
                        className="cursor-pointer text-xs text-destructive hover:underline"
                      >
                        Supprimer
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Card>
    </Section>
  );
}
