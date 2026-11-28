import type { Severity } from "@codegate/shared";

/**
 * Web Shield rules (extension plateforme §4.3): turn what a passive scan
 * observed — response headers, cookies, CORS answer, HTTP→HTTPS redirect,
 * TLS handshake, a short list of sensitive paths — into findings with proof
 * and a remediation, plus a 0–100 score. Pure and deterministic: no network
 * here (lib/web-scan.ts collects the observations).
 */

export interface HttpObservation {
  status: number;
  /** Lower-cased header names. */
  headers: Record<string, string>;
  setCookies: string[];
  finalUrl: string;
}

export interface TlsObservation {
  protocol: string | null;
  /** Did the server accept a handshake capped at TLS 1.0 / 1.1? */
  legacyAccepted: { tls10: boolean; tls11: boolean };
  /** Chain validated by Node's trust store for this hostname. */
  authorized: boolean | null;
  /** Node / OpenSSL verification error code (CERT_HAS_EXPIRED, ERR_TLS_CERT_ALTNAME_INVALID…). */
  authorizationError: string | null;
  certDaysLeft: number | null;
  selfSigned: boolean | null;
  issuer: string | null;
}

export interface ExposedPath {
  path: string;
  status: number;
  /** The body matched what this file looks like (never the content itself). */
  matched: boolean;
  signature: string | null;
}

export interface WebObservations {
  origin: string;
  main: HttpObservation | null;
  /** http:// on the same host: reachable, and whether it redirects to https. */
  plainHttp: { reachable: boolean; redirectsToHttps: boolean | null; status: number | null } | null;
  /** Answer to a request carrying a foreign Origin header. */
  cors: { probeOrigin: string; allowOrigin: string | null; allowCredentials: boolean } | null;
  tls: TlsObservation | null;
  paths: ExposedPath[];
}

export interface WebFinding {
  checkId: string;
  category: "headers" | "cookies" | "cors" | "transport" | "tls" | "exposure" | "disclosure" | "api" | "dast";
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
  /** What was observed (header value, path + status…). */
  evidence?: string;
  /** Header name, cookie name or path — makes the finding distinct. */
  subject?: string;
  cwe?: string;
  owasp?: string;
}

export interface WebResult {
  score: number;
  findings: WebFinding[];
}

/** Sensitive paths probed by the passive scan, with what their body must look like. */
export const SENSITIVE_PATHS: { path: string; severity: Severity; label: string; signature: RegExp }[] = [
  { path: "/.env", severity: "critical", label: "fichier d'environnement", signature: /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m },
  { path: "/.git/HEAD", severity: "critical", label: "dépôt Git", signature: /^ref: refs\/|^[0-9a-f]{40}\s*$/m },
  { path: "/.git/config", severity: "critical", label: "configuration Git", signature: /\[core\]|\[remote "/ },
  { path: "/backup.sql", severity: "critical", label: "sauvegarde SQL", signature: /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i },
  { path: "/dump.sql", severity: "critical", label: "sauvegarde SQL", signature: /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i },
  { path: "/config.yml", severity: "high", label: "fichier de configuration", signature: /^[\w-]+:\s*(\S|$)/m },
  { path: "/wp-config.php.bak", severity: "critical", label: "configuration WordPress", signature: /DB_PASSWORD|DB_NAME/ },
  { path: "/server-status", severity: "medium", label: "page d'état Apache", signature: /Apache Server Status/i },
  { path: "/phpinfo.php", severity: "medium", label: "page phpinfo()", signature: /phpinfo\(\)|PHP Version/i },
  { path: "/.DS_Store", severity: "low", label: "index de fichiers macOS", signature: /Bud1/ },
];

const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 30, high: 15, medium: 6, low: 2, info: 0 };
const SIX_MONTHS = 15_552_000;

export function webScore(findings: Pick<WebFinding, "severity">[]): number {
  const penalty = findings.reduce((s, f) => s + SEVERITY_WEIGHT[f.severity], 0);
  return Math.round(100 * Math.exp(-penalty / 60));
}

function cookieName(setCookie: string): string {
  return setCookie.split("=", 1)[0]!.trim();
}

function cookieAttrs(setCookie: string): Set<string> {
  return new Set(
    setCookie
      .split(";")
      .slice(1)
      .map((a) => a.trim().split("=", 1)[0]!.toLowerCase()),
  );
}

/** Cookie names that usually carry a session or a credential. */
const SESSION_COOKIE = /(sess|sid|auth|token|jwt|login|remember|connect\.sid|csrf)/i;

export function evaluateWeb(obs: WebObservations): WebResult {
  const f: WebFinding[] = [];
  const https = obs.origin.startsWith("https://");
  const h = obs.main?.headers ?? {};

  if (obs.main) {
    // ── Security headers ──
    const csp = h["content-security-policy"];
    if (!csp) {
      f.push({
        checkId: "web.csp_missing",
        category: "headers",
        severity: "medium",
        subject: "content-security-policy",
        title: "Pas de Content-Security-Policy",
        detail: "Sans CSP, une faille XSS peut charger et exécuter n'importe quel script dans la page.",
        recommendation: "Ajoutez une CSP stricte, ex. `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`, puis resserrez-la.",
        cwe: "CWE-1021",
        owasp: "A05",
      });
    } else {
      const script = /(?:^|;)\s*script-src([^;]*)/i.exec(csp)?.[1] ?? /(?:^|;)\s*default-src([^;]*)/i.exec(csp)?.[1] ?? "";
      if (/'unsafe-inline'/.test(script) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(script)) {
        f.push({
          checkId: "web.csp_unsafe_inline",
          category: "headers",
          severity: "low",
          subject: "content-security-policy",
          title: "CSP qui autorise les scripts inline",
          detail: "`'unsafe-inline'` sans nonce ni empreinte annule l'essentiel de la protection de la CSP contre le XSS.",
          recommendation: "Remplacez `'unsafe-inline'` par des nonces ou des empreintes (`'sha256-…'`) sur les scripts inline.",
          evidence: `script-src${script.trim() ? ` ${script.trim()}` : ""}`.slice(0, 200),
          cwe: "CWE-79",
          owasp: "A05",
        });
      }
    }

    if (https) {
      const hsts = h["strict-transport-security"];
      const maxAge = hsts ? Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0) : 0;
      if (!hsts) {
        f.push({
          checkId: "web.hsts_missing",
          category: "headers",
          severity: "medium",
          subject: "strict-transport-security",
          title: "Pas de HSTS",
          detail: "Sans Strict-Transport-Security, un attaquant sur le réseau peut forcer la première visite en HTTP et intercepter la session.",
          recommendation: "Envoyez `Strict-Transport-Security: max-age=31536000; includeSubDomains` sur toutes les réponses HTTPS.",
          cwe: "CWE-319",
          owasp: "A02",
        });
      } else if (maxAge < SIX_MONTHS) {
        f.push({
          checkId: "web.hsts_short",
          category: "headers",
          severity: "low",
          subject: "strict-transport-security",
          title: "HSTS de trop courte durée",
          detail: "Une durée HSTS inférieure à six mois laisse des fenêtres où le navigateur accepte à nouveau HTTP.",
          recommendation: "Portez `max-age` à au moins 31536000 (un an).",
          evidence: hsts.slice(0, 200),
          cwe: "CWE-319",
          owasp: "A02",
        });
      }
    }

    if ((h["x-content-type-options"] ?? "").toLowerCase() !== "nosniff") {
      f.push({
        checkId: "web.nosniff_missing",
        category: "headers",
        severity: "low",
        subject: "x-content-type-options",
        title: "Pas de X-Content-Type-Options: nosniff",
        detail: "Le navigateur peut interpréter un fichier téléversé comme un script ou une page HTML.",
        recommendation: "Envoyez `X-Content-Type-Options: nosniff`.",
        cwe: "CWE-16",
        owasp: "A05",
      });
    }

    const frameAncestors = /frame-ancestors/i.test(csp ?? "");
    if (!h["x-frame-options"] && !frameAncestors) {
      f.push({
        checkId: "web.clickjacking",
        category: "headers",
        severity: "medium",
        subject: "x-frame-options",
        title: "Page intégrable dans une iframe (clickjacking)",
        detail: "Ni X-Frame-Options ni `frame-ancestors` : un site tiers peut afficher la page sous un leurre et faire cliquer l'utilisateur.",
        recommendation: "Ajoutez `frame-ancestors 'none'` (ou 'self') à la CSP, ou `X-Frame-Options: DENY`.",
        cwe: "CWE-1021",
        owasp: "A05",
      });
    }

    if (!h["referrer-policy"]) {
      f.push({
        checkId: "web.referrer_policy_missing",
        category: "headers",
        severity: "low",
        subject: "referrer-policy",
        title: "Pas de Referrer-Policy",
        detail: "Des URL internes (avec jetons ou identifiants dans les paramètres) peuvent fuiter vers les sites liés.",
        recommendation: "Envoyez `Referrer-Policy: strict-origin-when-cross-origin` (ou `no-referrer`).",
        cwe: "CWE-200",
        owasp: "A05",
      });
    }

    for (const name of ["server", "x-powered-by"]) {
      const value = h[name];
      if (value && /\d+\.\d+/.test(value)) {
        f.push({
          checkId: "web.version_disclosure",
          category: "disclosure",
          severity: "low",
          subject: name,
          title: `Version logicielle divulguée (${name})`,
          detail: "Annoncer la version exacte aide un attaquant à choisir les failles connues à exploiter.",
          recommendation: `Masquez la version dans l'en-tête \`${name}\` (ex. \`server_tokens off\` sur nginx, \`app.disable("x-powered-by")\` sur Express).`,
          evidence: `${name}: ${value}`.slice(0, 200),
          cwe: "CWE-200",
          owasp: "A05",
        });
      }
    }

    // ── Cookies ──
    for (const c of obs.main.setCookies) {
      const name = cookieName(c);
      if (!name) continue;
      const attrs = cookieAttrs(c);
      const sensitive = SESSION_COOKIE.test(name);
      if (https && !attrs.has("secure")) {
        f.push({
          checkId: "web.cookie_not_secure",
          category: "cookies",
          severity: sensitive ? "medium" : "low",
          subject: name,
          title: `Cookie sans attribut Secure : ${name}`,
          detail: "Le navigateur peut envoyer ce cookie sur une connexion HTTP non chiffrée.",
          recommendation: "Ajoutez l'attribut `Secure` à ce cookie.",
          cwe: "CWE-614",
          owasp: "A02",
        });
      }
      if (sensitive && !attrs.has("httponly")) {
        f.push({
          checkId: "web.cookie_not_httponly",
          category: "cookies",
          severity: "medium",
          subject: name,
          title: `Cookie de session lisible par JavaScript : ${name}`,
          detail: "Sans HttpOnly, une faille XSS suffit à voler la session.",
          recommendation: "Ajoutez l'attribut `HttpOnly` aux cookies de session.",
          cwe: "CWE-1004",
          owasp: "A05",
        });
      }
      if (sensitive && !attrs.has("samesite")) {
        f.push({
          checkId: "web.cookie_no_samesite",
          category: "cookies",
          severity: "low",
          subject: name,
          title: `Cookie de session sans SameSite : ${name}`,
          detail: "Le comportement par défaut du navigateur s'applique ; une valeur explicite limite le CSRF.",
          recommendation: "Ajoutez `SameSite=Lax` (ou `Strict`) aux cookies de session.",
          cwe: "CWE-352",
          owasp: "A01",
        });
      }
    }
  }

  // ── CORS ──
  if (obs.cors) {
    const { allowOrigin, allowCredentials, probeOrigin } = obs.cors;
    const reflects = allowOrigin === probeOrigin;
    if ((reflects || allowOrigin === "null") && allowCredentials) {
      f.push({
        checkId: "web.cors_credentials_any_origin",
        category: "cors",
        severity: "high",
        subject: "access-control-allow-origin",
        title: "CORS : n'importe quel site peut lire les réponses authentifiées",
        detail: "Le serveur renvoie l'origine reçue avec `Access-Control-Allow-Credentials: true` : un site malveillant peut lire les données de l'utilisateur connecté.",
        recommendation: "N'autorisez que vos propres origines, listées explicitement ; jamais l'origine reçue telle quelle avec les identifiants.",
        evidence: `Origin: ${probeOrigin} → Access-Control-Allow-Origin: ${allowOrigin}, Allow-Credentials: true`,
        cwe: "CWE-942",
        owasp: "A05",
      });
    } else if (reflects || allowOrigin === "*") {
      f.push({
        checkId: "web.cors_permissive",
        category: "cors",
        severity: "low",
        subject: "access-control-allow-origin",
        title: "CORS ouvert à toutes les origines",
        detail: "Acceptable pour une API publique sans authentification par cookie ; à vérifier sinon.",
        recommendation: "Limitez `Access-Control-Allow-Origin` aux origines qui en ont besoin.",
        evidence: `Origin: ${probeOrigin} → Access-Control-Allow-Origin: ${allowOrigin}`,
        cwe: "CWE-942",
        owasp: "A05",
      });
    }
  }

  // ── Transport ──
  if (obs.plainHttp?.reachable && obs.plainHttp.redirectsToHttps === false) {
    f.push({
      checkId: "web.http_no_redirect",
      category: "transport",
      severity: "high",
      subject: "http",
      title: "Site accessible en HTTP sans redirection vers HTTPS",
      detail: "Les visiteurs qui tapent l'adresse sans https:// échangent leurs données en clair.",
      recommendation: "Redirigez tout le trafic HTTP vers HTTPS (301) et activez HSTS.",
      evidence: `http:// → statut ${obs.plainHttp.status ?? "?"} sans redirection HTTPS`,
      cwe: "CWE-319",
      owasp: "A02",
    });
  }

  // ── TLS ──
  if (obs.tls) {
    const t = obs.tls;
    const expired = t.authorizationError === "CERT_HAS_EXPIRED" || (t.certDaysLeft != null && t.certDaysLeft < 0);
    if (expired) {
      f.push({
        checkId: "tls.cert_expired",
        category: "tls",
        severity: "critical",
        subject: "certificate",
        title: "Certificat TLS expiré",
        detail: "Les navigateurs bloquent le site ; les clients qui ignorent l'erreur s'exposent à l'interception.",
        recommendation: "Renouvelez le certificat et automatisez le renouvellement (ACME / Let's Encrypt).",
        evidence: t.certDaysLeft != null && t.certDaysLeft < 0 ? `expiré depuis ${-t.certDaysLeft} jour(s)` : "CERT_HAS_EXPIRED",
        cwe: "CWE-298",
        owasp: "A02",
      });
    } else if (t.certDaysLeft != null && t.certDaysLeft < 30) {
      f.push({
        checkId: "tls.cert_expiring",
        category: "tls",
        severity: t.certDaysLeft < 14 ? "high" : "medium",
        subject: "certificate",
        title: `Certificat TLS qui expire dans ${t.certDaysLeft} jour(s)`,
        detail: "Un renouvellement oublié coupe l'accès au site.",
        recommendation: "Renouvelez le certificat et vérifiez que le renouvellement automatique fonctionne.",
        cwe: "CWE-298",
        owasp: "A02",
      });
    }
    if (t.authorized === false && !expired) {
      const mismatch = /ALTNAME|HOSTNAME|IP: /i.test(t.authorizationError ?? "");
      f.push({
        checkId: mismatch ? "tls.hostname_mismatch" : "tls.untrusted",
        category: "tls",
        severity: "high",
        subject: "certificate",
        title: mismatch ? "Certificat TLS émis pour un autre nom" : t.selfSigned ? "Certificat TLS auto-signé" : "Certificat TLS non reconnu",
        detail: "Les navigateurs affichent une alerte ; habituer les utilisateurs à l'ignorer facilite l'interception.",
        recommendation: "Installez un certificat d'une autorité reconnue, couvrant exactement ce nom d'hôte.",
        ...(t.authorizationError ? { evidence: t.authorizationError.slice(0, 200) } : {}),
        cwe: "CWE-295",
        owasp: "A02",
      });
    }
    const legacy = [t.legacyAccepted.tls10 ? "TLS 1.0" : null, t.legacyAccepted.tls11 ? "TLS 1.1" : null].filter(Boolean);
    if (legacy.length) {
      f.push({
        checkId: "tls.legacy_protocol",
        category: "tls",
        severity: "medium",
        subject: "protocol",
        title: `Protocole obsolète accepté : ${legacy.join(", ")}`,
        detail: "TLS 1.0 et 1.1 sont abandonnés (RFC 8996) et exposent à des attaques connues.",
        recommendation: "N'acceptez que TLS 1.2 et 1.3 (ex. `ssl_protocols TLSv1.2 TLSv1.3;`).",
        cwe: "CWE-327",
        owasp: "A02",
      });
    }
  }

  // ── Sensitive files ──
  for (const p of obs.paths) {
    if (!p.matched) continue;
    const spec = SENSITIVE_PATHS.find((s) => s.path === p.path);
    f.push({
      checkId: "web.sensitive_file",
      category: "exposure",
      severity: spec?.severity ?? "high",
      subject: p.path,
      title: `Fichier sensible exposé : ${p.path}`,
      detail: `Le ${spec?.label ?? "fichier"} est téléchargeable par n'importe qui${p.signature ? ` (${p.signature})` : ""}. Il peut contenir des secrets ou du code.`,
      recommendation: "Retirez le fichier de la racine publique, bloquez ces chemins sur le serveur web, puis faites tourner les secrets qu'il contenait.",
      evidence: `GET ${p.path} → ${p.status}`,
      cwe: "CWE-538",
      owasp: "A05",
    });
  }

  return { score: webScore(f), findings: f };
}
