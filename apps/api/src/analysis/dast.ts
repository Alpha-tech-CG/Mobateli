import type { WebFinding } from "./web.js";

/**
 * Active DAST, light mode (extension plateforme §4.3 phase D). Pure part:
 * which injection points to test and how to read the answers.
 *
 * Scope is deliberately narrow so that a test cannot change anything on the
 * target:
 *  - GET requests only, on the verified origin, never a form or a body;
 *  - markers are inert strings (a unique tag, a quote) — no script that would
 *    run, no stacked query, no time-based or out-of-band payload;
 *  - open redirect is tested towards an `.invalid` host that cannot exist;
 *  - a finding needs proof in the answer (marker reflected unescaped, database
 *    error that the benign answer did not show, Location header pointing to
 *    the probe host), never a guess from a status code.
 */

export interface InjectionPoint {
  /** Path on the origin, without query string. */
  path: string;
  /** Query parameter receiving the marker. */
  param: string;
  /** Where the point comes from (OpenAPI operation, common parameter). */
  from: "openapi" | "common";
}

export type ProbeKind = "xss" | "sqli" | "redirect";

export interface ProbeAnswer {
  status: number;
  contentType: string;
  location: string | null;
  /** First bytes of the body (capped by the collector). */
  body: string;
}

export const REDIRECT_PROBE_HOST = "redirect-probe.codegate.invalid";
export const MAX_POINTS = 15;

const REDIRECT_PARAM = /^(next|url|redirect(_?ur[il])?|return(_?to|_?url)?|returnurl|continue|dest(ination)?|goto|target|callback|r)$/i;
const COMMON_PARAMS = ["q", "search", "next", "redirect", "url"];

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Injection points: GET operations of the OpenAPI document without path
 * parameters, with their string query parameters; then a few common
 * parameters on the home page. Deduplicated and capped.
 */
export function injectionPoints(doc: Json | null): InjectionPoint[] {
  const out: InjectionPoint[] = [];
  const seen = new Set<string>();
  const add = (p: InjectionPoint) => {
    const key = `${p.path}?${p.param}`;
    if (seen.has(key) || out.length >= MAX_POINTS) return;
    seen.add(key);
    out.push(p);
  };
  const paths = doc && isObj(doc.paths) ? doc.paths : {};
  for (const [path, item] of Object.entries(paths)) {
    if (!isObj(item) || !path.startsWith("/") || path.includes("{")) continue;
    const op = item.get;
    if (!isObj(op)) continue;
    const params = [...(Array.isArray(item.parameters) ? item.parameters : []), ...(Array.isArray(op.parameters) ? op.parameters : [])];
    for (const p of params) {
      if (!isObj(p) || p.in !== "query" || typeof p.name !== "string" || !/^[\w.-]{1,64}$/.test(p.name)) continue;
      const schema = isObj(p.schema) ? p.schema : p;
      // Numbers, booleans and enums do not echo free text.
      if ((schema.type && schema.type !== "string") || Array.isArray(schema.enum)) continue;
      add({ path, param: p.name, from: "openapi" });
    }
  }
  for (const param of COMMON_PARAMS) add({ path: "/", param, from: "common" });
  return out;
}

/** Probes worth sending to a point (redirect only on redirect-looking names). */
export function probesFor(point: InjectionPoint): ProbeKind[] {
  return REDIRECT_PARAM.test(point.param) ? ["redirect", "xss"] : ["xss", "sqli"];
}

/** Marker values. `token` is random per scan, so a hit cannot be a coincidence. */
export function markerFor(kind: ProbeKind, token: string): string {
  if (kind === "xss") return `cg${token}"'<cgx${token}>`;
  if (kind === "sqli") return `cg${token}'"`;
  return `https://${REDIRECT_PROBE_HOST}/${token}`;
}

/** Benign value sent before the SQL probe: the error must be new. */
export const benignFor = (token: string) => `cg${token}`;

const SQL_ERRORS: { engine: string; re: RegExp }[] = [
  { engine: "MySQL / MariaDB", re: /You have an error in your SQL syntax|mysqli?_[a-z_]+\(|SQLSTATE\[42000\]|MariaDB server version for the right syntax/i },
  { engine: "PostgreSQL", re: /PG::SyntaxError|unterminated quoted string at or near|syntax error at or near "|SQLSTATE\[42601\]|org\.postgresql\.util\.PSQLException/i },
  { engine: "SQL Server", re: /Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|System\.Data\.SqlClient\.SqlException/i },
  { engine: "Oracle", re: /ORA-0(0933|1756|0921)|quoted string not properly terminated/i },
  { engine: "SQLite", re: /SQLite3?::SQLException|SQLITE_ERROR|unrecognized token: "|sqlite3\.OperationalError/i },
];

export function sqlErrorIn(body: string): string | null {
  for (const s of SQL_ERRORS) if (s.re.test(body)) return s.engine;
  return null;
}

/** Was the XSS marker reflected unescaped in an HTML answer? */
export function reflectedUnescaped(answer: ProbeAnswer, token: string): boolean {
  if (!/html/i.test(answer.contentType)) return false;
  return answer.body.includes(`<cgx${token}>`);
}

export function redirectsToProbe(answer: ProbeAnswer, base: string): boolean {
  if (answer.status < 300 || answer.status >= 400 || !answer.location) return false;
  try {
    return new URL(answer.location, base).hostname === REDIRECT_PROBE_HOST;
  } catch {
    return false;
  }
}

const where = (p: InjectionPoint) => `${p.path}?${p.param}=`;

/**
 * Read one probe. `benign` is the answer to the benign value (SQL probe
 * only): an error already present there is not caused by the quote.
 */
export function evaluateProbe(kind: ProbeKind, point: InjectionPoint, answer: ProbeAnswer, token: string, base: string, benign?: ProbeAnswer | null): WebFinding | null {
  if (kind === "xss" && reflectedUnescaped(answer, token)) {
    return {
      checkId: "DAST_REFLECTED_XSS",
      category: "dast",
      severity: "high",
      title: `Injection HTML / XSS réfléchie sur ${where(point)}`,
      detail: "Le marqueur envoyé dans le paramètre revient tel quel dans la page HTML, chevrons compris : un script injecté de la même façon s'exécuterait dans le navigateur de la victime.",
      recommendation: "Encodez la sortie selon le contexte (HTML, attribut, JavaScript) avec le moteur de gabarits, validez l'entrée et ajoutez une politique CSP stricte.",
      evidence: `GET ${where(point)}<marqueur> → ${answer.status}, marqueur reflété non échappé`,
      subject: where(point),
      cwe: "CWE-79",
      owasp: "A03",
    };
  }
  if (kind === "sqli") {
    const engine = sqlErrorIn(answer.body);
    if (engine && !(benign && sqlErrorIn(benign.body))) {
      return {
        checkId: "DAST_SQL_ERROR",
        category: "dast",
        severity: "high",
        title: `Erreur SQL provoquée par une apostrophe sur ${where(point)}`,
        detail: `Une apostrophe dans le paramètre fait apparaître une erreur ${engine} que la valeur normale ne produit pas : la valeur est très probablement concaténée dans une requête SQL.`,
        recommendation: "Utilisez des requêtes paramétrées (ou l'ORM) pour ce paramètre, et n'affichez jamais les erreurs de base de données aux utilisateurs.",
        evidence: `GET ${where(point)}<apostrophe> → ${answer.status}, message d'erreur ${engine}`,
        subject: where(point),
        cwe: "CWE-89",
        owasp: "A03",
      };
    }
  }
  if (kind === "redirect" && redirectsToProbe(answer, base)) {
    return {
      checkId: "DAST_OPEN_REDIRECT",
      category: "dast",
      severity: "medium",
      title: `Redirection ouverte sur ${where(point)}`,
      detail: "Le site redirige vers n'importe quelle adresse passée dans ce paramètre : un lien d'hameçonnage peut emprunter votre domaine.",
      recommendation: "N'acceptez que des chemins relatifs, ou une liste fermée de domaines, pour les paramètres de redirection.",
      evidence: `GET ${where(point)}https://${REDIRECT_PROBE_HOST}/… → ${answer.status}, Location vers l'hôte de test`,
      subject: where(point),
      cwe: "CWE-601",
      owasp: "A01",
    };
  }
  return null;
}

/** Environments where an active scan may start without approval. */
export const ACTIVE_SCAN_FREE_ENVIRONMENTS = new Set(["staging", "development"]);
