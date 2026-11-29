import { parse as parseYaml } from "yaml";
import type { WebFinding } from "./web.js";

/**
 * Static review of an OpenAPI 3 / Swagger 2 document (extension plateforme
 * §4.3): unauthenticated operations, especially those that change data or
 * look administrative, plain-HTTP servers, API keys in the query string,
 * weak flows, and request bodies without size limits. JSON or YAML documents.
 * Pure: the document is read, never executed or called.
 */

const MAX_BYTES = 2_000_000;
const METHODS = ["get", "put", "post", "delete", "patch", "options", "head", "trace"] as const;
const WRITE = new Set(["put", "post", "delete", "patch"]);
const SENSITIVE_PATH = /\/(admin|internal|debug|actuator|management|metrics|config|users?\/[^/]+\/(role|password)|export|backup)(\/|$|\{)/i;

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

export class OpenApiError extends Error {}

/**
 * YAML is read as data only: the core schema (an unknown or
 * language-specific tag is never constructed, its value stays a string),
 * duplicate keys refused, and few aliases — a "billion laughs" document is
 * refused instead of expanded.
 */
function readYaml(text: string): unknown {
  // logLevel "error": an unknown tag is read as a string, without a console warning.
  return parseYaml(text, { schema: "core", uniqueKeys: true, merge: false, maxAliasCount: 50, prettyErrors: false, logLevel: "error" });
}

export function parseOpenApi(text: string): Json {
  if (text.length > MAX_BYTES) throw new OpenApiError("document_too_large");
  let doc: unknown;
  const json = /^\s*[{[]/.test(text);
  try {
    doc = json ? JSON.parse(text) : readYaml(text);
  } catch {
    throw new OpenApiError(json ? "invalid_json" : "invalid_yaml");
  }
  if (!isObj(doc) || (typeof doc.openapi !== "string" && typeof doc.swagger !== "string")) {
    throw new OpenApiError("not_openapi");
  }
  if (!isObj(doc.paths)) throw new OpenApiError("no_paths");
  return doc;
}

/** Does this security requirement list grant anonymous access? */
function anonymous(req: unknown): boolean {
  if (!Array.isArray(req)) return true;
  if (req.length === 0) return true;
  // `[{}]` (an empty requirement) explicitly allows anonymous calls.
  return req.some((r) => isObj(r) && Object.keys(r).length === 0);
}

function schemes(doc: Json): Record<string, Json> {
  const v3 = isObj(doc.components) && isObj(doc.components.securitySchemes) ? doc.components.securitySchemes : null;
  const v2 = isObj(doc.securityDefinitions) ? doc.securityDefinitions : null;
  const out: Record<string, Json> = {};
  for (const [k, v] of Object.entries(v3 ?? v2 ?? {})) if (isObj(v)) out[k] = v;
  return out;
}

/** Strings without maxLength in a request body schema (shallow, cycles ignored). */
function unboundedStrings(schema: unknown, doc: Json, depth = 0, seen = new Set<string>()): number {
  if (!isObj(schema) || depth > 6) return 0;
  if (typeof schema.$ref === "string") {
    if (seen.has(schema.$ref)) return 0;
    seen.add(schema.$ref);
    const target = schema.$ref
      .replace(/^#\//, "")
      .split("/")
      .reduce<unknown>((node, key) => (isObj(node) ? node[key.replace(/~1/g, "/").replace(/~0/g, "~")] : undefined), doc);
    return unboundedStrings(target, doc, depth + 1, seen);
  }
  let n = 0;
  if (schema.type === "string" && schema.maxLength === undefined && schema.enum === undefined && schema.format !== "date-time" && schema.format !== "uuid") n++;
  if (isObj(schema.properties)) for (const p of Object.values(schema.properties)) n += unboundedStrings(p, doc, depth + 1, seen);
  if (schema.items) n += unboundedStrings(schema.items, doc, depth + 1, seen);
  for (const k of ["allOf", "oneOf", "anyOf"]) {
    const list = schema[k];
    if (Array.isArray(list)) for (const s of list) n += unboundedStrings(s, doc, depth + 1, seen);
  }
  return n;
}

export interface OpenApiSummary {
  operations: number;
  anonymous: number;
  findings: WebFinding[];
}

export function analyzeOpenApi(doc: Json): OpenApiSummary {
  const findings: WebFinding[] = [];
  const defined = schemes(doc);
  const global = doc.security;
  let operations = 0;
  let anon = 0;
  const anonWrites: string[] = [];
  const anonSensitive: string[] = [];
  let unbounded = 0;
  const unboundedOps: string[] = [];

  for (const [path, item] of Object.entries(doc.paths as Json)) {
    if (!isObj(item)) continue;
    for (const method of METHODS) {
      const op = item[method];
      if (!isObj(op)) continue;
      operations++;
      const label = `${method.toUpperCase()} ${path}`;
      const isAnon = anonymous(op.security !== undefined ? op.security : global);
      if (isAnon) {
        anon++;
        if (WRITE.has(method)) anonWrites.push(label);
        if (SENSITIVE_PATH.test(path)) anonSensitive.push(label);
      }
      const body = isObj(op.requestBody) && isObj(op.requestBody.content) ? op.requestBody.content : null;
      const bodySchemas = body ? Object.values(body).map((c) => (isObj(c) ? c.schema : undefined)) : [];
      // Swagger 2: body parameters.
      if (Array.isArray(op.parameters)) {
        for (const p of op.parameters) if (isObj(p) && p.in === "body") bodySchemas.push(p.schema);
      }
      const count = bodySchemas.reduce<number>((s, sc) => s + unboundedStrings(sc, doc), 0);
      if (count) {
        unbounded += count;
        unboundedOps.push(label);
      }
    }
  }

  const sample = (list: string[]) => list.slice(0, 8).join(", ") + (list.length > 8 ? ` … (+${list.length - 8})` : "");

  if (!Object.keys(defined).length && operations) {
    findings.push({
      checkId: "api.no_security_scheme",
      category: "api",
      severity: "high",
      subject: "securitySchemes",
      title: "API sans aucun schéma d'authentification déclaré",
      detail: `Le document ne déclare aucun mécanisme d'authentification : ses ${operations} opération(s) sont présentées comme publiques.`,
      recommendation: "Déclarez le schéma réellement utilisé (bearer, OAuth2, clé d'API) et appliquez-le globalement (`security`).",
      cwe: "CWE-306",
      owasp: "API2",
    });
  }
  if (anonWrites.length) {
    findings.push({
      checkId: "api.unauthenticated_write",
      category: "api",
      severity: "high",
      subject: "write-operations",
      title: `${anonWrites.length} opération(s) d'écriture sans authentification`,
      detail: "Ces opérations modifient des données et le document n'exige aucune authentification pour les appeler.",
      recommendation: "Exigez une authentification sur toute opération d'écriture ; si l'une est volontairement publique, documentez-la et limitez son débit.",
      evidence: sample(anonWrites),
      cwe: "CWE-306",
      owasp: "API2",
    });
  }
  if (anonSensitive.length) {
    findings.push({
      checkId: "api.unauthenticated_sensitive",
      category: "api",
      severity: "high",
      subject: "sensitive-paths",
      title: "Routes d'administration ou internes sans authentification",
      detail: "Des routes dont le nom évoque l'administration, le débogage ou l'export sont déclarées accessibles sans authentification.",
      recommendation: "Protégez ces routes (authentification + rôle) ou retirez-les de l'API publique.",
      evidence: sample(anonSensitive),
      cwe: "CWE-284",
      owasp: "API5",
    });
  }

  const servers: string[] = Array.isArray(doc.servers)
    ? doc.servers.flatMap((s) => (isObj(s) && typeof s.url === "string" ? [s.url] : []))
    : typeof doc.host === "string" && Array.isArray(doc.schemes) && doc.schemes.includes("http")
      ? [`http://${doc.host}`]
      : [];
  const plain = servers.filter((u) => /^http:\/\//i.test(u) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(u));
  if (plain.length) {
    findings.push({
      checkId: "api.plain_http_server",
      category: "api",
      severity: "medium",
      subject: "servers",
      title: "Serveur d'API déclaré en HTTP",
      detail: "Les appels (et leurs jetons) transitent en clair vers ce serveur.",
      recommendation: "Ne publiez que des URL https://.",
      evidence: plain.slice(0, 5).join(", "),
      cwe: "CWE-319",
      owasp: "API8",
    });
  }

  for (const [name, s] of Object.entries(defined)) {
    if (s.type === "apiKey" && s.in === "query") {
      findings.push({
        checkId: "api.key_in_query",
        category: "api",
        severity: "medium",
        subject: name,
        title: `Clé d'API passée dans l'URL (${name})`,
        detail: "Une clé dans la query string finit dans les journaux des proxys, l'historique du navigateur et les en-têtes Referer.",
        recommendation: "Passez la clé dans un en-tête (`Authorization` ou `X-API-Key`).",
        cwe: "CWE-598",
        owasp: "API2",
      });
    }
    if ((s.type === "http" && String(s.scheme).toLowerCase() === "basic") || s.type === "basic") {
      findings.push({
        checkId: "api.basic_auth",
        category: "api",
        severity: "low",
        subject: name,
        title: `Authentification HTTP Basic (${name})`,
        detail: "Le mot de passe est envoyé à chaque requête ; une fuite d'un seul appel suffit.",
        recommendation: "Préférez des jetons de courte durée (OAuth2 / bearer).",
        cwe: "CWE-522",
        owasp: "API2",
      });
    }
    const flows = isObj(s.flows) ? s.flows : null;
    if (s.type === "oauth2" && ((flows && "implicit" in flows) || s.flow === "implicit")) {
      findings.push({
        checkId: "api.oauth_implicit",
        category: "api",
        severity: "medium",
        subject: name,
        title: `Flux OAuth2 implicite (${name})`,
        detail: "Le flux implicite expose le jeton dans l'URL ; il est déconseillé (OAuth 2.0 Security BCP).",
        recommendation: "Utilisez le flux authorization code avec PKCE.",
        cwe: "CWE-522",
        owasp: "API2",
      });
    }
  }

  if (unbounded) {
    findings.push({
      checkId: "api.unbounded_input",
      category: "api",
      severity: "low",
      subject: "request-bodies",
      title: `${unbounded} champ(s) texte sans longueur maximale`,
      detail: "Des corps de requête acceptent des chaînes de taille illimitée : risque de consommation de ressources et de validation trop permissive.",
      recommendation: "Ajoutez `maxLength` aux champs texte et une limite de taille de corps côté serveur.",
      evidence: sample(unboundedOps),
      cwe: "CWE-770",
      owasp: "API4",
    });
  }

  return { operations, anonymous: anon, findings };
}
