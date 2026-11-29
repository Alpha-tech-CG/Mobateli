import { createPrivateKey, randomUUID, sign } from "node:crypto";
import { OKTA_DOMAIN } from "@codegate/shared";

/**
 * HTTP side of the identity-provider log connectors (extension plateforme
 * phase C): read-only pulls of the Okta System Log and of the Microsoft Entra
 * ID sign-in / directory audit logs (Microsoft Graph).
 *
 * Guard rails:
 *  - only GET on log endpoints; the OAuth scopes requested are read-only
 *    (okta.logs.read; Graph .default resolving to AuditLog.Read.All) and an
 *    Entra token carrying any write permission is refused;
 *  - hosts are fixed (<org>.okta.com, login.microsoftonline.com,
 *    graph.microsoft.com): a pagination link pointing elsewhere is rejected,
 *    so a tampered response cannot make us call an arbitrary address;
 *  - each run is capped (pages, events) and stops early when the provider's
 *    rate-limit quota runs low — Okta's quota is shared with the tenant's other
 *    integrations, we must not starve them; a 429 is retried once after the
 *    advertised wait if short, otherwise the run stops and resumes next time;
 *  - the cursor only moves past what was actually read.
 * The HTTP client is injected so tests run against recorded payloads.
 */

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export interface PullLimits {
  /** Pages read per run (all streams together). */
  maxPages: number;
  /** Events read per run (all streams together). */
  maxEvents: number;
  /** Longest wait honoured after a 429 before giving up until the next run. */
  maxWaitMs: number;
  /** Stop when the provider says fewer requests than this remain. */
  reserve: number;
  /** Events per page (Okta ≤ 1000, Graph ≤ 999); defaults per provider. */
  pageSize?: number;
}

export const DEFAULT_LIMITS: PullLimits = { maxPages: 20, maxEvents: 10_000, maxWaitMs: 10_000, reserve: 5 };
/** First pull of a new connection goes back this far. */
export const INITIAL_DAYS = 7;
/** Entra logs can land a few minutes late: each query re-reads this overlap (duplicates are dropped by id). */
export const ENTRA_OVERLAP_MS = 15 * 60_000;
const TIMEOUT_MS = 15_000;
const USER_AGENT = "CodeGate-IdP-Logs/1.0 (read-only)";

export interface ClientDeps {
  fetch?: Fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: Date;
}

export class IdpError extends Error {
  constructor(
    /** Stable code shown to the user (no provider secret is ever in it). */
    public code: string,
    detail?: string,
  ) {
    super(detail ? `${code}: ${detail}` : code);
  }
}

export type PullStatus = "ok" | "partial" | "rate_limited";

export interface PullBatch {
  format: "okta" | "entra_signin" | "entra_audit";
  items: unknown[];
}

export interface PullResult<C> {
  batches: PullBatch[];
  cursor: C;
  status: PullStatus;
  pages: number;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Seconds to wait before retrying, from Retry-After (Graph) or X-Rate-Limit-Reset (Okta). */
export function waitMs(headers: Headers, now: Date): number {
  const retry = headers.get("retry-after");
  if (retry && /^\d+$/.test(retry.trim())) return Number(retry.trim()) * 1000;
  const reset = headers.get("x-rate-limit-reset");
  if (reset && /^\d+$/.test(reset.trim())) return Math.max(0, Number(reset.trim()) * 1000 - now.getTime());
  // No hint: assume a full minute (Okta's window) rather than hammering.
  return 60_000;
}

/** True when the provider says the quota is nearly spent. */
export function quotaLow(headers: Headers, reserve: number): boolean {
  const remaining = headers.get("x-rate-limit-remaining");
  return remaining !== null && /^\d+$/.test(remaining.trim()) && Number(remaining.trim()) <= reserve;
}

async function errorCode(res: Response): Promise<string | undefined> {
  // Provider error codes help the user fix the setup (missing licence, scope);
  // keep only a short, plain identifier.
  try {
    const body = (await res.json()) as { errorCode?: unknown; error?: unknown };
    const raw = typeof body.errorCode === "string" ? body.errorCode : typeof body.error === "string" ? body.error : typeof (body.error as { code?: unknown })?.code === "string" ? (body.error as { code: string }).code : undefined;
    return raw?.replace(/[^\w.-]/g, "").slice(0, 80);
  } catch {
    return undefined;
  }
}

type Call = { res: Response } | { rateLimited: true };

/** One request with the 429 policy; throws IdpError on auth/HTTP errors. */
async function call(url: string, init: RequestInit, limits: PullLimits, deps: Required<ClientDeps>): Promise<Call> {
  for (let attempt = 0; attempt < 2; attempt++) {
    let res: Response;
    try {
      res = await deps.fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS), headers: { "user-agent": USER_AGENT, accept: "application/json", ...(init.headers as Record<string, string>) } });
    } catch {
      throw new IdpError("network_error");
    }
    if (res.status === 429) {
      const wait = waitMs(res.headers, deps.now);
      if (attempt === 0 && wait <= limits.maxWaitMs) {
        await deps.sleep(wait);
        continue;
      }
      return { rateLimited: true };
    }
    if (res.status === 401) throw new IdpError("auth_failed", await errorCode(res));
    if (res.status === 403) throw new IdpError("forbidden", await errorCode(res));
    if (!res.ok) throw new IdpError(`http_${res.status}`, await errorCode(res));
    return { res };
  }
  return { rateLimited: true };
}

function withDefaults(deps: ClientDeps): Required<ClientDeps> {
  return { fetch: deps.fetch ?? ((u, i) => fetch(u, i)), sleep: deps.sleep ?? realSleep, now: deps.now ?? new Date() };
}

async function json(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    throw new IdpError("invalid_response");
  }
}

// ── Okta ─────────────────────────────────────────────────────────────

export interface OktaSettings {
  domain: string;
  authMode: "api_token" | "oauth";
  clientId?: string;
  keyId?: string;
}
export interface OktaCursor {
  /** Published time of the last event read. */
  since: string;
  /** Okta's polling link (holds the opaque `after` cursor): resumes exactly. */
  next?: string | null;
}

function assertOktaDomain(domain: string) {
  if (!OKTA_DOMAIN.test(domain)) throw new IdpError("invalid_domain");
}

/** Okta polling links must stay on the org's own /api/v1/logs. */
export function safeOktaNext(link: string | null | undefined, domain: string): string | null {
  if (!link) return null;
  try {
    const u = new URL(link);
    return u.protocol === "https:" && u.hostname === domain && u.pathname === "/api/v1/logs" && u.searchParams.has("after") ? u.toString() : null;
  } catch {
    return null;
  }
}

/** rel="next" target of an RFC 8288 Link header. */
export function nextLink(header: string | null): string | null {
  if (!header) return null;
  for (const part of header.split(",")) {
    const m = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(part.trim());
    if (m) return m[1]!;
  }
  return null;
}

/** private_key_jwt client assertion (RS256) for an Okta API service app. */
export function oktaClientAssertion(clientId: string, audience: string, privateKeyPem: string, keyId: string | undefined, now: Date): string {
  const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const iat = Math.floor(now.getTime() / 1000);
  const header = b64({ alg: "RS256", typ: "JWT", ...(keyId ? { kid: keyId } : {}) });
  const payload = b64({ iss: clientId, sub: clientId, aud: audience, iat, exp: iat + 300, jti: randomUUID() });
  let key;
  try {
    key = createPrivateKey(privateKeyPem);
  } catch {
    throw new IdpError("invalid_private_key");
  }
  const signature = sign("RSA-SHA256", Buffer.from(`${header}.${payload}`), key).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

async function oktaAuthorization(settings: OktaSettings, secret: string, limits: PullLimits, deps: Required<ClientDeps>): Promise<string> {
  if (settings.authMode === "api_token") return `SSWS ${secret}`;
  if (!settings.clientId) throw new IdpError("client_id_required");
  const tokenUrl = `https://${settings.domain}/oauth2/v1/token`;
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    // The only scope ever requested: reading the System Log.
    scope: "okta.logs.read",
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: oktaClientAssertion(settings.clientId, tokenUrl, secret, settings.keyId, deps.now),
  });
  const r = await call(tokenUrl, { method: "POST", body, headers: { "content-type": "application/x-www-form-urlencoded" } }, limits, deps);
  if ("rateLimited" in r) throw new IdpError("rate_limited");
  const token = (await json(r.res)) as { access_token?: unknown; scope?: unknown };
  if (typeof token.access_token !== "string") throw new IdpError("invalid_response");
  if (typeof token.scope === "string" && token.scope.split(" ").some((s) => s && s !== "okta.logs.read")) throw new IdpError("excessive_permissions", token.scope.slice(0, 200));
  return `Bearer ${token.access_token}`;
}

export async function pullOkta(settings: OktaSettings, secret: string, cursor: OktaCursor | null, depsIn: ClientDeps = {}, limits: PullLimits = DEFAULT_LIMITS): Promise<PullResult<OktaCursor>> {
  assertOktaDomain(settings.domain);
  const deps = withDefaults(depsIn);
  const authorization = await oktaAuthorization(settings, secret, limits, deps);
  const since = cursor?.since ?? new Date(deps.now.getTime() - INITIAL_DAYS * 86_400_000).toISOString();
  const out: OktaCursor = { since, next: cursor?.next ?? null };
  const items: unknown[] = [];
  let status: PullStatus = "ok";
  let pages = 0;

  const first = (pageSize: number) => {
    const u = new URL(`https://${settings.domain}/api/v1/logs`);
    u.searchParams.set("since", since);
    u.searchParams.set("sortOrder", "ASCENDING");
    u.searchParams.set("limit", String(pageSize));
    return u.toString();
  };
  let url = safeOktaNext(cursor?.next, settings.domain) ?? first(Math.min(1000, limits.pageSize ?? 1000, limits.maxEvents));

  while (true) {
    const r = await call(url, { method: "GET", headers: { authorization } }, limits, deps);
    if ("rateLimited" in r) {
      status = "rate_limited";
      break;
    }
    pages++;
    const page = await json(r.res);
    if (!Array.isArray(page)) throw new IdpError("invalid_response");
    items.push(...page);
    for (const e of page) {
      const published = (e as { published?: unknown })?.published;
      if (typeof published === "string" && published > out.since) out.since = published;
    }
    const next = safeOktaNext(nextLink(r.res.headers.get("link")), settings.domain);
    // The polling link is only kept once its page has been read.
    if (next) out.next = next;
    const pageSize = Number(new URL(url).searchParams.get("limit") ?? 1000);
    // A short page means we are caught up; the stored link resumes from here.
    if (!next || page.length < pageSize) break;
    if (quotaLow(r.res.headers, limits.reserve)) {
      status = "rate_limited";
      break;
    }
    if (pages >= limits.maxPages || items.length >= limits.maxEvents) {
      status = "partial";
      break;
    }
    url = next;
  }
  return { batches: [{ format: "okta", items }], cursor: out, status, pages };
}

// ── Microsoft Entra ID (Graph) ───────────────────────────────────────

export interface EntraSettings {
  tenantId: string;
  clientId: string;
}
export interface EntraStreamCursor {
  /** Latest event time fully read. */
  since: string;
  /** Unfinished pagination of the last run, resumed first. */
  next?: string | null;
  /** Latest time seen by that unfinished run (becomes `since` when done). */
  pendingSince?: string | null;
}
export interface EntraCursor {
  signIns: EntraStreamCursor;
  audits: EntraStreamCursor;
}

const GRAPH = "https://graph.microsoft.com/v1.0/auditLogs/";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Application permissions that change something: never accepted. */
const WRITE_ROLE = /(ReadWrite|\.Write|\.Send|\.Manage|FullControl|\.Create|\.Delete|Invite|Revoke|Disable|Update)/i;

const STREAMS = {
  signIns: { path: "signIns", field: "createdDateTime", format: "entra_signin" as const },
  audits: { path: "directoryAudits", field: "activityDateTime", format: "entra_audit" as const },
};

export function safeGraphNext(link: unknown, path: string): string | null {
  if (typeof link !== "string") return null;
  return link.startsWith(`${GRAPH}${path}?`) ? link : null;
}

/** Application roles granted in a Graph access token (claims are only read, not trusted for auth). */
export function tokenRoles(accessToken: string): string[] {
  try {
    const claims = JSON.parse(Buffer.from(accessToken.split(".")[1] ?? "", "base64url").toString("utf8")) as { roles?: unknown };
    return Array.isArray(claims.roles) ? claims.roles.filter((r): r is string => typeof r === "string") : [];
  } catch {
    return [];
  }
}

export async function entraToken(settings: EntraSettings, secret: string, limits: PullLimits, deps: Required<ClientDeps>): Promise<{ authorization: string; roles: string[] }> {
  if (!GUID.test(settings.tenantId) || !GUID.test(settings.clientId)) throw new IdpError("invalid_tenant");
  const body = new URLSearchParams({ grant_type: "client_credentials", client_id: settings.clientId, client_secret: secret, scope: "https://graph.microsoft.com/.default" });
  const r = await call(`https://login.microsoftonline.com/${settings.tenantId}/oauth2/v2.0/token`, { method: "POST", body, headers: { "content-type": "application/x-www-form-urlencoded" } }, limits, deps).catch((err: unknown) => {
    // A bad secret comes back as 400/401 invalid_client from the token endpoint.
    if (err instanceof IdpError && /^http_400|^auth_failed/.test(err.code)) throw new IdpError("auth_failed", err.message.split(": ")[1]);
    throw err;
  });
  if ("rateLimited" in r) throw new IdpError("rate_limited");
  const token = (await json(r.res)) as { access_token?: unknown };
  if (typeof token.access_token !== "string") throw new IdpError("invalid_response");
  const roles = tokenRoles(token.access_token);
  const excessive = roles.filter((role) => WRITE_ROLE.test(role));
  if (excessive.length) throw new IdpError("excessive_permissions", excessive.slice(0, 5).join(" "));
  return { authorization: `Bearer ${token.access_token}`, roles };
}

async function pullStream(
  key: keyof typeof STREAMS,
  authorization: string,
  cursor: EntraStreamCursor,
  budget: { pages: number; events: number },
  limits: PullLimits,
  deps: Required<ClientDeps>,
): Promise<{ items: unknown[]; cursor: EntraStreamCursor; status: PullStatus; pages: number }> {
  const s = STREAMS[key];
  const top = Math.max(1, Math.min(limits.pageSize ?? 500, 999, budget.events));
  const fresh = () => {
    const from = new Date(new Date(cursor.since).getTime() - ENTRA_OVERLAP_MS).toISOString();
    return `${GRAPH}${s.path}?$filter=${encodeURIComponent(`${s.field} ge ${from}`)}&$top=${top}`;
  };
  const resuming = safeGraphNext(cursor.next, s.path);
  let url = resuming ?? fresh();
  // Graph lists newest first: the new `since` is only safe once every page is read.
  let maxSeen = (resuming ? cursor.pendingSince : null) ?? cursor.since;
  const items: unknown[] = [];
  let pages = 0;
  while (true) {
    const r = await call(url, { method: "GET", headers: { authorization } }, limits, deps);
    if ("rateLimited" in r) return { items, cursor: { since: cursor.since, next: url, pendingSince: maxSeen }, status: "rate_limited", pages };
    pages++;
    const page = (await json(r.res)) as { value?: unknown; "@odata.nextLink"?: unknown };
    if (!Array.isArray(page.value)) throw new IdpError("invalid_response");
    items.push(...page.value);
    for (const e of page.value) {
      const t = (e as Record<string, unknown>)?.[s.field];
      if (typeof t === "string" && t > maxSeen) maxSeen = t;
    }
    const next = safeGraphNext(page["@odata.nextLink"], s.path);
    if (!next) return { items, cursor: { since: maxSeen, next: null, pendingSince: null }, status: "ok", pages };
    const pending = { since: cursor.since, next, pendingSince: maxSeen };
    if (quotaLow(r.res.headers, limits.reserve)) return { items, cursor: pending, status: "rate_limited", pages };
    if (pages >= budget.pages || items.length >= budget.events) return { items, cursor: pending, status: "partial", pages };
    url = next;
  }
}

export async function pullEntra(settings: EntraSettings, secret: string, cursor: EntraCursor | null, depsIn: ClientDeps = {}, limits: PullLimits = DEFAULT_LIMITS): Promise<PullResult<EntraCursor>> {
  const deps = withDefaults(depsIn);
  const { authorization } = await entraToken(settings, secret, limits, deps);
  const start = new Date(deps.now.getTime() - INITIAL_DAYS * 86_400_000).toISOString();
  const current: EntraCursor = cursor ?? { signIns: { since: start }, audits: { since: start } };
  // Each stream gets half the budget: a busy sign-in log must not starve admin events.
  const budget = { pages: Math.max(1, Math.floor(limits.maxPages / 2)), events: Math.max(1, Math.floor(limits.maxEvents / 2)) };
  const signIns = await pullStream("signIns", authorization, current.signIns, budget, limits, deps);
  // Once throttled, the audit stream waits for the next run too.
  const audits =
    signIns.status === "rate_limited"
      ? { items: [], cursor: current.audits, status: "rate_limited" as const, pages: 0 }
      : await pullStream("audits", authorization, current.audits, budget, limits, deps);
  const rank: Record<PullStatus, number> = { ok: 0, partial: 1, rate_limited: 2 };
  return {
    batches: [
      { format: "entra_signin", items: signIns.items },
      { format: "entra_audit", items: audits.items },
    ],
    cursor: { signIns: signIns.cursor, audits: audits.cursor },
    status: rank[signIns.status] >= rank[audits.status] ? signIns.status : audits.status,
    pages: signIns.pages + audits.pages,
  };
}

/** Connection test: authenticate and read one event of each log, nothing stored. */
export async function testIdp(
  provider: "okta" | "entra",
  settings: OktaSettings | EntraSettings,
  secret: string,
  depsIn: ClientDeps = {},
): Promise<{ ok: true; streams: { name: string; sample: number }[]; roles?: string[] }> {
  const deps = withDefaults(depsIn);
  const limits = { ...DEFAULT_LIMITS, maxWaitMs: 2_000 };
  if (provider === "okta") {
    const s = settings as OktaSettings;
    assertOktaDomain(s.domain);
    const authorization = await oktaAuthorization(s, secret, limits, deps);
    const since = new Date(deps.now.getTime() - INITIAL_DAYS * 86_400_000).toISOString();
    const r = await call(`https://${s.domain}/api/v1/logs?since=${encodeURIComponent(since)}&limit=1`, { method: "GET", headers: { authorization } }, limits, deps);
    if ("rateLimited" in r) throw new IdpError("rate_limited");
    const page = await json(r.res);
    if (!Array.isArray(page)) throw new IdpError("invalid_response");
    return { ok: true, streams: [{ name: "System Log", sample: page.length }] };
  }
  const { authorization, roles } = await entraToken(settings as EntraSettings, secret, limits, deps);
  const streams: { name: string; sample: number }[] = [];
  for (const [name, path] of [["Connexions", "signIns"], ["Audit de l'annuaire", "directoryAudits"]] as const) {
    const r = await call(`${GRAPH}${path}?$top=1`, { method: "GET", headers: { authorization } }, limits, deps);
    if ("rateLimited" in r) throw new IdpError("rate_limited");
    const page = (await json(r.res)) as { value?: unknown };
    if (!Array.isArray(page.value)) throw new IdpError("invalid_response");
    streams.push({ name, sample: page.value.length });
  }
  return { ok: true, streams, roles };
}
