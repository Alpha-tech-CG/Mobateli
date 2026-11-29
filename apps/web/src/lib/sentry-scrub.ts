/**
 * Scrubber for error reports (Sentry) and span attributes: nothing secret
 * may leave the process in a log, a trace or an error message (cahier §10.3).
 *
 * Deterministic and dependency-free on purpose: the exact same file is copied
 * to apps/web/src/lib/sentry-scrub.ts (the web app deploys on its own, outside
 * the workspace), and a test checks that both copies stay identical.
 *
 * Three layers, each catching what the previous one cannot:
 *   1. structure — request bodies, cookies, local variables and the user's
 *      e-mail / IP are dropped whole; only harmless request headers are kept;
 *   2. keys — any value under a key that names a secret is replaced;
 *   3. values — known secret shapes inside free text (an exception message, a
 *      URL, a breadcrumb) are masked: bearer tokens, JWTs, provider keys,
 *      private keys, credentials in URLs, secret query parameters.
 */

export const FILTERED = "[Filtered]";

/** Keys whose value is a secret, whatever it looks like. */
const SENSITIVE_KEY =
  /pass(word|phrase|wd)?|secret|token|authori[sz]ation|^auth$|cookie|session|api[-_]?key|private[-_]?key|credential|signature|^sig$|dsn|encryption[-_]?key|^otp$|totp|mfa[-_]?code|jwt|bearer|webhook[-_]?secret/i;

/** Structures dropped whole: they hold what the user sent, not what broke. */
const DROPPED_KEYS = new Set(["data", "cookies", "vars", "body", "env"]);

/** Request headers worth keeping to understand an error; all others go. */
const SAFE_HEADERS = new Set([
  "accept",
  "accept-language",
  "content-length",
  "content-type",
  "host",
  "user-agent",
  "x-github-event",
  "x-gitlab-event",
  "x-request-id",
]);

/** Secret shapes inside free text, with what replaces them. */
const VALUE_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, FILTERED],
  [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, `$1 ${FILTERED}`],
  [/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, FILTERED],
  [/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g, FILTERED],
  [/\bglpat-[A-Za-z0-9_-]{20,}/g, FILTERED],
  [/\bcgk_[A-Za-z0-9_-]{20,}/g, FILTERED],
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, FILTERED],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}/g, FILTERED],
  [/\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}/g, FILTERED],
  [/\bwhsec_[A-Za-z0-9]{10,}/g, FILTERED],
  [/\bAIza[0-9A-Za-z_-]{35}/g, FILTERED],
  [/\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{8,}/g, FILTERED],
  // scheme://user:password@host — keep the scheme, drop the credentials.
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s:@/]+:[^\s@/]+@/gi, `$1${FILTERED}@`],
  // ?token=…&password=… in URLs and query strings.
  [
    /([?&;](?:access_token|refresh_token|id_token|token|api_key|apikey|key|secret|client_secret|password|passwd|code|state|signature|sig|session)=)[^&#\s"']+/gi,
    `$1${FILTERED}`,
  ],
];

const MAX_DEPTH = 12;

/** Mask every known secret shape in a piece of free text. */
export function scrubString(value: string): string {
  let out = value;
  for (const [pattern, replacement] of VALUE_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

function scrubHeaders(headers: unknown): Record<string, string> {
  const kept: Record<string, string> = {};
  if (!headers || typeof headers !== "object") return kept;
  for (const [name, value] of Object.entries(headers as Record<string, unknown>)) {
    if (SAFE_HEADERS.has(name.toLowerCase()) && typeof value === "string") kept[name] = scrubString(value);
  }
  return kept;
}

function scrubValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (typeof value === "string") return scrubString(value);
  if (value === null || typeof value !== "object") return value;
  if (depth >= MAX_DEPTH || seen.has(value)) return FILTERED;
  seen.add(value);
  if (Array.isArray(value)) return value.map((v) => scrubValue(v, depth + 1, seen));
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    if (DROPPED_KEYS.has(key)) continue;
    if (key === "headers") {
      out[key] = scrubHeaders(v);
    } else if (key === "user") {
      // Who hit the error is useful; how to reach them is not ours to send.
      const id = v && typeof v === "object" ? (v as { id?: unknown }).id : undefined;
      if (typeof id === "string" || typeof id === "number") out[key] = { id };
    } else if (SENSITIVE_KEY.test(key)) {
      out[key] = FILTERED;
    } else {
      out[key] = scrubValue(v, depth + 1, seen);
    }
  }
  return out;
}

/**
 * Scrub a Sentry event or breadcrumb (or any plain JSON-like object). Returns
 * a new object; the input is left untouched.
 */
export function scrubEvent<T>(event: T): T {
  return scrubValue(event, 0, new WeakSet()) as T;
}
