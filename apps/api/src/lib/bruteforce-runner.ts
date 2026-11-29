import { randomBytes } from "node:crypto";
import { lookup, resolveTxt } from "node:dns/promises";
import { isIP } from "node:net";
import type { Observation } from "../analysis/bruteforce.js";

/**
 * Outbound side of BruteForce Shield: ownership verification and the
 * low-volume, sequential test requests. Guard rails (extension §2, §10.1):
 * HTTPS only, verified origin only, public addresses only (no SSRF into
 * private networks), no redirects followed, ≤ 20 requests, paced.
 */

export const USER_AGENT = "CodeGate-BruteForceShield/1.0 (authorized security test)";
const TIMEOUT_MS = 8_000;
const PACE_MS = 250;

export function isPrivateAddress(ip: string): boolean {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number) as [number, number];
    return (
      a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224
    );
  }
  const v6 = ip.toLowerCase();
  if (v6.startsWith("::ffff:")) return isPrivateAddress(v6.slice(7));
  return v6 === "::1" || v6 === "::" || v6.startsWith("fc") || v6.startsWith("fd") || v6.startsWith("fe80");
}

export class TargetRejected extends Error {}

/** Refuse origins that resolve to loopback / private / link-local ranges. */
export async function assertPublicOrigin(origin: string): Promise<URL> {
  const url = new URL(origin);
  if (url.protocol !== "https:") throw new TargetRejected("https_required");
  const addrs = await lookup(url.hostname, { all: true }).catch(() => []);
  if (!addrs.length) throw new TargetRejected("unresolvable_host");
  if (addrs.some((a) => isPrivateAddress(a.address))) throw new TargetRejected("private_address");
  return url;
}

export function newVerificationToken(): string {
  return "cg-verify-" + randomBytes(18).toString("base64url");
}

/**
 * Ownership proof: either a DNS TXT record
 *   _codegate-verification.<host>  "codegate-verification=<token>"
 * or a file at <origin>/.well-known/codegate-verification.txt containing it.
 */
export async function verifyOwnership(
  origin: string,
  token: string,
): Promise<{ verified: boolean; method: "dns" | "file" | null }> {
  const url = await assertPublicOrigin(origin);
  try {
    const records = await resolveTxt(`_codegate-verification.${url.hostname}`);
    if (records.some((chunks) => chunks.join("").trim() === `codegate-verification=${token}`)) {
      return { verified: true, method: "dns" };
    }
  } catch {
    /* no TXT record — try the file */
  }
  try {
    const res = await fetch(new URL("/.well-known/codegate-verification.txt", url), {
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "user-agent": USER_AGENT },
    });
    if (res.ok && (await res.text()).trim().slice(0, 200).includes(token)) {
      return { verified: true, method: "file" };
    }
  } catch {
    /* unreachable or redirected */
  }
  return { verified: false, method: null };
}

export interface LoginProbe {
  origin: string;
  endpoint: string;
  emailField: string;
  passwordField: string;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** One JSON POST to an endpoint of the verified origin (never another one). */
export async function postJson(
  origin: string,
  endpoint: string,
  payload: Record<string, unknown>,
  attempt: number,
  fetchImpl: typeof fetch = fetch,
  headers: Record<string, string> = {},
): Promise<Observation> {
  return sendRequest(origin, endpoint, { method: "POST", payload, headers }, attempt, fetchImpl);
}

/** One request to an endpoint of the verified origin (never another one). */
export async function sendRequest(
  origin: string,
  endpoint: string,
  req: { method: "GET" | "POST"; payload?: Record<string, unknown> | null; headers?: Record<string, string> },
  attempt: number,
  fetchImpl: typeof fetch = fetch,
): Promise<Observation> {
  const url = new URL(endpoint, origin);
  if (url.origin !== new URL(origin).origin) throw new TargetRejected("endpoint_outside_origin");
  const started = performance.now();
  const withBody = req.method === "POST";
  try {
    const res = await fetchImpl(url, {
      method: req.method,
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: {
        ...(withBody ? { "content-type": "application/json" } : {}),
        "user-agent": USER_AGENT,
        ...req.headers,
      },
      ...(withBody ? { body: JSON.stringify(req.payload ?? {}) } : {}),
    });
    const body = (await res.text()).slice(0, 2000).toLowerCase();
    return {
      attempt,
      status: res.status,
      ms: Math.round(performance.now() - started),
      body,
      retryAfter: res.headers.get("retry-after"),
    };
  } catch {
    return { attempt, status: 0, ms: Math.round(performance.now() - started), body: "", retryAfter: null };
  }
}

/** One failed login attempt with a random wrong password. */
export async function attemptLogin(
  probe: LoginProbe,
  account: string,
  attempt: number,
  fetchImpl: typeof fetch = fetch,
  headers: Record<string, string> = {},
): Promise<Observation> {
  return postJson(
    probe.origin,
    probe.endpoint,
    {
      [probe.emailField]: account,
      // Never a guess: a random value that cannot be anyone's password.
      [probe.passwordField]: "cg-wrong-" + randomBytes(12).toString("base64url"),
    },
    attempt,
    fetchImpl,
    headers,
  );
}

// ─── Distributed attack simulation (§4.3) ─────────────────────────────────

const SIM_BROWSERS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
  "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
  "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
];

/**
 * Headers of simulated identity `n` (1-based). The User-Agent keeps a
 * CodeGate marker so the target's logs show an authorized test, never a real
 * browser. X-Forwarded-For uses TEST-NET-3 (RFC 5737, 203.0.113.0/24): those
 * addresses belong to nobody, so no real client is ever impersonated.
 */
export function simulatedIdentity(n: number, forwardedFor: boolean): Record<string, string> {
  const ua = `${SIM_BROWSERS[(n - 1) % SIM_BROWSERS.length]} CodeGate-BruteForceShield/1.0 (simulated identity ${n})`;
  return forwardedFor ? { "user-agent": ua, "x-forwarded-for": `203.0.113.${10 + n}` } : { "user-agent": ua };
}

/**
 * Failed logins on one account, identity i % k for attempt i, until blocked
 * or `max`. Then a fresh identity on a non-existent account: still blocked
 * means the block is not tied to the account.
 */
export async function runDistributedProbe(
  probe: LoginProbe,
  account: string,
  max: number,
  identities: number,
  forwardedFor: boolean,
  isBlockedFn: (o: Observation) => boolean,
  fetchImpl: typeof fetch = fetch,
): Promise<{ observations: (Observation & { identity: number })[]; scopeProbe: Observation | null }> {
  const observations: (Observation & { identity: number })[] = [];
  for (let i = 1; i <= max; i++) {
    const identity = ((i - 1) % identities) + 1;
    const o = await attemptLogin(probe, account, i, fetchImpl, simulatedIdentity(identity, forwardedFor));
    observations.push({ ...o, identity });
    if (isBlockedFn(o)) break;
    if (i < max) await sleep(PACE_MS);
  }
  let scopeProbe: Observation | null = null;
  if (observations.some(isBlockedFn)) {
    await sleep(PACE_MS);
    scopeProbe = await attemptLogin(probe, nonExistentAccount(), max + 1, fetchImpl, simulatedIdentity(identities + 1, forwardedFor));
  }
  return { observations, scopeProbe };
}

// ─── API abuse detection (§4.3, §4.4) ─────────────────────────────────────

export interface ApiAbuseProbe {
  origin: string;
  endpoint: string;
  method: "GET" | "POST";
  /** Header carrying the key / token (e.g. authorization, x-api-key). */
  authHeader: string | null;
  /** Never stored, never logged. */
  authValue: string | null;
  secondAuthValue: string | null;
}

/** Requests in flight at once, and the pause between waves: a burst, not a flood. */
export const API_CONCURRENCY = 5;
const WAVE_PAUSE_MS = 50;
/** Hard cap, whatever the caller asks. */
export const API_MAX_BURST = 150;

/**
 * A paced burst: waves of API_CONCURRENCY requests until a 429, `burst`
 * requests, or 3 consecutive errors (5xx / unreachable: the target is
 * struggling, so the test stops instead of pushing it over).
 */
export async function runApiAbuseProbe(
  probe: ApiAbuseProbe,
  burst: number,
  fetchImpl: typeof fetch = fetch,
): Promise<{ observations: Observation[]; secondKey: Observation | null; aborted: boolean; durationMs: number }> {
  const total = Math.min(burst, API_MAX_BURST);
  const headers = (value: string | null): Record<string, string> =>
    probe.authHeader && value ? { [probe.authHeader]: value } : {};
  const req = (value: string | null) => ({ method: probe.method, payload: probe.method === "POST" ? {} : null, headers: headers(value) });
  const observations: Observation[] = [];
  let errorsInARow = 0;
  let aborted = false;
  const started = performance.now();
  for (let next = 1; next <= total; next += API_CONCURRENCY) {
    const wave = Array.from({ length: Math.min(API_CONCURRENCY, total - next + 1) }, (_, j) =>
      sendRequest(probe.origin, probe.endpoint, req(probe.authValue), next + j, fetchImpl),
    );
    const results = await Promise.all(wave);
    observations.push(...results);
    for (const o of results) errorsInARow = o.status === 0 || o.status >= 500 ? errorsInARow + 1 : 0;
    if (results.some((o) => o.status === 429)) break;
    if (errorsInARow >= 3) {
      aborted = true;
      break;
    }
    await sleep(WAVE_PAUSE_MS);
  }
  const durationMs = Math.round(performance.now() - started);
  let secondKey: Observation | null = null;
  if (probe.secondAuthValue && observations.some((o) => o.status === 429)) {
    secondKey = await sendRequest(probe.origin, probe.endpoint, req(probe.secondAuthValue), total + 1, fetchImpl);
  }
  return { observations, secondKey, aborted, durationMs };
}

export interface OtpProbe {
  origin: string;
  endpoint: string;
  /** Field carrying the account, when the endpoint needs one. */
  accountField: string | null;
  codeField: string;
  /** Constant fields the endpoint needs (challenge id…). Never stored. */
  extra: Record<string, string>;
}

/** A random 6-digit code (the chance it is the right one is one in a million). */
export const randomOtp = () => String(randomBytes(4).readUInt32BE(0) % 1_000_000).padStart(6, "0");

const otpPayload = (probe: OtpProbe, account: string, code: string) => ({
  ...probe.extra,
  ...(probe.accountField ? { [probe.accountField]: account } : {}),
  [probe.codeField]: code,
});

/**
 * US04. With a fresh valid code: use it, then use it again (reuse). Then
 * wrong codes until the endpoint blocks or invalidates, or `max` is reached.
 * The reuse check runs first: after the wrong codes the account may be locked.
 */
export async function runOtpProbe(
  probe: OtpProbe,
  account: string,
  max: number,
  stop: (o: Observation) => boolean,
  validCode: string | null,
  fetchImpl: typeof fetch = fetch,
): Promise<{ reuse: { first: Observation; second: Observation } | null; wrong: Observation[] }> {
  let reuse: { first: Observation; second: Observation } | null = null;
  if (validCode) {
    const first = await postJson(probe.origin, probe.endpoint, otpPayload(probe, account, validCode), 0, fetchImpl);
    await sleep(PACE_MS);
    const second = await postJson(probe.origin, probe.endpoint, otpPayload(probe, account, validCode), 0, fetchImpl);
    reuse = { first, second };
    await sleep(PACE_MS);
  }
  const wrong: Observation[] = [];
  for (let i = 1; i <= max; i++) {
    let code = randomOtp();
    if (code === validCode) code = randomOtp();
    const o = await postJson(probe.origin, probe.endpoint, otpPayload(probe, account, code), i, fetchImpl);
    wrong.push(o);
    if (stop(o)) break;
    if (i < max) await sleep(PACE_MS);
  }
  return { reuse, wrong };
}

/** Longest wait of the OTP expiry test (10 min): it runs in a background job. */
export const OTP_EXPIRY_MAX_DELAY_S = 600;

/**
 * OTP expiry: wait `delaySeconds`, then submit the never used valid code
 * once. `wait` is injectable so the tests do not sleep for minutes.
 */
export async function runOtpExpiryProbe(
  probe: OtpProbe,
  account: string,
  validCode: string,
  delaySeconds: number,
  fetchImpl: typeof fetch = fetch,
  wait: (ms: number) => Promise<void> = sleep,
): Promise<Observation> {
  await wait(Math.min(delaySeconds, OTP_EXPIRY_MAX_DELAY_S) * 1000);
  return postJson(probe.origin, probe.endpoint, otpPayload(probe, account, validCode), 1, fetchImpl);
}

export interface ResetProbe {
  origin: string;
  /** Endpoint that sends the reset e-mail. */
  endpoint: string;
  accountField: string;
  /** Endpoint that sets the new password with a token (optional check). */
  confirmEndpoint: string | null;
  tokenField: string;
  passwordField: string;
}

/**
 * Reset password: three pairs (test account / non-existent account) for
 * enumeration, then more requests for the test account until the endpoint
 * limits them or `max` is reached. Every request for the test account sends
 * it an e-mail. Optionally, an already used token is submitted once.
 */
export async function runResetProbe(
  probe: ResetProbe,
  account: string,
  max: number,
  isBlockedFn: (o: Observation) => boolean,
  usedToken: string | null,
  fetchImpl: typeof fetch = fetch,
): Promise<{ requests: Observation[]; missing: Observation[]; usedToken: Observation | null }> {
  const requests: Observation[] = [];
  const missing: Observation[] = [];
  for (let i = 1; i <= max; i++) {
    const o = await postJson(probe.origin, probe.endpoint, { [probe.accountField]: account }, i, fetchImpl);
    requests.push(o);
    if (isBlockedFn(o)) break;
    await sleep(PACE_MS);
    if (missing.length < 3) {
      missing.push(await postJson(probe.origin, probe.endpoint, { [probe.accountField]: nonExistentAccount() }, i, fetchImpl));
      await sleep(PACE_MS);
    }
  }
  let used: Observation | null = null;
  if (usedToken && probe.confirmEndpoint) {
    used = await postJson(
      probe.origin,
      probe.confirmEndpoint,
      { [probe.tokenField]: usedToken, [probe.passwordField]: "cg-probe-" + randomBytes(18).toString("base64url") },
      0,
      fetchImpl,
    );
  }
  return { requests, missing, usedToken: used };
}

/** Sequential failed attempts until blocked or `max` reached. */
export async function runLockoutProbe(
  probe: LoginProbe,
  account: string,
  max: number,
  isBlocked: (o: Observation) => boolean,
  fetchImpl: typeof fetch = fetch,
): Promise<Observation[]> {
  const out: Observation[] = [];
  for (let i = 1; i <= max; i++) {
    const o = await attemptLogin(probe, account, i, fetchImpl);
    out.push(o);
    if (isBlocked(o)) break;
    if (i < max) await sleep(PACE_MS);
  }
  return out;
}

/** A syntactically valid address that cannot belong to anyone (RFC 6761). */
export function nonExistentAccount(): string {
  return `codegate-probe-${randomBytes(6).toString("hex")}@example.invalid`;
}
