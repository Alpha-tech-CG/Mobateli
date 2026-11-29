import { test } from "node:test";
import assert from "node:assert/strict";
import {
  gradeApiAbuse,
  gradeDistributed,
  gradeOtpExpiry,
  isBlocked,
  type Observation,
} from "../../analysis/bruteforce.js";
import {
  API_MAX_BURST,
  runApiAbuseProbe,
  runDistributedProbe,
  runOtpExpiryProbe,
  simulatedIdentity,
} from "../bruteforce-runner.js";
import { captchaDue } from "../throttle.js";
import { SITEVERIFY_URL, TURNSTILE_TEST_KEYS, verifyTurnstile } from "../turnstile.js";
import { API_LIMIT, startAuthSandbox, TEST_ACCOUNT, VALID_OTP } from "./auth-apps.fixture.js";

/**
 * Distributed attack, API abuse and OTP expiry: the real probes against the
 * vulnerable and hardened sandbox apps, plus the CAPTCHA building blocks of
 * CodeGate's own login.
 */

const obs = (attempt: number, status: number, retryAfter: string | null = null): Observation => ({
  attempt,
  status,
  ms: 5,
  body: status === 429 ? "too many" : "",
  retryAfter,
});

// ─── Distributed attack ──────────────────────────────────────────────────

async function distributed(kind: "vulnerable" | "hardened", forwardedFor: boolean) {
  const app = await startAuthSandbox(kind);
  try {
    const probe = { origin: app.origin, endpoint: "/login", emailField: "email", passwordField: "password" };
    const run = await runDistributedProbe(probe, TEST_ACCOUNT, 12, 4, forwardedFor, isBlocked);
    return { run, graded: gradeDistributed({ ...run, identities: 4, forwardedFor, policyMax: null }) };
  } finally {
    await app.close();
  }
}

test("distributed sandbox: a per-client counter lets rotating identities through — fail", async () => {
  const { run, graded } = await distributed("vulnerable", true);
  assert.equal(graded.result, "fail", graded.summary);
  assert.equal(run.observations.length, 12, "never blocked: 3 failures per identity");
  assert.deepEqual([...new Set(run.observations.map((o) => o.identity))], [1, 2, 3, 4]);
  assert.match(graded.summary, /X-Forwarded-For/);
  assert.match(graded.summary, /compteur par compte/);
});

test("distributed sandbox: without trusted X-Forwarded-For the report says so", async () => {
  const { graded } = await distributed("vulnerable", false);
  assert.equal(graded.result, "fail");
  assert.match(graded.summary, /seule IP de CodeGate/);
  assert.match(graded.summary, /non modifié/);
});

test("distributed sandbox: a per-account counter blocks whatever the identity — pass", async () => {
  const { run, graded } = await distributed("hardened", true);
  assert.equal(graded.result, "pass", graded.summary);
  assert.equal(graded.blockedAfter, 6);
  assert.equal(graded.scope, "account");
  assert.ok(run.scopeProbe && !isBlocked(run.scopeProbe), "another account still answered normally");
});

test("distributed grading: blocked for everyone is a per-IP / global block — warn", () => {
  const observations = [obs(1, 401), obs(2, 401), obs(3, 429, "60")];
  const graded = gradeDistributed({ observations, identities: 3, forwardedFor: false, scopeProbe: obs(4, 429, "60"), policyMax: null });
  assert.equal(graded.result, "warn");
  assert.equal(graded.scope, "ip");
  assert.match(graded.summary, /par IP/);
});

test("simulated identities: documentation addresses only, CodeGate marker kept", () => {
  const id = simulatedIdentity(3, true);
  assert.equal(id["x-forwarded-for"], "203.0.113.13");
  assert.match(id["user-agent"]!, /CodeGate-BruteForceShield.*simulated identity 3/);
  assert.equal(simulatedIdentity(3, false)["x-forwarded-for"], undefined);
});

// ─── API abuse ───────────────────────────────────────────────────────────

async function apiAbuse(kind: "vulnerable" | "hardened", burst: number, second: string | null) {
  const app = await startAuthSandbox(kind);
  try {
    const run = await runApiAbuseProbe(
      { origin: app.origin, endpoint: "/api/items", method: "GET", authHeader: "x-api-key", authValue: "key-a", secondAuthValue: second },
      burst,
    );
    return { run, graded: gradeApiAbuse({ ...run, policyMax: API_LIMIT, windowSeconds: 60 }) };
  } finally {
    await app.close();
  }
}

test("API sandbox: no 429 past the policy — fail", async () => {
  const { run, graded } = await apiAbuse("vulnerable", 30, "key-b");
  assert.equal(graded.result, "fail", graded.summary);
  assert.equal(run.observations.length, 30);
  assert.equal(run.secondKey, null, "the second key is only tried once the first one is limited");
  assert.match(graded.summary, /Aucune réponse 429/);
});

test("API sandbox: 429 + Retry-After per key, another key still served — pass", async () => {
  const { run, graded } = await apiAbuse("hardened", 60, "key-b");
  assert.equal(graded.result, "pass", graded.summary);
  assert.equal(graded.blockedAfter, API_LIMIT + 1);
  assert.ok(run.observations.length <= API_LIMIT + 5, "stops at the wave that got the 429");
  assert.equal(run.secondKey?.status, 200);
  assert.match(graded.summary, /par clé/);
});

test("API grading: 429 without Retry-After, or shared by every key — warn", () => {
  const observations = [obs(1, 200), obs(2, 429)];
  const noRetry = gradeApiAbuse({ observations, policyMax: 10, windowSeconds: 60, secondKey: null, aborted: false, durationMs: 100 });
  assert.equal(noRetry.result, "warn");
  assert.match(noRetry.summary, /Retry-After/);
  const shared = gradeApiAbuse({
    observations: [obs(1, 200), obs(2, 429, "30")],
    policyMax: 10,
    windowSeconds: 60,
    secondKey: obs(3, 429, "30"),
    aborted: false,
    durationMs: 100,
  });
  assert.equal(shared.result, "warn");
  assert.match(shared.summary, /partagée/);
  const aborted = gradeApiAbuse({ observations: [obs(1, 503), obs(2, 503), obs(3, 503)], policyMax: 10, windowSeconds: 60, secondKey: null, aborted: true, durationMs: 100 });
  assert.equal(aborted.result, "warn");
  assert.match(aborted.summary, /arrêté/);
});

test("API probe: capped, and stops on repeated server errors", async () => {
  let calls = 0;
  const failing: typeof fetch = async () => {
    calls++;
    return new Response("boom", { status: 503 });
  };
  const run = await runApiAbuseProbe(
    { origin: "https://api.example.test", endpoint: "/v1/x", method: "GET", authHeader: null, authValue: null, secondAuthValue: null },
    10_000,
    failing,
  );
  assert.equal(run.aborted, true);
  assert.ok(calls <= 5, "one wave at most");
  let served = 0;
  const ok: typeof fetch = async () => {
    served++;
    return new Response("{}", { status: 200 });
  };
  await runApiAbuseProbe(
    { origin: "https://api.example.test", endpoint: "/v1/x", method: "GET", authHeader: null, authValue: null, secondAuthValue: null },
    10_000,
    ok,
  );
  assert.equal(served, API_MAX_BURST);
});

// ─── OTP expiry ──────────────────────────────────────────────────────────

async function expiry(kind: "vulnerable" | "hardened", delaySeconds: number) {
  let t = 0;
  const app = await startAuthSandbox(kind, { now: () => t });
  try {
    const probe = { origin: app.origin, endpoint: "/otp", accountField: "email", codeField: "code", extra: { challenge: "ch-1" } };
    const o = await runOtpExpiryProbe(probe, TEST_ACCOUNT, VALID_OTP, delaySeconds, fetch, async (ms) => {
      t += ms; // the fake clock: no real wait
    });
    return gradeOtpExpiry(o, delaySeconds);
  } finally {
    await app.close();
  }
}

test("OTP expiry sandbox: still accepted after 5 min — fail", async () => {
  const graded = await expiry("vulnerable", 300);
  assert.equal(graded.result, "fail", graded.summary);
  assert.match(graded.summary, /encore accepté après 5 min/);
});

test("OTP expiry sandbox: refused after 5 min — pass", async () => {
  const graded = await expiry("hardened", 300);
  assert.equal(graded.result, "pass", graded.summary);
  assert.match(graded.summary, /refusé après 5 min/);
});

test("OTP expiry sandbox: accepted after 1 min proves nothing yet — warn", async () => {
  const graded = await expiry("hardened", 60);
  assert.equal(graded.result, "warn");
  assert.match(graded.summary, /Relancez avec 5 min/);
});

test("OTP expiry: the wait is capped at 10 minutes", async () => {
  let waited = 0;
  const ok: typeof fetch = async () => new Response("{}", { status: 400 });
  await runOtpExpiryProbe(
    { origin: "https://x.example.test", endpoint: "/otp", accountField: null, codeField: "code", extra: {} },
    TEST_ACCOUNT,
    "123456",
    3600,
    ok,
    async (ms) => {
      waited = ms;
    },
  );
  assert.equal(waited, 600_000);
});

// ─── CAPTCHA on CodeGate's own login ─────────────────────────────────────

test("captcha: due from the threshold inside the window, and right after a lock", () => {
  const now = new Date("2026-11-29T12:00:00Z");
  const ago = (s: number) => new Date(now.getTime() - s * 1000);
  assert.equal(captchaDue(null, 3, 600, now), false);
  assert.equal(captchaDue({ failures: 2, windowStart: ago(60), lockedUntil: null }, 3, 600, now), false);
  assert.equal(captchaDue({ failures: 3, windowStart: ago(60), lockedUntil: null }, 3, 600, now), true);
  assert.equal(captchaDue({ failures: 3, windowStart: ago(700), lockedUntil: null }, 3, 600, now), false, "window over");
  assert.equal(captchaDue({ failures: 0, windowStart: now, lockedUntil: ago(120) }, 3, 600, now), true, "just unlocked");
  assert.equal(captchaDue({ failures: 0, windowStart: now, lockedUntil: ago(900) }, 3, 600, now), false);
});

test("turnstile: asks Cloudflare with the secret and token, fails closed", async () => {
  let sent: URLSearchParams | null = null;
  const cloudflare: typeof fetch = async (url, init) => {
    assert.equal(String(url), SITEVERIFY_URL);
    sent = init!.body as URLSearchParams;
    const pass = sent.get("secret") === TURNSTILE_TEST_KEYS.secretAlwaysPasses && sent.get("response") === TURNSTILE_TEST_KEYS.dummyToken;
    return Response.json(pass ? { success: true, "error-codes": [] } : { success: false, "error-codes": ["invalid-input-response"] });
  };
  const ok = await verifyTurnstile(TURNSTILE_TEST_KEYS.secretAlwaysPasses, TURNSTILE_TEST_KEYS.dummyToken, "203.0.113.5", cloudflare);
  assert.equal(ok.success, true);
  assert.equal(sent!.get("remoteip"), "203.0.113.5");
  const bad = await verifyTurnstile(TURNSTILE_TEST_KEYS.secretAlwaysFails, TURNSTILE_TEST_KEYS.dummyToken, null, cloudflare);
  assert.equal(bad.success, false);
  const down = await verifyTurnstile(TURNSTILE_TEST_KEYS.secretAlwaysPasses, "tok", null, async () => {
    throw new Error("network");
  });
  assert.deepEqual(down, { success: false, errors: ["unreachable"] });
  assert.equal((await verifyTurnstile("s", "", null, cloudflare)).success, false);
});

// ─── Request schema ──────────────────────────────────────────────────────

test("test request: new types and their guard rails", async () => {
  const { runBruteForceTestSchema } = await import("@codegate/shared");
  const base = { targetId: "8d0f3c3e-1c1a-4b1e-9a43-3a2f2b6f9c11", endpoint: "/api/items" };
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "api_abuse" }).success, true, "no test account needed");
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "api_abuse", burst: 500 }).success, false, "burst capped");
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "api_abuse", authValue: "k" }).success, false, "a key needs its header");
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "api_abuse", authHeader: "Host", authValue: "k" }).success, false);
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "distributed_attack" }).success, false, "test account required");
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "otp_expiry", testAccount: TEST_ACCOUNT }).success, false, "valid code required");
  assert.equal(
    runBruteForceTestSchema.safeParse({ ...base, testType: "otp_expiry", testAccount: TEST_ACCOUNT, validCode: "123456", expiryDelaySeconds: 900 }).success,
    false,
    "≤ 10 min",
  );
});
