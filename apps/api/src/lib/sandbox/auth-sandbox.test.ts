import { test } from "node:test";
import assert from "node:assert/strict";
import {
  accepted,
  gradeEnumeration,
  gradeOtp,
  gradeReset,
  isBlocked,
  otpInvalidated,
  tokenEntropyBits,
  type Observation,
} from "../../analysis/bruteforce.js";
import { runOtpProbe, runResetProbe } from "../bruteforce-runner.js";
import { startAuthSandbox, TEST_ACCOUNT, USED_TOKEN, VALID_OTP } from "./auth-apps.fixture.js";

/**
 * The real OTP and reset probes against a vulnerable and a hardened local
 * endpoint: every weakness found on the first, none on the second.
 */

async function otp(kind: "vulnerable" | "hardened") {
  const app = await startAuthSandbox(kind);
  try {
    const run = await runOtpProbe(
      { origin: app.origin, endpoint: "/otp", accountField: "email", codeField: "code", extra: { challenge: "ch-1" } },
      TEST_ACCOUNT,
      8,
      (o) => isBlocked(o) || otpInvalidated(o),
      VALID_OTP,
    );
    const reuse = run.reuse ? { firstAccepted: accepted(run.reuse.first), reused: accepted(run.reuse.second) } : null;
    return { run, graded: gradeOtp(run.wrong, null, reuse) };
  } finally {
    await app.close();
  }
}

async function reset(kind: "vulnerable" | "hardened") {
  const app = await startAuthSandbox(kind);
  try {
    const run = await runResetProbe(
      { origin: app.origin, endpoint: "/forgot", accountField: "email", confirmEndpoint: "/reset", tokenField: "token", passwordField: "password" },
      TEST_ACCOUNT,
      6,
      isBlocked,
      USED_TOKEN,
    );
    const pairs = run.missing
      .map((m, i) => [run.requests[i], m] as const)
      .filter((p): p is readonly [Observation, Observation] => !!p[0] && !isBlocked(p[0]) && !isBlocked(p[1]));
    const enumeration = pairs.length >= 2 ? gradeEnumeration(pairs.map((p) => p[0]), pairs.map((p) => p[1])) : null;
    return gradeReset({
      requests: run.requests,
      policyMax: null,
      enumeration,
      usedToken: run.usedToken ? { accepted: accepted(run.usedToken) } : null,
      tokenBits: tokenEntropyBits(USED_TOKEN),
    });
  } finally {
    await app.close();
  }
}

test("OTP sandbox: no limit and a reusable code are both reported", async () => {
  const { run, graded } = await otp("vulnerable");
  assert.equal(graded.result, "fail");
  assert.equal(run.wrong.length, 8, "no limit: every wrong code answered");
  assert.equal(graded.blockedAfter, null);
  assert.match(graded.summary, /déjà utilisé est accepté/);
  assert.match(graded.summary, /Expiration du code non mesurée/);
});

test("OTP sandbox: invalidated after 3 wrong codes, single use — pass", async () => {
  const { run, graded } = await otp("hardened");
  assert.equal(graded.result, "pass", graded.summary);
  // The refused reuse counts as the 1st failure: the 3rd wrong code is refused.
  assert.equal(graded.blockedAfter, 3);
  assert.equal(graded.invalidated, true);
  assert.equal(run.wrong.length, 3, "the probe stops at the first refusal");
  assert.match(graded.summary, /après 3 codes faux, conforme/);
  assert.match(graded.summary, /déjà utilisé est refusé/);
});

test("reset sandbox: unlimited requests, enumeration and a reusable token — fail", async () => {
  const graded = await reset("vulnerable");
  assert.equal(graded.result, "fail");
  assert.equal(graded.blockedAfter, null);
  assert.match(graded.summary, /révèle si un compte existe/);
  assert.match(graded.summary, /déjà utilisé est encore accepté/);
});

test("reset sandbox: limited after 3, same answer, used token refused — pass", async () => {
  const graded = await reset("hardened");
  assert.equal(graded.result, "pass", graded.summary);
  assert.equal(graded.blockedAfter, 4);
  assert.match(graded.summary, /Même réponse/);
  assert.match(graded.summary, /déjà utilisé est refusé/);
});

test("token entropy: shape only", () => {
  assert.equal(tokenEntropyBits("123456"), 19);
  assert.equal(tokenEntropyBits("a".repeat(32)), 128);
  assert.ok(tokenEntropyBits("Zk9_" + "x".repeat(40)) >= 128);
  const weak = gradeReset({ requests: [{ attempt: 1, status: 429, ms: 1, body: "", retryAfter: "60" }], policyMax: null, enumeration: null, usedToken: null, tokenBits: 40 });
  assert.equal(weak.result, "warn");
});

test("test request: secrets are optional, a used token needs its endpoint", async () => {
  const { runBruteForceTestSchema } = await import("@codegate/shared");
  const base = { targetId: "8d0f3c3e-1c1a-4b1e-9a43-3a2f2b6f9c11", endpoint: "/api/auth/verify-otp", testAccount: TEST_ACCOUNT };
  const otpReq = runBruteForceTestSchema.parse({ ...base, testType: "otp" });
  assert.deepEqual([otpReq.codeField, otpReq.otpAccountField, otpReq.validCode, otpReq.extraFields], ["code", "email", undefined, {}]);
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "reset_password", usedToken: USED_TOKEN }).success, false);
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "reset_password", usedToken: USED_TOKEN, confirmEndpoint: "/reset" }).success, true);
  assert.equal(runBruteForceTestSchema.safeParse({ ...base, testType: "otp", extraFields: { "bad field": "x" } }).success, false);
});
