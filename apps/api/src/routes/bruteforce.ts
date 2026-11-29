import type { FastifyInstance } from "fastify";
import { waitUntil } from "@vercel/functions";
import { prisma, type Prisma } from "@codegate/db";
import {
  bruteForcePolicySchema,
  createBruteForceTargetSchema,
  runBruteForceTestSchema,
} from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { recordAudit } from "../lib/audit.js";
import { notifySlack } from "../lib/notify.js";
import {
  accepted,
  firstBlocked,
  gradeEnumeration,
  gradeApiAbuse,
  gradeDistributed,
  gradeLockout,
  gradeOtpExpiry,
  gradeOtp,
  gradeReset,
  isBlocked,
  otpInvalidated,
  tokenEntropyBits,
  type Observation,
} from "../analysis/bruteforce.js";
import {
  TargetRejected,
  assertPublicOrigin,
  attemptLogin,
  newVerificationToken,
  nonExistentAccount,
  runApiAbuseProbe,
  runDistributedProbe,
  runLockoutProbe,
  runOtpExpiryProbe,
  type OtpProbe,
  runOtpProbe,
  runResetProbe,
  verifyOwnership,
} from "../lib/bruteforce-runner.js";

const MANAGE = ["owner", "admin", "security_manager"] as const;

const FAIL_TITLES: Record<string, string> = {
  otp: "Code OTP vulnérable au brute force",
  otp_expiry: "Code OTP valide trop longtemps",
  reset_password: "Réinitialisation de mot de passe vulnérable",
  distributed_attack: "Attaque distribuée non bloquée",
  api_abuse: "API sans limitation de débit",
};

/** Test seam: the integration suite does not wait minutes for the OTP expiry. */
export const otpExpiryClock = { wait: (ms: number) => new Promise<void>((r) => setTimeout(r, ms)) };

/** A running test past its due time by this much was lost with its process. */
const STALE_GRACE_MS = 5 * 60_000;

/**
 * Background tests whose process died (serverless timeout, deploy, crash)
 * would stay "running" forever: mark them interrupted when they are read.
 */
async function markStaleTests(organizationId: string) {
  const running = await prisma.bruteForceTest.findMany({
    where: { status: "running", target: { organizationId } },
    select: { id: true, evidence: true },
  });
  const now = Date.now();
  for (const t of running) {
    const due = Date.parse(String((t.evidence as { dueAt?: string } | null)?.dueAt ?? ""));
    if (Number.isFinite(due) && now - due > STALE_GRACE_MS) {
      await prisma.bruteForceTest.updateMany({
        where: { id: t.id, status: "running" },
        data: {
          status: "done",
          result: "warn",
          completedAt: new Date(),
          summary: "Mesure interrompue (le processus s'est arrêté pendant l'attente) : relancez le test avec un code neuf.",
        },
      });
    }
  }
}
const TESTS_PER_HOUR = 10;

/** j***@example.com — the test account is evidence, but never shown in full. */
function maskAccount(account: string): string {
  const [local, domain] = account.split("@");
  if (!domain) return `${account.slice(0, 1)}***`;
  return `${local!.slice(0, 1)}***@${domain}`;
}

const slim = (o: Observation) => ({
  attempt: o.attempt,
  status: o.status,
  ms: o.ms,
  blocked: isBlocked(o),
});

/**
 * BruteForce Shield (extension §4, §8): org policies, verified targets and
 * authorized low-volume tests of the customer's own login endpoint.
 */
export async function bruteForceRoutes(app: FastifyInstance, config: AppConfig) {
  /** Second half of the OTP expiry test, after the response was sent. */
  async function finishOtpExpiry(
    testId: string,
    orgId: string,
    userId: string,
    target: { id: string; name: string; environment: string },
    probe: OtpProbe,
    account: string,
    validCode: string,
    delaySeconds: number,
  ) {
    const o = await runOtpExpiryProbe(probe, account, validCode, delaySeconds, fetch, (ms) => otpExpiryClock.wait(ms));
    const graded = gradeOtpExpiry(o, delaySeconds);
    const current = await prisma.bruteForceTest.findUnique({ where: { id: testId }, select: { evidence: true } });
    await prisma.bruteForceTest.update({
      where: { id: testId },
      data: {
        status: "done",
        completedAt: new Date(),
        attempts: 1,
        result: graded.result,
        summary: graded.summary,
        evidence: { ...((current?.evidence as object) ?? {}), observation: slim(o), accepted: accepted(o) } as Prisma.InputJsonValue,
      },
    });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: userId,
      action: "bruteforce.test_run",
      resourceType: "bruteforce_target",
      resourceId: target.id,
      metadata: { testType: "otp_expiry", endpoint: probe.endpoint, environment: target.environment, attempts: 1, result: graded.result },
    });
    if (graded.result === "fail") {
      await notifySlack(orgId, config.ENCRYPTION_KEY, {
        title: FAIL_TITLES.otp_expiry!,
        severity: "critical",
        repository: `${target.name} ${probe.endpoint}`,
        detail: graded.summary,
      });
    }
  }

  // ── Policies ──
  app.get("/api/v1/bruteforce/policies", { preHandler: [app.authenticate] }, async (req) => {
    const policies = await prisma.bruteForcePolicy.findMany({
      where: { organizationId: req.principal.organizationId },
      orderBy: { endpoint: "asc" },
    });
    return { policies };
  });

  app.post(
    "/api/v1/bruteforce/policies",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const body = bruteForcePolicySchema.parse(req.body);
      const data = {
        maxAttempts: body.maxAttempts,
        windowSeconds: body.windowSeconds,
        lockoutSeconds: body.lockoutSeconds,
        strategy: body.strategy,
        applyTo: body.applyTo,
        captchaAfter: body.captchaAfter ?? null,
        alertAfter: body.alertAfter ?? null,
      };
      const policy = await prisma.bruteForcePolicy.upsert({
        where: {
          organizationId_endpoint: {
            organizationId: req.principal.organizationId,
            endpoint: body.endpoint,
          },
        },
        create: { organizationId: req.principal.organizationId, endpoint: body.endpoint, ...data },
        update: data,
      });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "bruteforce.policy_saved",
        resourceType: "bruteforce_policy",
        resourceId: policy.id,
        metadata: { endpoint: body.endpoint, maxAttempts: body.maxAttempts },
      });
      return reply.code(201).send({ policy });
    },
  );

  app.delete(
    "/api/v1/bruteforce/policies/:id",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const res = await prisma.bruteForcePolicy.deleteMany({
        where: { id, organizationId: req.principal.organizationId },
      });
      if (!res.count) return reply.code(404).send({ error: "not_found" });
      return reply.code(204).send();
    },
  );

  // ── Targets (ownership proof) ──
  app.get("/api/v1/bruteforce/targets", { preHandler: [app.authenticate] }, async (req) => {
    const targets = await prisma.bruteForceTarget.findMany({
      where: { organizationId: req.principal.organizationId },
      orderBy: { createdAt: "desc" },
    });
    return { targets };
  });

  app.post(
    "/api/v1/bruteforce/targets",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const body = createBruteForceTargetSchema.parse(req.body);
      const origin = new URL(body.origin).origin;
      const target = await prisma.bruteForceTarget.upsert({
        where: {
          organizationId_origin: { organizationId: req.principal.organizationId, origin },
        },
        create: {
          organizationId: req.principal.organizationId,
          name: body.name,
          origin,
          environment: body.environment,
          verificationToken: newVerificationToken(),
        },
        update: { name: body.name, environment: body.environment },
      });
      await recordAudit({
        organizationId: req.principal.organizationId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "bruteforce.target_added",
        resourceType: "bruteforce_target",
        resourceId: target.id,
        metadata: { origin, environment: body.environment },
      });
      return reply.code(201).send({ target });
    },
  );

  app.post(
    "/api/v1/bruteforce/targets/:id/verify",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const target = await prisma.bruteForceTarget.findFirst({
        where: { id, organizationId: req.principal.organizationId },
      });
      if (!target) return reply.code(404).send({ error: "not_found" });
      try {
        const { verified, method } = await verifyOwnership(target.origin, target.verificationToken);
        if (!verified) return reply.code(422).send({ error: "verification_not_found" });
        const updated = await prisma.bruteForceTarget.update({
          where: { id },
          data: { verifiedAt: new Date() },
        });
        await recordAudit({
          organizationId: req.principal.organizationId,
          actorType: "user",
          actorId: req.principal.userId,
          action: "bruteforce.target_verified",
          resourceType: "bruteforce_target",
          resourceId: id,
          metadata: { method },
        });
        return { target: updated, method };
      } catch (err) {
        if (err instanceof TargetRejected) return reply.code(400).send({ error: err.message });
        throw err;
      }
    },
  );

  app.delete(
    "/api/v1/bruteforce/targets/:id",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const res = await prisma.bruteForceTarget.deleteMany({
        where: { id, organizationId: req.principal.organizationId },
      });
      if (!res.count) return reply.code(404).send({ error: "not_found" });
      return reply.code(204).send();
    },
  );

  // ── Tests ──
  app.get("/api/v1/bruteforce/tests", { preHandler: [app.authenticate] }, async (req) => {
    await markStaleTests(req.principal.organizationId);
    const tests = await prisma.bruteForceTest.findMany({
      where: { target: { organizationId: req.principal.organizationId } },
      orderBy: { createdAt: "desc" },
      take: 50,
      include: { target: { select: { name: true, origin: true, environment: true } } },
    });
    return { tests };
  });

  app.get("/api/v1/bruteforce/tests/:id", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    await markStaleTests(req.principal.organizationId);
    const test = await prisma.bruteForceTest.findFirst({
      where: { id, target: { organizationId: req.principal.organizationId } },
      include: { target: { select: { name: true, origin: true, environment: true } } },
    });
    if (!test) return reply.code(404).send({ error: "not_found" });
    return { test };
  });

  app.post(
    "/api/v1/bruteforce/tests",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const body = runBruteForceTestSchema.parse(req.body);
      const orgId = req.principal.organizationId;
      const target = await prisma.bruteForceTarget.findFirst({
        where: { id: body.targetId, organizationId: orgId },
      });
      if (!target) return reply.code(404).send({ error: "target_not_found" });
      if (!target.verifiedAt) return reply.code(409).send({ error: "target_not_verified" });
      if (target.environment === "production" && !body.confirmProduction) {
        return reply.code(400).send({ error: "production_confirmation_required" });
      }
      const recent = await prisma.bruteForceTest.count({
        where: { target: { organizationId: orgId }, createdAt: { gt: new Date(Date.now() - 3600_000) } },
      });
      if (recent >= TESTS_PER_HOUR) return reply.code(429).send({ error: "test_quota_exceeded" });

      try {
        await assertPublicOrigin(target.origin);
      } catch (err) {
        if (err instanceof TargetRejected) return reply.code(400).send({ error: err.message });
        throw err;
      }

      const probe = {
        origin: target.origin,
        endpoint: body.endpoint,
        emailField: body.emailField,
        passwordField: body.passwordField,
      };
      const policy = await prisma.bruteForcePolicy.findUnique({
        where: { organizationId_endpoint: { organizationId: orgId, endpoint: body.endpoint } },
      });

      if (body.testType === "otp_expiry") {
        // One measurement at a time per target: two would share the account's OTP state.
        const running = await prisma.bruteForceTest.findFirst({
          where: { targetId: target.id, status: "running" },
          select: { id: true },
        });
        if (running) return reply.code(409).send({ error: "test_already_running" });
        const dueAt = new Date(Date.now() + body.expiryDelaySeconds * 1000);
        const pending = await prisma.bruteForceTest.create({
          data: {
            targetId: target.id,
            testType: body.testType,
            endpoint: body.endpoint,
            attempts: 0,
            result: "pending",
            status: "running",
            summary: `Mesure en cours : le code sera soumis vers ${dueAt.toISOString().slice(11, 16)} UTC.`,
            evidence: {
              delaySeconds: body.expiryDelaySeconds,
              dueAt: dueAt.toISOString(),
              testAccount: maskAccount(body.testAccount),
              extraFields: Object.keys(body.extraFields),
            } as Prisma.InputJsonValue,
            createdById: req.principal.userId,
          },
        });
        await recordAudit({
          organizationId: orgId,
          actorType: "user",
          actorId: req.principal.userId,
          action: "bruteforce.test_started",
          resourceType: "bruteforce_target",
          resourceId: target.id,
          metadata: { testType: body.testType, endpoint: body.endpoint, environment: target.environment, delaySeconds: body.expiryDelaySeconds },
        });
        // The valid code lives only in this closure: never in the row, the
        // audit trail or the logs. If the process dies, the row is marked
        // interrupted when read (see markStaleTests).
        const probe = {
          origin: target.origin,
          endpoint: body.endpoint,
          accountField: body.otpAccountField || null,
          codeField: body.codeField,
          extra: body.extraFields,
        };
        waitUntil(
          finishOtpExpiry(pending.id, orgId, req.principal.userId, target, probe, body.testAccount, body.validCode!, body.expiryDelaySeconds).catch(
            (err: unknown) => req.log.error({ err, testId: pending.id }, "otp expiry test crashed"),
          ),
        );
        return reply.code(202).send({ test: pending });
      }

      let attempts: number;
      let blockedAfter: number | null = null;
      let scope: "account" | "ip" | null = null;
      let graded: { result: "pass" | "warn" | "fail"; summary: string };
      let evidence: Record<string, unknown>;

      if (body.testType === "login_lockout") {
        const observations = await runLockoutProbe(probe, body.testAccount, body.maxAttempts, isBlocked);
        attempts = observations.length;
        blockedAfter = firstBlocked(observations);
        let scopeProbe: Observation | null = null;
        if (blockedAfter !== null) {
          // Same IP, another (non-existent) account: still blocked ⇒ IP-based.
          scopeProbe = await attemptLogin(probe, nonExistentAccount(), attempts + 1);
          scope = isBlocked(scopeProbe) ? "ip" : "account";
          attempts += 1;
        }
        graded = gradeLockout(blockedAfter, observations.length, policy?.maxAttempts ?? null, scope);
        evidence = {
          observations: observations.map(slim),
          scopeProbe: scopeProbe ? slim(scopeProbe) : null,
          retryAfter: observations.at(-1)?.retryAfter ?? null,
        };
      } else if (body.testType === "otp") {
        // The valid code and the extra fields (challenge id…) are sent, never stored.
        const run = await runOtpProbe(
          {
            origin: target.origin,
            endpoint: body.endpoint,
            accountField: body.otpAccountField || null,
            codeField: body.codeField,
            extra: body.extraFields,
          },
          body.testAccount,
          Math.min(body.maxAttempts, 10),
          (o) => isBlocked(o) || otpInvalidated(o),
          body.validCode ?? null,
        );
        const reuse = run.reuse ? { firstAccepted: accepted(run.reuse.first), reused: accepted(run.reuse.second) } : null;
        const otp = gradeOtp(run.wrong, policy?.maxAttempts ?? null, reuse);
        attempts = run.wrong.length + (run.reuse ? 2 : 0);
        blockedAfter = otp.blockedAfter;
        graded = otp;
        evidence = {
          observations: run.wrong.map(slim),
          invalidated: otp.invalidated,
          reuse: run.reuse ? { first: slim(run.reuse.first), second: slim(run.reuse.second), ...reuse } : null,
          extraFields: Object.keys(body.extraFields),
        };
      } else if (body.testType === "reset_password") {
        const run = await runResetProbe(
          {
            origin: target.origin,
            endpoint: body.endpoint,
            accountField: body.emailField,
            confirmEndpoint: body.confirmEndpoint ?? null,
            tokenField: body.tokenField,
            passwordField: body.passwordField,
          },
          body.testAccount,
          Math.min(body.maxAttempts, 8),
          isBlocked,
          body.usedToken ?? null,
        );
        // Enumeration: only the pairs answered before any limit kicked in.
        const pairs = run.missing
          .map((m, i) => [run.requests[i], m] as const)
          .filter((p): p is readonly [Observation, Observation] => !!p[0] && !isBlocked(p[0]) && !isBlocked(p[1]));
        const enumeration = pairs.length >= 2 ? gradeEnumeration(pairs.map((p) => p[0]), pairs.map((p) => p[1])) : null;
        const reset = gradeReset({
          requests: run.requests,
          policyMax: policy?.maxAttempts ?? null,
          enumeration,
          usedToken: run.usedToken ? { accepted: accepted(run.usedToken) } : null,
          tokenBits: body.usedToken ? tokenEntropyBits(body.usedToken) : null,
        });
        attempts = run.requests.length + run.missing.length + (run.usedToken ? 1 : 0);
        blockedAfter = reset.blockedAfter;
        graded = reset;
        evidence = {
          observations: run.requests.map(slim),
          missing: run.missing.map(slim),
          signals: enumeration?.signals ?? null,
          usedToken: run.usedToken ? { ...slim(run.usedToken), accepted: accepted(run.usedToken), entropyBits: tokenEntropyBits(body.usedToken!) } : null,
          confirmEndpoint: body.confirmEndpoint ?? null,
        };
      } else if (body.testType === "distributed_attack") {
        const run = await runDistributedProbe(
          probe,
          body.testAccount,
          body.maxAttempts,
          body.identities,
          body.trustForwardedFor,
          isBlocked,
        );
        const graded2 = gradeDistributed({
          observations: run.observations,
          identities: body.identities,
          forwardedFor: body.trustForwardedFor,
          scopeProbe: run.scopeProbe,
          policyMax: policy?.maxAttempts ?? null,
        });
        attempts = run.observations.length + (run.scopeProbe ? 1 : 0);
        blockedAfter = graded2.blockedAfter;
        scope = graded2.scope;
        graded = graded2;
        evidence = {
          observations: run.observations.map((o) => ({ ...slim(o), identity: o.identity })),
          scopeProbe: run.scopeProbe ? slim(run.scopeProbe) : null,
          identities: body.identities,
          // Said plainly in the report: which headers varied, which did not.
          headersRotated: body.trustForwardedFor ? ["user-agent", "x-forwarded-for"] : ["user-agent"],
          forwardedForRange: body.trustForwardedFor ? "203.0.113.0/24 (RFC 5737)" : null,
        };
      } else if (body.testType === "api_abuse") {
        const run = await runApiAbuseProbe(
          {
            origin: target.origin,
            endpoint: body.endpoint,
            method: body.apiMethod,
            authHeader: body.authHeader ?? null,
            authValue: body.authValue ?? null,
            secondAuthValue: body.secondAuthValue ?? null,
          },
          body.burst,
        );
        const abuse = gradeApiAbuse({
          observations: run.observations,
          policyMax: policy?.maxAttempts ?? null,
          windowSeconds: policy?.windowSeconds ?? null,
          secondKey: run.secondKey,
          aborted: run.aborted,
          durationMs: run.durationMs,
        });
        attempts = run.observations.length + (run.secondKey ? 1 : 0);
        blockedAfter = abuse.blockedAfter;
        graded = abuse;
        const statuses: Record<string, number> = {};
        for (const o of run.observations) statuses[o.status] = (statuses[o.status] ?? 0) + 1;
        evidence = {
          // A burst is summarized: per-status counts and the first 429, not 150 rows.
          statuses,
          first429: run.observations.find((o) => o.status === 429) ? slim(run.observations.find((o) => o.status === 429)!) : null,
          retryAfter: run.observations.find((o) => o.status === 429)?.retryAfter ?? null,
          secondKey: run.secondKey ? slim(run.secondKey) : null,
          aborted: run.aborted,
          durationMs: run.durationMs,
          method: body.apiMethod,
          // The header name only: the key itself is never stored.
          authHeader: body.authHeader ?? null,
        };
      } else {
        const existing: Observation[] = [];
        const missing: Observation[] = [];
        for (let i = 0; i < 3; i++) {
          existing.push(await attemptLogin(probe, body.testAccount, i * 2 + 1));
          missing.push(await attemptLogin(probe, nonExistentAccount(), i * 2 + 2));
        }
        attempts = 6;
        const enumeration = gradeEnumeration(existing, missing);
        graded = enumeration;
        evidence = {
          existing: existing.map(slim),
          missing: missing.map(slim),
          signals: enumeration.signals,
        };
      }

      const test = await prisma.bruteForceTest.create({
        data: {
          targetId: target.id,
          testType: body.testType,
          endpoint: body.endpoint,
          attempts,
          blockedAfter,
          scope,
          result: graded.result,
          summary: graded.summary,
          evidence: {
            ...evidence,
            testAccount: body.testType === "api_abuse" ? null : maskAccount(body.testAccount),
            policy: policy
              ? { maxAttempts: policy.maxAttempts, windowSeconds: policy.windowSeconds }
              : null,
          } as Prisma.InputJsonValue,
          createdById: req.principal.userId,
        },
      });

      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: req.principal.userId,
        action: "bruteforce.test_run",
        resourceType: "bruteforce_target",
        resourceId: target.id,
        metadata: {
          testType: body.testType,
          endpoint: body.endpoint,
          environment: target.environment,
          attempts,
          result: graded.result,
        },
      });

      if (graded.result === "fail") {
        await notifySlack(orgId, config.ENCRYPTION_KEY, {
          title: FAIL_TITLES[body.testType] ?? "Endpoint vulnérable au brute force",
          severity: "critical",
          repository: `${target.name} ${body.endpoint}`,
          detail: graded.summary,
        });
      }

      return reply.code(201).send({ test });
    },
  );
}
