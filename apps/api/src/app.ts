import Fastify, { type FastifyInstance } from "fastify";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { ZodError } from "zod";
import type { AppConfig } from "./config.js";
import authPlugin from "./plugins/auth.js";
import { healthRoutes } from "./routes/health.js";
import { authRoutes } from "./routes/auth.js";
import { organizationRoutes } from "./routes/organizations.js";
import { policyRoutes } from "./routes/policies.js";
import { findingRoutes } from "./routes/findings.js";
import { governanceRoutes } from "./routes/governance.js";
import { pullRequestRoutes } from "./routes/pull-requests.js";
import { integrationRoutes } from "./routes/integrations.js";
import { scmIntegrationRoutes } from "./routes/scm-integrations.js";
import { settingsRoutes } from "./routes/settings.js";
import { auditRoutes } from "./routes/audit.js";
import { agentGuardRoutes } from "./routes/agent-guard.js";
import { scimRoutes } from "./routes/scim.js";
import { samlRoutes } from "./routes/saml.js";
import { webhookRoutes } from "./routes/webhooks.js";
import { serverRoutes } from "./routes/servers.js";
import { bruteForceRoutes } from "./routes/bruteforce.js";
import { backupRoutes } from "./routes/backups.js";
import { githubRoutes } from "./routes/github.js";
import { privacyRoutes } from "./routes/privacy.js";
import { cronRoutes } from "./routes/cron.js";
import { approvalRoutes } from "./routes/approvals.js";
import { platformRoutes } from "./routes/platform.js";
import { scanRoutes } from "./routes/scans.js";
import { prImportRoutes } from "./routes/pr-import.js";
import { assetRoutes } from "./routes/assets.js";
import { vulnerabilityRoutes } from "./routes/vulnerabilities.js";
import { apiKeyRoutes } from "./routes/api-keys.js";
import { scanTargetRoutes } from "./routes/scan-targets.js";
import { scannerRunRoutes } from "./routes/scanner-runs.js";
import { oidcRoutes } from "./routes/oidc.js";
import { detectionRoutes } from "./routes/detection.js";
import { idpLogRoutes } from "./routes/idp-logs.js";
import { complianceRoutes } from "./routes/compliance.js";
import { cloudRoutes } from "./routes/cloud.js";
import { executiveRoutes } from "./routes/executive.js";
import { billingRoutes, stripeWebhookRoutes } from "./routes/billing.js";
import { Billing, type BillingStripeClient } from "./lib/billing/billing.js";
import { getRedis } from "./lib/redis.js";
import { configureKeyring } from "./lib/crypto.js";
import { keyRotationRoutes } from "./routes/key-rotation.js";
import { createJobs, inlineAnalysesRunning } from "./lib/jobs.js";
import telemetryPlugin from "./lib/telemetry/fastify.js";
import { captureError } from "./lib/telemetry/index.js";
import { getPrAnalysisQueue } from "./queues/pr-analysis.js";

declare module "fastify" {
  interface FastifyInstance {
    /** SaaS plans and limits (cahier §9.5); disabled when self-hosted. */
    billing: Billing;
  }
}

export interface BuildOptions {
  /** Tests inject a mocked Stripe client — never a network call. */
  stripeClient?: BillingStripeClient;
}

export async function buildApp(config: AppConfig, opts: BuildOptions = {}): Promise<FastifyInstance> {
  // Fails the boot when KMS is configured but its SDK/client cannot be set up.
  await configureKeyring(config);
  const app = Fastify({
    // On Vercel the client IP comes from x-forwarded-for, set by Vercel's
    // edge; without this every request would share the proxy's IP and the
    // per-IP rate limits / lockouts would hit all users at once.
    trustProxy: process.env.VERCEL === "1",
    logger: {
      level: config.NODE_ENV === "production" ? "info" : "debug",
      // Redact anything that could carry a secret from the logs (cahier §10.3).
      redact: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.token"],
      // Pretty logs in dev only; omit the key entirely otherwise.
      ...(config.NODE_ENV === "development"
        ? { transport: { target: "pino-pretty" } }
        : {}),
    },
  });

  // Traces and metrics, each only when configured (cahier §13.1). First, so
  // every later hook and route runs inside the request span.
  const redis = getRedis(config.REDIS_URL);
  await app.register(telemetryPlugin, {
    metricsToken: config.METRICS_TOKEN,
    queueDepth:
      config.ANALYSIS_MODE === "queue"
        ? () => getPrAnalysisQueue(redis).getJobCounts("waiting", "active", "delayed", "failed")
        : async () => ({ active: inlineAnalysesRunning() }),
  });

  // Security headers: CSP, HSTS, X-Frame-Options… (cahier §13.4).
  await app.register(helmet);
  // In production, lock CORS to the configured web origin. In development,
  // accept any localhost origin so the dashboard works on any dev port.
  await app.register(cors, {
    credentials: true,
    origin:
      config.NODE_ENV === "production"
        ? config.WEB_ORIGIN
        : (origin, cb) => {
            if (!origin || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) {
              cb(null, true);
            } else {
              cb(null, false);
            }
          },
  });
  await app.register(rateLimit, { max: config.RATE_LIMIT_PER_MINUTE, timeWindow: "1 minute" });
  await app.register(authPlugin, {
    jwtSecret: config.JWT_SECRET,
    mfaRequiredForAdmins: config.MFA_REQUIRED_FOR_ADMINS === "true",
  });

  // Uniform validation errors — surface which field failed, never the value.
  app.setErrorHandler((err, req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        error: "validation_error",
        issues: err.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
      });
    }
    const statusCode = (err as { statusCode?: number }).statusCode;
    if (statusCode === 429) {
      return reply.code(429).send({ error: "rate_limited" });
    }
    // Client errors raised by Fastify itself (bad JSON, body too large…).
    if (statusCode && statusCode >= 400 && statusCode < 500) {
      return reply.code(statusCode).send({ error: "bad_request" });
    }
    reply.log.error(err);
    captureError(err, { area: "http", tags: { method: req.method, route: req.routeOptions.url } });
    return reply.code(500).send({ error: "internal_error" });
  });

  app.decorate(
    "billing",
    new Billing({
      secretKey: config.STRIPE_SECRET_KEY,
      webhookSecret: config.STRIPE_WEBHOOK_SECRET,
      prices: {
        ...(config.STRIPE_PRICE_STARTUP ? { startup: config.STRIPE_PRICE_STARTUP } : {}),
        ...(config.STRIPE_PRICE_BUSINESS ? { business: config.STRIPE_PRICE_BUSINESS } : {}),
      },
      webOrigin: config.WEB_ORIGIN,
      client: opts.stripeClient,
    }),
  );

  const jobs = createJobs(config, redis, app.log);

  await app.register(healthRoutes);
  await app.register(async (instance) => {
    await authRoutes(instance, config);
  });
  await app.register(async (instance) => organizationRoutes(instance, config));
  await app.register(policyRoutes);
  await app.register(async (instance) => {
    await pullRequestRoutes(instance, jobs);
  });
  await app.register(async (instance) => {
    await integrationRoutes(instance, config);
    await scmIntegrationRoutes(instance, config);
  });
  await app.register(findingRoutes, { config });
  await app.register(assetRoutes);
  await app.register(apiKeyRoutes);
  await app.register(async (instance) => scanTargetRoutes(instance, config));
  await app.register(async (instance) => scannerRunRoutes(instance, config));
  await app.register(complianceRoutes);
  await app.register(async (instance) => cloudRoutes(instance, config));
  await app.register(async (instance) => {
    await detectionRoutes(instance, config);
    await idpLogRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await executiveRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await vulnerabilityRoutes(instance, config);
  });
  await app.register(governanceRoutes);
  await app.register(settingsRoutes);
  await app.register(privacyRoutes);
  await app.register(async (instance) => approvalRoutes(instance, config));
  await app.register(async (instance) => {
    await scanRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await prImportRoutes(instance, config, jobs);
  });
  await app.register(async (instance) => {
    await platformRoutes(instance, config);
    await keyRotationRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await cronRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await githubRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await auditRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await agentGuardRoutes(instance, config);
  });
  await app.register(scimRoutes);
  await app.register(async (instance) => {
    await serverRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await bruteForceRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await backupRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await samlRoutes(instance, config);
  });
  await app.register(async (instance) => {
    await oidcRoutes(instance, config);
  });
  await app.register(billingRoutes);
  // Own scope: Stripe signs the exact bytes, so this route keeps a raw body.
  await app.register(stripeWebhookRoutes);
  // Encapsulated scope: the raw-body parser applies to webhooks only.
  await app.register(async (instance) => {
    await webhookRoutes(instance, config, jobs);
  });

  return app;
}
