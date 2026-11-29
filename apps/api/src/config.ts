import { z } from "zod";

/**
 * Environment is validated once at boot. A missing or malformed secret must
 * crash the process — a security product never starts in a half-configured
 * state (cahier §13.4).
 */
/** An empty variable (`SENTRY_DSN=` in a .env) means "not set", not invalid. */
const unsetIfEmpty = <T extends z.ZodType>(schema: T) =>
  z.preprocess((v) => (v === "" ? undefined : v), schema.optional());
const optional = unsetIfEmpty;

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_PORT: z.coerce.number().int().positive().default(4000),

  DATABASE_URL: z.string().url(),
  REDIS_URL: z.string().url().default("redis://127.0.0.1:6380"),
  // "queue": BullMQ on Redis + separate worker process (VPS, local dev).
  // "inline": no Redis — analysis runs in the API process after the webhook is
  // acknowledged, and delivery idempotence lives in Postgres (serverless).
  ANALYSIS_MODE: z.enum(["queue", "inline"]).default("queue"),
  // Third-party scanners (ZAP, Prowler, Checkov / KICS) in throwaway Docker
  // containers, run by the worker process only. "none" (default, and always
  // on serverless): runs are recorded as skipped.
  SCANNER_WORKER: z.enum(["none", "docker"]).default("none"),
  SCANNER_IAC_TOOL: z.enum(["checkov", "kics"]).default("checkov"),
  // Optional operator-provided Docker networks with egress filtering.
  SCANNER_ZAP_NETWORK: z.string().regex(/^[\w.-]+$/).optional(),
  SCANNER_PROWLER_NETWORK: z.string().regex(/^[\w.-]+$/).optional(),

  // ─── GitHub App ───────────────────────────────────────
  // Optional so the API boots in dev without a configured App. The webhook
  // route and installation auth refuse to operate until these are set.
  GITHUB_APP_ID: z.string().optional(),
  // PEM. In .env, newlines are written as literal "\n" and unescaped here.
  GITHUB_APP_PRIVATE_KEY: z
    .string()
    .optional()
    .transform((v) => v?.replace(/\\n/g, "\n")),
  GITHUB_WEBHOOK_SECRET: z.string().optional(),
  // Public slug of the App (github.com/apps/<slug>) for the install link.
  GITHUB_APP_SLUG: z.string().optional(),
  // Organization whose owner operates this deployment (defaults to the first one).
  PLATFORM_ORG_ID: z.string().uuid().optional(),
  // OAuth credentials of an env-configured App (the one-click App stores its
  // own). Used at "Connecter GitHub" to prove the user really has access to
  // the installation being linked.
  GITHUB_CLIENT_ID: z.string().optional(),
  GITHUB_CLIENT_SECRET: z.string().optional(),

  // ─── Vercel ───────────────────────────────────────────
  VERCEL_WEBHOOK_SECRET: z.string().optional(),

  // ─── Cloud connectors (read-only) ─────────────────────
  // IAM principal CodeGate's own AWS identity runs as: the customer's role
  // trusts exactly this ARN (plus the connection's external id). Its
  // credentials come from the standard AWS chain (env, instance role).
  CLOUD_AWS_PRINCIPAL_ARN: z.string().regex(/^arn:aws(-[a-z]+)?:iam::\d{12}:(role|user|root)/).optional(),

  JWT_SECRET: z.string().min(32, "JWT_SECRET doit faire au moins 32 caractères"),
  // 32-byte key, base64-encoded, for AES-256-GCM at-rest encryption of secrets.
  ENCRYPTION_KEY: z
    .string()
    .refine(
      (v) => Buffer.from(v, "base64").length === 32,
      "ENCRYPTION_KEY doit être 32 octets encodés en base64",
    ),
  // Key management (cahier §10.3, see docs/DEVELOPMENT.md « Clés de chiffrement »).
  // ENCRYPTION_KEY is the current local key-encryption key; its id is stamped
  // on every new ciphertext so a later rotation knows what to re-encrypt.
  ENCRYPTION_KEY_ID: z
    .string()
    .regex(/^[A-Za-z0-9_]{1,32}$/, "ENCRYPTION_KEY_ID : lettres, chiffres et _ (32 max)")
    .default("k1"),
  // Retired keys still needed to read older ciphertexts until the rotation job
  // has re-encrypted them: "id:base64,id:base64".
  ENCRYPTION_KEYS_PREVIOUS: z
    .string()
    .optional()
    .refine(
      (v) => !v || v.split(",").every((p) => /^[A-Za-z0-9_]{1,32}:[A-Za-z0-9+/=]+$/.test(p.trim()) && Buffer.from(p.trim().split(":")[1]!, "base64").length === 32),
      "ENCRYPTION_KEYS_PREVIOUS doit être « id:clé-base64-32-octets » séparés par des virgules",
    ),
  // AWS KMS key (id, ARN or alias). When set, new data keys come from KMS
  // (GenerateDataKey) and the local keys only read older ciphertexts.
  KMS_KEY_ID: z.string().min(1).optional(),
  KMS_REGION: z.string().min(1).optional(),

  // Vercel Cron sends `Authorization: Bearer <CRON_SECRET>` to /api/v1/cron/*.
  CRON_SECRET: z.string().min(16).optional(),
  // Data minimisation (cahier §11.2): PR analyses and audit trail retention.
  RETENTION_DAYS: z.coerce.number().int().min(30).default(365),
  AUDIT_RETENTION_DAYS: z.coerce.number().int().min(365).default(730),

  // Global per-IP rate limit on every route (cahier §13.4).
  RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(10).default(100),

  // CAPTCHA on CodeGate's own login once the throttle has seen too many
  // failures (BruteForce Shield §4.4: "délai progressif + CAPTCHA"). Cloudflare
  // Turnstile; both keys are needed (the site key is handed to the login page
  // by the API, so the web app needs no extra env). Unset = no CAPTCHA, the
  // progressive lockout alone protects the login.
  TURNSTILE_SECRET_KEY: z.string().optional(),
  TURNSTILE_SITE_KEY: z.string().optional(),

  // Owners/admins must enable MFA before administrative actions (§10.2).
  MFA_REQUIRED_FOR_ADMINS: z.enum(["true", "false"]).default("true"),

  // AI-written auditor's analysis in signed reports (Google Gemini). Only the
  // findings already in the report are sent — never code or secret values.
  GEMINI_API_KEY: z.string().optional(),
  GEMINI_MODEL: z.string().default("gemini-3.5-flash"),
  AI_NARRATIVE: z.enum(["on", "off"]).default("on"),

  // Plain-language explanation of each alert (cahier §5.6, §9.4), written by
  // Claude, or Gemini as the alternative. Display only: the verdict is always
  // the deterministic pipeline's. Without a key (or on any error/timeout) the
  // deterministic explanation stands alone.
  ANTHROPIC_API_KEY: z.string().optional(),
  ANTHROPIC_MODEL: z.string().default("claude-opus-5-5"),
  AI_EXPLAIN_PROVIDER: z.enum(["auto", "claude", "gemini", "off"]).default("auto"),
  AI_EXPLAIN_TIMEOUT_MS: z.coerce.number().int().min(1000).max(120_000).default(20_000),
  AI_EXPLAIN_MAX_PER_PR: z.coerce.number().int().min(0).max(50).default(5),

  // Optional trusted certificate (PKCS#12) for signing audit reports; without
  // it CodeGate generates and keeps its own signing identity.
  REPORT_SIGNING_P12_BASE64: z.string().optional(),
  REPORT_SIGNING_P12_PASSPHRASE: z.string().optional(),

  WEB_ORIGIN: z.string().url().default("http://localhost:3000"),
  // Transactional email (verification, password reset, invitations) via
  // Resend. Without a key, development logs the emails instead.
  RESEND_API_KEY: z.string().optional(),
  EMAIL_FROM: z.string().min(3).default("CodeGate <onboarding@resend.dev>"),
  // ─── Billing SaaS (Stripe, cahier §9.5) ───────────────
  // Without STRIPE_SECRET_KEY the platform is self-hosted: no plan, no limit.
  // A live key is refused outside production so that dev/test can only ever
  // reach Stripe's test mode.
  // An empty line in .env (`STRIPE_SECRET_KEY=`) means "not configured".
  STRIPE_SECRET_KEY: unsetIfEmpty(
    z.string().regex(/^(sk|rk)_(test|live)_[A-Za-z0-9]+$/, "STRIPE_SECRET_KEY doit être une clé secrète Stripe (sk_… ou rk_…)"),
  ),
  STRIPE_WEBHOOK_SECRET: unsetIfEmpty(z.string().startsWith("whsec_")),
  // Stripe Price ids (price_…) of the self-serve plans.
  STRIPE_PRICE_STARTUP: unsetIfEmpty(z.string().startsWith("price_")),
  STRIPE_PRICE_BUSINESS: unsetIfEmpty(z.string().startsWith("price_")),
  // Public base URL of this API — used to build SAML SP entityId/ACS URLs.
  PUBLIC_API_URL: z.url().default("http://localhost:4000"),

  // ─── Observability (cahier §9.5, §13.1) ───────────────
  // Each piece is off until its variable is set: nothing is loaded, sent or
  // exposed otherwise.
  // Error reporting. Events are scrubbed before leaving the process (§10.3).
  SENTRY_DSN: optional(z.url()),
  SENTRY_ENVIRONMENT: optional(z.string().min(1)),
  // OTLP/HTTP base URL of a collector (Tempo, Jaeger, Honeycomb…); traces go
  // to <endpoint>/v1/traces. Extra headers: OTEL_EXPORTER_OTLP_HEADERS.
  OTEL_EXPORTER_OTLP_ENDPOINT: optional(z.url()),
  OTEL_SERVICE_NAME: z.string().min(1).default("codegate-api"),
  // Bearer token Prometheus must present to scrape /metrics. Long enough that
  // it cannot be guessed; the route does not exist without it.
  METRICS_TOKEN: optional(z.string().min(24, "METRICS_TOKEN doit faire au moins 24 caractères")),
  // The worker process has no HTTP server: set a port to expose its own
  // /metrics (same token) — analysis latency is measured there in queue mode.
  WORKER_METRICS_PORT: optional(z.coerce.number().int().positive()),
});

const guardedEnvSchema = envSchema.refine(
  (c) => c.NODE_ENV === "production" || !/^(sk|rk)_live_/.test(c.STRIPE_SECRET_KEY ?? ""),
  { path: ["STRIPE_SECRET_KEY"], message: "clé Stripe live refusée hors production (utilisez le mode test)" },
);

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(): AppConfig {
  const parsed = guardedEnvSchema.safeParse(process.env);
  if (!parsed.success) {
    // Flatten but never print secret values — only the failing keys.
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join(".")}: ${i.message}`)
      .join("\n");
    throw new Error(`Configuration invalide :\n${issues}`);
  }
  return parsed.data;
}
