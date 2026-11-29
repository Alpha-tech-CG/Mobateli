import { z } from "zod";
import {
  ROLES,
  SEVERITIES,
  AGENT_PERMISSIONS,
  AGENT_DECISIONS,
  FINDING_STATUSES,
  ASSET_TYPES,
  ASSET_STATUSES,
  VULN_ASSURANCES,
  VULN_STATUSES,
  VULN_SOURCES,
  API_KEY_SCOPES,
} from "./enums.js";

/**
 * Zod schemas for API input validation. These are the single source of truth
 * for request shapes — the API validates every input against them (cahier §13.4).
 */

// Normalized: "Zlat@CodeGate.dev " and "zlat@codegate.dev" are one account —
// otherwise a capital letter at login reads as "no such user".
export const emailSchema = z.string().trim().toLowerCase().email().max(320);

/**
 * Password policy: min 12 chars. We do not cap length aggressively (argon2
 * handles long inputs), but bound it to avoid abuse.
 */
export const passwordSchema = z
  .string()
  .min(12, "Le mot de passe doit faire au moins 12 caractères")
  .max(256);

export const signupSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  name: z.string().min(1).max(120),
  organizationName: z.string().min(1).max(120),
  /** The terms (CGU/CGV, privacy policy, DPA) must be accepted to sign up. */
  acceptTerms: z.literal(true, { message: "Acceptez les conditions générales pour créer un compte" }),
  /** Version of the legal texts shown to the user (LEGAL_VERSION on the web). */
  termsVersion: z.string().trim().min(1).max(40).optional(),
});
export type SignupInput = z.infer<typeof signupSchema>;

export const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1).max(256),
  /** 6-digit TOTP code, required only when MFA is enabled on the account. */
  totp: z
    .string()
    .regex(/^\d{6}$/, "Code à 6 chiffres attendu")
    .optional(),
  /** Cloudflare Turnstile token, required once the login asked for a CAPTCHA. */
  captchaToken: z.string().min(1).max(2048).optional(),
});
export type LoginInput = z.infer<typeof loginSchema>;

export const mfaVerifySchema = z.object({
  totp: z.string().regex(/^\d{6}$/, "Code à 6 chiffres attendu"),
});
export type MfaVerifyInput = z.infer<typeof mfaVerifySchema>;

export const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1).max(256),
    newPassword: passwordSchema,
  })
  .refine((v) => v.currentPassword !== v.newPassword, {
    message: "Le nouveau mot de passe doit être différent de l'actuel",
    path: ["newPassword"],
  });
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;

/** One-time token from an email link (base64url, 256 bits). */
const emailTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{20,100}$/, "Lien invalide");

export const forgotPasswordSchema = z.object({ email: emailSchema });
export const resetPasswordSchema = z.object({ token: emailTokenSchema, password: passwordSchema });
export const verifyEmailSchema = z.object({ token: emailTokenSchema });
export const acceptInviteSchema = z.object({
  token: emailTokenSchema,
  password: passwordSchema,
  name: z.string().trim().min(1).max(120).optional(),
});

export const inviteMemberSchema = z.object({
  email: emailSchema,
  role: z.enum(ROLES),
});
export type InviteMemberInput = z.infer<typeof inviteMemberSchema>;

export const updateMemberSchema = z
  .object({ role: z.enum(ROLES).optional(), active: z.boolean().optional() })
  .refine((v) => v.role !== undefined || v.active !== undefined, "role ou active requis");
export type UpdateMemberInput = z.infer<typeof updateMemberSchema>;

export const createPolicySchema = z.object({
  repositoryId: z.uuid().nullable().optional(),
  rule: z.string().min(1).max(120),
  action: z.enum(["allow", "warn", "block", "require_approval"]),
  severityThreshold: z.enum(SEVERITIES),
});
export type CreatePolicyInput = z.infer<typeof createPolicySchema>;

export const setAgentPolicySchema = z.object({
  permission: z.enum(AGENT_PERMISSIONS),
  decision: z.enum(AGENT_DECISIONS),
  allowlist: z.array(z.string().min(1).max(200)).max(200).default([]),
});
export type SetAgentPolicyInput = z.infer<typeof setAgentPolicySchema>;

export const guardActionSchema = z.object({
  repositoryId: z.uuid(),
  permission: z.enum(AGENT_PERMISSIONS),
  /** The package name, domain, command or path the agent wants to act on. */
  target: z.string().max(500).optional(),
  agentId: z.string().max(120).optional(),
});
export type GuardActionInput = z.infer<typeof guardActionSchema>;

export const auditQuerySchema = z.object({
  repositoryId: z.uuid().optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  action: z.string().max(80).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
});
export type AuditQueryInput = z.infer<typeof auditQuerySchema>;

export const auditExportSchema = z.object({
  format: z.enum(["json", "csv", "pdf"]).default("json"),
  repositoryId: z.uuid().optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  severityThreshold: z.enum(SEVERITIES).optional(),
});
export type AuditExportInput = z.infer<typeof auditExportSchema>;

export const connectLinearSchema = z.object({
  apiKey: z.string().min(10).max(200),
  teamId: z.string().min(1).max(100),
});
export type ConnectLinearInput = z.infer<typeof connectLinearSchema>;

/**
 * The server POSTs to these URLs, so they are pinned to the real providers
 * over HTTPS — an arbitrary URL would let a user aim the API at internal
 * services (SSRF).
 */
export const connectSlackSchema = z.object({
  webhookUrl: z
    .string()
    .url()
    .max(500)
    .refine(
      (u) => u.startsWith("https://hooks.slack.com/"),
      "URL de webhook Slack attendue (https://hooks.slack.com/…)",
    ),
});
export type ConnectSlackInput = z.infer<typeof connectSlackSchema>;

export const connectSamlSchema = z.object({
  idpEntityId: z.string().min(1).max(300),
  idpSsoUrl: z.url().max(500),
  /** IdP signing certificate (PEM body, base64) used to verify assertions. */
  idpCert: z.string().min(50).max(10000),
});
export type ConnectSamlInput = z.infer<typeof connectSamlSchema>;

/**
 * Bitbucket Cloud (extension plateforme, Phase D). Either a workspace access
 * token (scopes: repository, pullrequest:write) or an OAuth consumer of the
 * workspace (client credentials, same permissions). Encrypted at rest.
 */
export const connectBitbucketSchema = z.discriminatedUnion("authType", [
  z.object({
    authType: z.literal("access_token"),
    workspace: z.string().regex(/^[A-Za-z0-9_.-]{1,62}$/, "Identifiant de workspace invalide"),
    accessToken: z.string().min(10).max(2000),
  }),
  z.object({
    authType: z.literal("oauth_consumer"),
    workspace: z.string().regex(/^[A-Za-z0-9_.-]{1,62}$/, "Identifiant de workspace invalide"),
    consumerKey: z.string().min(5).max(200),
    consumerSecret: z.string().min(10).max(500),
  }),
]);
export type ConnectBitbucketInput = z.infer<typeof connectBitbucketSchema>;

/**
 * Azure DevOps Services (extension plateforme, Phase D). Either a PAT (scopes:
 * Code read & write, Code status) or an Entra service principal added to the
 * Azure DevOps organization. Only dev.azure.com is accepted: a fixed host
 * means no request can be steered to an internal address.
 */
const azureOrganization = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/, "Nom d'organisation Azure DevOps invalide");
export const connectAzureDevopsSchema = z.discriminatedUnion("authType", [
  z.object({
    authType: z.literal("pat"),
    organization: azureOrganization,
    pat: z.string().min(20).max(500),
  }),
  z.object({
    authType: z.literal("service_principal"),
    organization: azureOrganization,
    tenantId: z.string().uuid(),
    clientId: z.string().uuid(),
    clientSecret: z.string().min(10).max(500),
  }),
]);
export type ConnectAzureDevopsInput = z.infer<typeof connectAzureDevopsSchema>;

export const connectGitlabApiSchema = z.object({
  baseUrl: z
    .string()
    .url()
    .max(300)
    .refine((v) => v.startsWith("https://"), "HTTPS obligatoire")
    .default("https://gitlab.com"),
  /** Project/group access token with `api` scope (encrypted at rest). */
  accessToken: z.string().min(10).max(500),
});

export const connectJiraSchema = z.object({
  baseUrl: z
    .string()
    .url()
    .max(300)
    .refine(
      (u) => /^https:\/\/[a-z0-9-]+\.atlassian\.net(\/.*)?$/i.test(u),
      "URL Jira Cloud attendue (https://<site>.atlassian.net)",
    ),
  email: emailSchema,
  apiToken: z.string().min(10).max(500),
  projectKey: z.string().min(1).max(50),
});
export type ConnectJiraInput = z.infer<typeof connectJiraSchema>;

export const findingsQuerySchema = z.object({
  repositoryId: z.string().uuid().optional(),
  status: z.enum(FINDING_STATUSES).optional(),
  severity: z.enum(SEVERITIES).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(200),
});

export const updateFindingSchema = z.object({
  // "suppressed" is set by an approved exception, never by hand.
  status: z.enum(["open", "acknowledged", "resolved", "false_positive", "accepted_risk"]),
  /** Why it is a false positive / accepted — kept in the audit trail. */
  reason: z.string().max(500).optional(),
  category: z.enum(["wrong_file", "wrong_line", "wrong_framework", "wrong_rule", "wrong_context", "duplicate", "too_vague"]).optional(),
  expiresAt: z.string().datetime().optional(),
});
export type UpdateFindingInput = z.infer<typeof updateFindingSchema>;

export const approvalsQuerySchema = z.object({
  status: z.enum(["pending", "approved", "denied", "expired"]).optional(),
});

export const approvalDecisionSchema = z.object({
  decision: z.enum(["approve", "deny"]),
  reason: z.string().max(500).optional(),
});

export const updateRepositorySchema = z.object({
  autoScan: z.boolean(),
});

export const deleteOrganizationSchema = z.object({
  /** The exact organization name, typed by the owner to confirm. */
  confirmName: z.string().min(1).max(200),
});

export const githubManifestStartSchema = z.object({
  /** Public App name on GitHub (globally unique there). */
  name: z.string().min(3).max(34),
  /** Create the App under this GitHub organization instead of the user account. */
  githubOrganization: z.string().regex(/^[A-Za-z0-9-]{1,39}$/).optional(),
});

export const githubManifestCompleteSchema = z.object({
  code: z.string().min(10).max(200),
  state: z.string().min(20).max(2000),
});

export const linkGithubSchema = z.object({
  installationId: z.coerce.number().int().positive(),
  state: z.string().min(20).max(2000),
  /**
   * One-time OAuth code GitHub adds when the App requests user authorization
   * during installation: proves the user can access the installation.
   */
  code: z.string().min(1).max(200).optional(),
});

// ─── Infra Shield (extension §3) ──────────────────────────

export const connectServerSchema = z.object({
  name: z.string().min(1).max(100),
  provider: z.string().max(60).optional(),
  environment: z.enum(["production", "staging", "development"]).default("production"),
});
export type ConnectServerInput = z.infer<typeof connectServerSchema>;

const packageScopeSchema = z.object({
  distro: z.object({ id: z.string().max(40), versionId: z.string().max(40).nullable().optional() }).nullable(),
  manager: z.enum(["dpkg", "apk", "rpm"]),
  items: z
    .array(z.object({ name: z.string().max(100), source: z.string().max(100), version: z.string().max(100) }))
    .max(200),
});

/**
 * Facts collected by the read-only CodeGate agent on a server. `null` means
 * "could not be determined" (tool missing, not run as root) — never "safe".
 * The agent never sends file contents, secrets or environment variables.
 */
export const agentReportSchema = z.object({
  agentVersion: z.string().max(20),
  hostname: z.string().max(255),
  os: z.string().max(120).nullable(),
  listening: z
    .array(
      z.object({
        proto: z.enum(["tcp", "udp"]),
        address: z.string().max(64),
        port: z.number().int().min(0).max(65535),
        process: z.string().max(80).nullable(),
      }),
    )
    .max(2000),
  ssh: z.object({
    permitRootLogin: z.string().max(40).nullable(),
    passwordAuthentication: z.boolean().nullable(),
    pubkeyAuthentication: z.boolean().nullable(),
    maxAuthTries: z.number().int().nullable(),
  }).nullable(),
  firewall: z.object({
    ufw: z.enum(["active", "inactive"]).nullable(),
    /** Ports UFW allows from anywhere, e.g. [22, 80, 443] (agent ≥ 2.0). */
    ufwAllowed: z.array(z.number().int()).max(500).nullable().optional(),
    nftablesRules: z.number().int().nullable(),
    iptablesRules: z.number().int().nullable(),
  }),
  bruteforce: z.object({
    fail2ban: z.boolean().nullable(),
    crowdsec: z.boolean().nullable(),
  }),
  docker: z
    .object({
      containers: z
        .array(
          z.object({
            name: z.string().max(255),
            image: z.string().max(500),
            user: z.string().max(100),
            privileged: z.boolean(),
            dockerSocketMounted: z.boolean(),
            capAdd: z.array(z.string().max(60)).max(60),
            publishedPorts: z
              .array(z.object({ hostIp: z.string().max(64), hostPort: z.number().int() }))
              .max(200),
            readOnlyRootfs: z.boolean(),
            memoryLimit: z.number().int().nonnegative(),
            // Agent ≥ 2.0 — all optional so older agents keep reporting.
            /** Host paths mounted in the container (paths only, never contents). */
            mounts: z
              .array(z.object({ source: z.string().max(500), destination: z.string().max(500), rw: z.boolean() }))
              .max(200)
              .optional(),
            /** UID of the container's main process as seen by the host kernel. */
            effectiveUid: z.number().int().nullable().optional(),
            networkMode: z.string().max(100).optional(),
            networks: z.array(z.string().max(100)).max(50).optional(),
            noNewPrivileges: z.boolean().optional(),
            capDrop: z.array(z.string().max(60)).max(60).optional(),
            /** Hostnames routed to this container (Traefik Host() rules). */
            routedHosts: z.array(z.string().max(255)).max(50).optional(),
            /** Auth middleware on its routes: none, ok, or broken (users file missing). */
            routeAuth: z.enum(["none", "ok", "broken"]).optional(),
            /** Names (never values) of environment variables holding a literal secret. */
            secretEnvNames: z.array(z.string().max(100)).max(100).optional(),
            /** For socket proxies: is the write API (POST) enabled? */
            socketProxyPost: z.boolean().nullable().optional(),
          }),
        )
        .max(500),
      /** /etc/docker/daemon.json hardening flags (null when unreadable). */
      daemon: z
        .object({
          usernsRemap: z.boolean(),
          liveRestore: z.boolean(),
          noNewPrivileges: z.boolean(),
          logMaxSize: z.boolean(),
        })
        .nullable()
        .optional(),
      /** .env files of compose projects: path and permission bits only. */
      envFiles: z
        .array(z.object({ path: z.string().max(500), mode: z.string().max(6), worldReadable: z.boolean() }))
        .max(100)
        .optional(),
    })
    .nullable(),
  updates: z.object({
    manager: z.string().max(20).nullable(),
    pendingSecurity: z.number().int().nonnegative().nullable(),
    autoUpdates: z.boolean().nullable(),
    /** Days since unattended-upgrades last ran (agent ≥ 2.0). */
    autoUpdatesLastRunDays: z.number().int().nullable().optional(),
  }),
  /** Host accounts (agent ≥ 2.0): names only. */
  host: z
    .object({
      uid0Accounts: z.array(z.string().max(64)).max(50),
      /** Principals allowed "NOPASSWD: ALL" in sudoers; null when unreadable. */
      passwordlessSudo: z.array(z.string().max(64)).max(50).nullable(),
    })
    .optional(),
  /** TLS Audit (§3.2): local HTTPS listeners, probed on 127.0.0.1. */
  tls: z
    .array(
      z.object({
        port: z.number().int(),
        protocol: z.string().max(20).nullable(),
        legacyAccepted: z.boolean().nullable(),
        certExpiresInDays: z.number().int().nullable(),
        selfSigned: z.boolean().nullable(),
        /** Hostname sent as SNI (agent ≥ 2.0); absent = default certificate. */
        sni: z.string().max(255).nullable().optional(),
        /** Chain and hostname validated against the system trust store. */
        trusted: z.boolean().nullable().optional(),
        issuer: z.string().max(200).nullable().optional(),
        /** Security headers returned on GET / for this hostname. */
        headers: z
          .object({
            hsts: z.boolean(),
            csp: z.boolean(),
            frameOptions: z.boolean(),
            contentTypeOptions: z.boolean(),
          })
          .nullable()
          .optional(),
      }),
    )
    .max(100)
    .optional(),
  /** Backup Discovery (§5.3): tool names found in cron / systemd timers only. */
  backups: z
    .object({
      jobs: z.number().int().nonnegative(),
      tools: z.array(z.string().max(30)).max(30),
      codegateReporting: z.boolean(),
    })
    .nullable()
    .optional(),
  /**
   * Installed versions of service packages (agent ≥ 2.1), read from the
   * package database (dpkg status, apk installed, rpm) — never from banners.
   */
  packages: z
    .object({
      host: packageScopeSchema.nullable(),
      containers: z
        .array(packageScopeSchema.extend({ container: z.string().max(255), image: z.string().max(500) }))
        .max(50),
    })
    .nullable()
    .optional(),
});
export type AgentReport = z.infer<typeof agentReportSchema>;

/** One authentication / Fail2ban event sent by the agent (--collect-logs, agent ≥ 2.1). */
export const agentEventsSchema = z.object({
  events: z.array(z.record(z.string(), z.unknown())).min(1).max(1000),
});

/** Accept a server finding as a known risk, or record the control mitigating it (P1-9). */
export const serverRiskAcceptanceSchema = z.object({
  kind: z.enum(["accepted", "mitigated"]),
  justification: z.string().trim().min(10).max(1000),
  /** Optional review date; the finding counts again after it. */
  expiresAt: z.string().datetime().optional(),
});
export type ServerRiskAcceptanceInput = z.infer<typeof serverRiskAcceptanceSchema>;

// ─── BruteForce Shield (extension §4) ─────────────────────

const endpointPath = z
  .string()
  .min(1)
  .max(200)
  .regex(/^\/(?!\/)[^\s?#]*$/, "chemin absolu attendu, ex. /api/auth/login");

export const bruteForcePolicySchema = z.object({
  endpoint: endpointPath,
  maxAttempts: z.number().int().min(1).max(1000),
  windowSeconds: z.number().int().min(1).max(86_400),
  lockoutSeconds: z.number().int().min(0).max(86_400),
  strategy: z.enum(["fixed", "progressive"]).default("progressive"),
  applyTo: z.array(z.enum(["ip", "account", "device"])).min(1).default(["ip", "account"]),
  captchaAfter: z.number().int().min(1).max(1000).optional(),
  alertAfter: z.number().int().min(1).max(1000).optional(),
});
export type BruteForcePolicyInput = z.infer<typeof bruteForcePolicySchema>;

export const createBruteForceTargetSchema = z.object({
  name: z.string().min(1).max(100),
  /** Origin only (scheme + host [+ port]); HTTPS required. */
  origin: z
    .string()
    .url()
    .max(300)
    .refine((v) => v.startsWith("https://"), "HTTPS obligatoire"),
  environment: z.enum(["production", "staging", "development"]).default("staging"),
});
export type CreateBruteForceTargetInput = z.infer<typeof createBruteForceTargetSchema>;

export const BRUTEFORCE_TEST_TYPES = [
  "login_lockout",
  "account_enumeration",
  "otp",
  "reset_password",
  "distributed_attack",
  "api_abuse",
  "otp_expiry",
] as const;

/** Headers the API abuse test may set: never ones that change routing or framing. */
const authHeaderName = z
  .string()
  .regex(/^[A-Za-z0-9-]{1,50}$/, "Nom d'en-tête invalide")
  .refine(
    (h) => !["host", "content-length", "transfer-encoding", "connection", "x-forwarded-for", "forwarded", "x-real-ip"].includes(h.toLowerCase()),
    "En-tête non autorisé",
  );

const fieldName = z.string().regex(/^[\w.-]{1,50}$/, "Nom de champ invalide");

export const runBruteForceTestSchema = z
  .object({
    targetId: z.string().uuid(),
    testType: z.enum(BRUTEFORCE_TEST_TYPES),
    endpoint: endpointPath,
    /** A dedicated test account — never a real user's (US03). */
    testAccount: z.string().max(320).default(""),
    emailField: fieldName.default("email"),
    passwordField: fieldName.default("password"),
    maxAttempts: z.number().int().min(1).max(20).default(12),
    /** OTP: field of the code; empty account field = the endpoint does not take one. */
    codeField: fieldName.default("code"),
    otpAccountField: z.union([fieldName, z.literal("")]).default("email"),
    /** OTP: a fresh valid code, to check it cannot be used twice. Never stored. */
    validCode: z.string().regex(/^[A-Za-z0-9]{4,12}$/, "Code invalide").optional(),
    /** OTP: constant fields the endpoint needs (challenge id…). Never stored. */
    extraFields: z.record(fieldName, z.string().max(500)).refine((r) => Object.keys(r).length <= 5, "5 champs au plus").default({}),
    /** Reset: endpoint that sets the new password, and an already used token. Never stored. */
    confirmEndpoint: endpointPath.optional(),
    tokenField: fieldName.default("token"),
    usedToken: z.string().min(8).max(500).optional(),
    /** Distributed attack: identities to rotate over (User-Agent, and X-Forwarded-For if trusted). */
    identities: z.number().int().min(2).max(8).default(4),
    /**
     * Distributed attack: the target sits behind a proxy that trusts
     * X-Forwarded-For. Only then is that header rotated (else it would be
     * ignored, or worse, spoof an address the target logs as real).
     */
    trustForwardedFor: z.boolean().default(false),
    /** API abuse: method, burst size (capped, paced), and the key header. Values never stored. */
    apiMethod: z.enum(["GET", "POST"]).default("GET"),
    burst: z.number().int().min(10).max(150).default(120),
    authHeader: authHeaderName.optional(),
    authValue: z.string().min(1).max(2000).optional(),
    secondAuthValue: z.string().min(1).max(2000).optional(),
    /** OTP expiry: wait before submitting the never used valid code (≤ 10 min, background job). */
    expiryDelaySeconds: z.number().int().min(30).max(600).default(300),
    /** Mandatory acknowledgement when the target is a production environment. */
    confirmProduction: z.boolean().default(false),
  })
  .refine((v) => !v.usedToken || v.confirmEndpoint, { path: ["confirmEndpoint"], message: "Endpoint de confirmation requis avec un jeton" })
  .refine((v) => v.testType === "api_abuse" || v.testAccount.trim().length > 0, { path: ["testAccount"], message: "Compte de test requis" })
  .refine((v) => v.testType !== "otp_expiry" || v.validCode, { path: ["validCode"], message: "Code valide, jamais utilisé, requis" })
  .refine((v) => !(v.authValue || v.secondAuthValue) || v.authHeader, { path: ["authHeader"], message: "Nom de l'en-tête requis avec une clé" });
export type RunBruteForceTestInput = z.infer<typeof runBruteForceTestSchema>;

// ─── Backup Shield (extension §5) ─────────────────────────

export const BACKUP_TYPES = ["postgres", "mysql", "mongodb", "files", "other"] as const;
export const KEY_LOCATIONS = ["external_kms", "secret_manager", "offline", "same_server", "unknown"] as const;
export const STORAGE_LOCATIONS = ["offsite", "same_server", "local_disk", "unknown"] as const;

export const createBackupJobSchema = z.object({
  name: z.string().min(1).max(100),
  type: z.enum(BACKUP_TYPES),
  frequencyHours: z.number().int().min(1).max(24 * 31).default(24),
  serverId: z.string().uuid().optional(),
});
export type CreateBackupJobInput = z.infer<typeof createBackupJobSchema>;

/** One backup execution, as declared by `codegate-backup report`. */
export const backupRunReportSchema = z.object({
  finishedAt: z.string().datetime(),
  status: z.enum(["success", "failed"]),
  sizeBytes: z.number().nonnegative().nullable().default(null),
  durationSeconds: z.number().int().nonnegative().nullable().default(null),
  sha256: z.string().regex(/^[a-f0-9]{64}$/).nullable().default(null),
  encrypted: z.boolean(),
  encryptionAlgorithm: z.string().max(40).nullable().default(null),
  inTransit: z.enum(["tls1.3", "tls1.2", "ssh", "none", "unknown"]).default("unknown"),
  keyLocation: z.enum(KEY_LOCATIONS).default("unknown"),
  signed: z.boolean().default(false),
  storageProvider: z.string().max(60).nullable().default(null),
  storageLocation: z.enum(STORAGE_LOCATIONS).default("unknown"),
  immutable: z.boolean().nullable().default(null),
  versioning: z.boolean().nullable().default(null),
  separateAccount: z.boolean().nullable().default(null),
  retentionDays: z.number().int().min(0).max(36500).nullable().default(null),
});
export type BackupRunReport = z.infer<typeof backupRunReportSchema>;

/** Re-hash of a stored copy, compared to what was recorded at backup time. */
export const backupVerifyReportSchema = z.object({
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
});

export const restoreTestReportSchema = z.object({
  engine: z.enum(["postgres", "mysql", "mongodb", "files"]),
  startedAt: z.string().datetime(),
  completedAt: z.string().datetime(),
  durationSeconds: z.number().int().nonnegative(),
  result: z.enum(["success", "failed"]),
  restoredTables: z.number().int().nonnegative().nullable().default(null),
  restoredRecords: z.number().nonnegative().nullable().default(null),
  detail: z.string().max(500).nullable().default(null),
});
export type RestoreTestReport = z.infer<typeof restoreTestReportSchema>;

/** Pagination shared across list endpoints. */
export const paginationSchema = z.object({
  cursor: z.uuid().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
});
export type PaginationInput = z.infer<typeof paginationSchema>;

// ─── Asset Inventory & Vulnerability Hub (extension plateforme §4.1, §4.6) ──

const FALSE_POSITIVE_CATEGORIES_HUB = [
  "wrong_file",
  "wrong_line",
  "wrong_framework",
  "wrong_rule",
  "wrong_context",
  "duplicate",
  "too_vague",
] as const;

/** Types a person can declare by hand; the others come from the modules. */
export const MANUAL_ASSET_TYPES = ["domain", "url", "api", "cloud_resource", "database", "server", "service"] as const;

const team = z.string().trim().min(1).max(100);
const tag = z.string().trim().min(1).max(40).regex(/^[\p{L}\p{N}_:.-]+$/u);

export const assetsQuerySchema = z.object({
  type: z.enum(ASSET_TYPES).optional(),
  status: z.enum(ASSET_STATUSES).optional(),
  team: team.optional(),
  q: z.string().trim().max(100).optional(),
});

export const updateAssetSchema = z
  .object({
    name: z.string().trim().min(1).max(255),
    environment: z.enum(["production", "staging", "development"]).nullable(),
    criticality: z.number().int().min(1).max(5),
    sensitiveData: z.boolean(),
    internetFacing: z.boolean().nullable(),
    ownerUserId: z.string().uuid().nullable(),
    team: team.nullable(),
    tags: z.array(tag).max(30),
    status: z.enum(ASSET_STATUSES),
  })
  .partial()
  .refine((v) => Object.keys(v).length > 0, { message: "empty_update" });
export type UpdateAssetInput = z.infer<typeof updateAssetSchema>;

export const createAssetSchema = z.object({
  type: z.enum(MANUAL_ASSET_TYPES),
  name: z.string().trim().min(1).max(255),
  environment: z.enum(["production", "staging", "development"]).nullable().default(null),
  criticality: z.number().int().min(1).max(5).default(3),
  sensitiveData: z.boolean().default(false),
  internetFacing: z.boolean().nullable().default(null),
  team: team.nullable().default(null),
  ownerEmail: z.string().email().max(255).nullable().default(null),
  tags: z.array(tag).max(30).default([]),
});
export type CreateAssetInput = z.infer<typeof createAssetSchema>;

export const importAssetsSchema = z.object({
  /** CSV with a header: type,name,environment,criticality,team,owner_email,tags,internet_facing,sensitive_data */
  csv: z.string().min(1).max(1_000_000),
});

export const vulnerabilitiesQuerySchema = z.object({
  /** "active" = open + in_progress (default), "all" = every status. */
  status: z.union([z.enum(VULN_STATUSES), z.enum(["active", "all"])]).default("active"),
  severity: z.enum(SEVERITIES).optional(),
  source: z.enum(VULN_SOURCES).optional(),
  /** Asset environment; "production" includes assets without one. */
  environment: z.enum(["production", "staging", "development"]).optional(),
  /** Proof level, or "to_confirm" = high/critical not verified. */
  assurance: z.union([z.enum(VULN_ASSURANCES), z.literal("to_confirm")]).optional(),
  assetId: z.string().uuid().optional(),
  assigneeId: z.union([z.string().uuid(), z.literal("me"), z.literal("none")]).optional(),
  team: team.optional(),
  overdue: z.enum(["true", "false"]).optional(),
  q: z.string().trim().max(100).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
  offset: z.coerce.number().int().min(0).max(100_000).default(0),
});
export type VulnerabilitiesQuery = z.infer<typeof vulnerabilitiesQuerySchema>;

export const updateVulnerabilitySchema = z
  .object({
    status: z.enum(VULN_STATUSES),
    /** Required for accepted / false_positive / mitigated — kept in the audit trail. */
    reason: z.string().trim().min(3).max(500),
    /** Code alerts: why it is a false positive (same categories as the findings triage). */
    category: z.enum(FALSE_POSITIVE_CATEGORIES_HUB),
    /** Accepted risk: until when (required for code alerts, optional for servers). */
    expiresAt: z.string().datetime(),
    assigneeId: z.string().uuid().nullable(),
    team: team.nullable(),
    dueAt: z.string().datetime().nullable(),
  })
  .partial()
  .refine((v) => Object.keys(v).length > 0, { message: "empty_update" });
export type UpdateVulnerabilityInput = z.infer<typeof updateVulnerabilitySchema>;

/**
 * A person's validation of a hub entry: `confirmed` (reproduced and checked:
 * proof level verified, confidence 100) or `needs_review` (not enough proof:
 * uncertain). The decision stands over later analyses; the note says how it
 * was checked.
 */
export const validateVulnerabilitySchema = z.object({
  decision: z.enum(["confirmed", "needs_review"]),
  note: z.string().trim().min(3).max(500),
});
export type ValidateVulnerabilityInput = z.infer<typeof validateVulnerabilitySchema>;

export const bulkVulnerabilitySchema = z.object({
  ids: z.array(z.string().uuid()).min(1).max(200),
  status: z.enum(["open", "in_progress", "fixed"]).optional(),
  assigneeId: z.string().uuid().nullable().optional(),
  team: team.nullable().optional(),
});

export const vulnerabilityTicketSchema = z.object({
  provider: z.enum(["linear", "jira", "github"]),
});

export const slaPolicySchema = z.object({
  criticalDays: z.number().int().min(1).max(365),
  highDays: z.number().int().min(1).max(365),
  mediumDays: z.number().int().min(1).max(730),
  lowDays: z.number().int().min(1).max(730),
});
export type SlaPolicyInput = z.infer<typeof slaPolicySchema>;

export const createApiKeySchema = z.object({
  name: z.string().trim().min(1).max(100),
  scope: z.enum(API_KEY_SCOPES),
  /** null = never expires (discouraged; shown as such in the dashboard). */
  expiresInDays: z.number().int().min(1).max(730).nullable().default(90),
});
export type CreateApiKeyInput = z.infer<typeof createApiKeySchema>;
// ─── Anti-noise governance: verdicts, exceptions, rules, contests ─────────

/** Why a team says an alert is wrong — feeds the rule's improvement. */
export const FALSE_POSITIVE_CATEGORIES = [
  "wrong_file",
  "wrong_line",
  "wrong_framework",
  "wrong_rule",
  "wrong_context",
  "duplicate",
  "too_vague",
] as const;
export type FalsePositiveCategory = (typeof FALSE_POSITIVE_CATEGORIES)[number];

/** A verdict never lasts forever: at most a year, then the alert comes back. */
const MAX_VERDICT_DAYS = 365;
const futureDate = z
  .string()
  .datetime()
  .refine((d) => new Date(d).getTime() > Date.now(), "La date d'expiration doit être dans le futur")
  .refine(
    (d) => new Date(d).getTime() <= Date.now() + MAX_VERDICT_DAYS * 86_400_000,
    `Au plus ${MAX_VERDICT_DAYS} jours`,
  );

/**
 * The team's verdict on one alert. A false positive needs a category and a
 * reason; an accepted risk a reason and an expiry date. Both lapse (a false
 * positive after 90 days by default).
 */
export const findingFeedbackSchema = z
  .object({
    verdict: z.enum(["false_positive", "confirmed", "accepted_risk"]),
    note: z.string().trim().max(500).optional(),
    category: z.enum(FALSE_POSITIVE_CATEGORIES).optional(),
    expiresAt: futureDate.optional(),
  })
  .superRefine((v, ctx) => {
    if (v.verdict !== "confirmed" && (v.note ?? "").length < 5) {
      ctx.addIssue({ code: "custom", path: ["note"], message: "Raison obligatoire (5 caractères minimum)" });
    }
    if (v.verdict === "false_positive" && !v.category) {
      ctx.addIssue({ code: "custom", path: ["category"], message: "Catégorie de faux positif obligatoire" });
    }
    if (v.verdict === "accepted_risk" && !v.expiresAt) {
      ctx.addIssue({ code: "custom", path: ["expiresAt"], message: "Date d'échéance obligatoire pour un risque accepté" });
    }
  });
export type FindingFeedbackInput = z.infer<typeof findingFeedbackSchema>;

/**
 * A controlled exception. Never global by default: it targets a repository
 * unless `orgWide` is set, and it must name what it covers. An expiry date is
 * required unless `permanent` (Security Manager approval only).
 */
export const createExceptionSchema = z
  .object({
    repositoryId: z.string().uuid().optional(),
    orgWide: z.boolean().default(false),
    ruleId: z.string().trim().min(1).max(120).optional(),
    pathGlob: z.string().trim().min(1).max(300).optional(),
    riskType: z.string().trim().min(1).max(40).optional(),
    dependency: z.string().trim().min(1).max(214).optional(),
    dependencyVersion: z.string().trim().min(1).max(100).optional(),
    branch: z.string().trim().min(1).max(200).optional(),
    environment: z.enum(["production", "staging", "development"]).optional(),
    reason: z.string().trim().min(10).max(1000),
    ticketUrl: z.string().url().max(500).optional(),
    expiresAt: futureDate.optional(),
    permanent: z.boolean().default(false),
  })
  .superRefine((v, ctx) => {
    if (!v.ruleId && !v.pathGlob && !v.riskType && !v.dependency) {
      ctx.addIssue({ code: "custom", path: ["ruleId"], message: "Précisez ce que couvre l'exception (règle, chemin, type de risque ou dépendance)" });
    }
    if (!v.repositoryId && !v.orgWide) {
      ctx.addIssue({ code: "custom", path: ["repositoryId"], message: "Dépôt obligatoire (ou exception explicitement à l'échelle de l'organisation)" });
    }
    if (v.dependencyVersion && !v.dependency) {
      ctx.addIssue({ code: "custom", path: ["dependencyVersion"], message: "Une version suppose une dépendance" });
    }
    if (!v.permanent && !v.expiresAt) {
      ctx.addIssue({ code: "custom", path: ["expiresAt"], message: "Date d'expiration obligatoire" });
    }
    if (v.permanent && v.expiresAt) {
      ctx.addIssue({ code: "custom", path: ["permanent"], message: "Une exception permanente n'a pas de date d'expiration" });
    }
  });
export type CreateExceptionInput = z.infer<typeof createExceptionSchema>;

export const RULE_FEEDBACK_KINDS = [
  "noisy",
  "useless",
  "improve",
  "disable",
  "restrict",
  "raise_severity",
  "lower_severity",
] as const;
export type RuleFeedbackKind = (typeof RULE_FEEDBACK_KINDS)[number];

export const ruleFeedbackSchema = z.object({
  kind: z.enum(RULE_FEEDBACK_KINDS),
  note: z.string().trim().max(1000).optional(),
  findingId: z.string().uuid().optional(),
});

export const ruleSettingSchema = z.object({
  mode: z.enum(["active", "observation"]),
  reason: z.string().trim().min(5).max(500),
});

export const contestBlockSchema = z.object({
  reason: z.string().trim().min(10).max(1000),
});

export const resolveContestSchema = z.object({
  decision: z.enum(["upheld", "overturned"]),
  resolution: z.string().trim().min(5).max(1000),
});

// ─── Web Shield, OpenAPI, OIDC (extension plateforme §4.3, §8.2 — phase B) ──

const hour = z.number().int().min(0).max(23);

export const createScanTargetSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    /** https origin only: scheme + host [+ port], no path. */
    origin: z
      .string()
      .trim()
      .url()
      .max(300)
      .refine((u) => u.startsWith("https://"), "HTTPS uniquement")
      // Keep scheme + host [+ port], lower-cased; drop any path, query or fragment.
      .transform((u) => (/^https:\/\/[^/?#]+/i.exec(u)?.[0] ?? u).toLowerCase()),
    environment: z.enum(["production", "staging", "development"]).default("production"),
    openapiPath: z.string().trim().regex(/^\/[^\s?#]{0,300}$/).nullable().default(null),
    windowStartHour: hour.nullable().default(null),
    windowEndHour: hour.nullable().default(null),
    maxRequests: z.number().int().min(15).max(100).default(40),
  })
  .refine((v) => (v.windowStartHour == null) === (v.windowEndHour == null), {
    message: "Fenêtre de scan : début et fin ensemble",
    path: ["windowEndHour"],
  });
export type CreateScanTargetInput = z.infer<typeof createScanTargetSchema>;

export const updateScanTargetSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    environment: z.enum(["production", "staging", "development"]),
    openapiPath: z.string().trim().regex(/^\/[^\s?#]{0,300}$/).nullable(),
    windowStartHour: hour.nullable(),
    windowEndHour: hour.nullable(),
    maxRequests: z.number().int().min(15).max(100),
  })
  .partial()
  .refine((v) => Object.keys(v).length > 0, { message: "empty_update" });

export const analyzeOpenApiSchema = z.object({
  /** The OpenAPI / Swagger document, as JSON text (2 MB max). */
  document: z.string().min(2).max(2_000_000),
});

export const oidcConnectionSchema = z.object({
  issuer: z
    .string()
    .trim()
    .url()
    .max(300)
    .refine((u) => u.startsWith("https://"), "HTTPS uniquement")
    .transform((u) => u.replace(/\/+$/, "")),
  clientId: z.string().trim().min(1).max(300),
  clientSecret: z.string().min(1).max(500),
  allowedDomains: z.array(z.string().trim().toLowerCase().regex(/^[a-z0-9.-]+\.[a-z]{2,}$/)).max(20).default([]),
  jitProvisioning: z.boolean().default(false),
});
export type OidcConnectionInput = z.infer<typeof oidcConnectionSchema>;

// ─── Detect & Respond, Compliance, cloud import, executive (phase C) ──────

export const ingestEventsSchema = z.object({
  /**
   * codegate (our format), cloudtrail ({ Records: [...] }), ecs (Elastic
   * Common Schema), okta (System Log events), entra_signin / entra_audit
   * (Microsoft Graph signIns / directoryAudits, array or { value: [...] }).
   */
  format: z.enum(["codegate", "cloudtrail", "ecs", "okta", "entra_signin", "entra_audit"]).default("codegate"),
  payload: z.unknown(),
});

// ── Identity-provider log connectors (Okta, Entra ID) ──
/** Okta-hosted org domains only: the pull never reaches an arbitrary host. */
export const OKTA_DOMAIN = /^[a-z0-9][a-z0-9-]{0,62}\.(okta|oktapreview|okta-emea|okta-gov|okta-mil)\.com$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const connectOktaLogsSchema = z.discriminatedUnion("authMode", [
  z.object({
    authMode: z.literal("api_token"),
    domain: z.string().trim().toLowerCase().regex(OKTA_DOMAIN, "Domaine Okta attendu (<org>.okta.com)"),
    /** SSWS token of a read-only admin (encrypted at rest). */
    apiToken: z.string().trim().min(20).max(200),
  }),
  z.object({
    authMode: z.literal("oauth"),
    domain: z.string().trim().toLowerCase().regex(OKTA_DOMAIN, "Domaine Okta attendu (<org>.okta.com)"),
    /** API service app granted only okta.logs.read. */
    clientId: z.string().trim().min(10).max(100),
    /** PKCS#8 PEM private key whose public JWK is registered on the app. */
    privateKey: z.string().trim().min(100).max(10_000).refine((v) => v.includes("PRIVATE KEY"), "Clé privée PEM attendue"),
    keyId: z.string().trim().max(100).optional(),
  }),
]);
export type ConnectOktaLogsInput = z.infer<typeof connectOktaLogsSchema>;

export const connectEntraLogsSchema = z.object({
  tenantId: z.string().trim().regex(GUID, "Identifiant de locataire (GUID) attendu"),
  clientId: z.string().trim().regex(GUID, "Identifiant d'application (GUID) attendu"),
  /** Client secret of an app granted AuditLog.Read.All (encrypted at rest). */
  clientSecret: z.string().trim().min(10).max(200),
});
export type ConnectEntraLogsInput = z.infer<typeof connectEntraLogsSchema>;

const groupField = z.enum(["sourceIp", "userRef", "hostRef", "destinationIp"]);
const eventMatch = z
  .object({
    eventType: z.union([z.string().min(1).max(100), z.array(z.string().min(1).max(100)).min(1).max(20)]).optional(),
    source: z.union([z.string().min(1).max(40), z.array(z.string().min(1).max(40)).min(1).max(20)]).optional(),
    outcome: z.string().max(20).optional(),
    minSeverity: z.enum(SEVERITIES).optional(),
  })
  .refine((m) => m.eventType !== undefined || m.source !== undefined, "eventType ou source requis");
const minutes = z.number().int().min(1).max(1440);

export const ruleDefinitionSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("single"), match: eventMatch, groupBy: z.array(groupField).max(3).optional() }),
  z.object({ kind: z.literal("threshold"), match: eventMatch, count: z.number().int().min(2).max(10_000), windowMinutes: minutes, groupBy: z.array(groupField).max(3) }),
  z.object({
    kind: z.literal("distinct"),
    match: eventMatch,
    field: z.enum(["destinationPort", "destinationIp", "userRef", "hostRef", "sourceIp"]),
    count: z.number().int().min(2).max(10_000),
    windowMinutes: minutes,
    groupBy: z.array(groupField).max(3),
  }),
  z.object({ kind: z.literal("sequence"), first: eventMatch, firstCount: z.number().int().min(1).max(10_000), then: eventMatch, windowMinutes: minutes, groupBy: z.array(groupField).max(3) }),
  // Behavioural: compared with the group's own history (≤ 30 days).
  z.object({
    kind: z.literal("novelty"),
    match: eventMatch,
    field: z.enum(["destinationPort", "destinationIp", "userRef", "hostRef", "sourceIp"]),
    windowMinutes: minutes,
    baselineDays: z.number().int().min(1).max(30),
    minBaseline: z.number().int().min(1).max(10_000),
    groupBy: z.array(groupField).min(1).max(3),
  }),
  z.object({
    kind: z.literal("spike"),
    match: eventMatch,
    windowMinutes: minutes,
    baselineDays: z.number().int().min(1).max(30),
    factor: z.number().min(1.5).max(1000),
    minCount: z.number().int().min(2).max(100_000),
    groupBy: z.array(groupField).max(3),
  }),
]);

export const createDetectionRuleSchema = z.object({
  code: z.string().trim().regex(/^[A-Z][A-Z0-9]{1,15}-\d{1,4}$/, "Format : ABC-123"),
  name: z.string().trim().min(3).max(200),
  severity: z.enum(SEVERITIES),
  mitre: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)).max(10).default([]),
  definition: ruleDefinitionSchema,
});

export const updateDetectionRuleSchema = z.object({ enabled: z.boolean() });

export const INCIDENT_STATUSES = ["open", "investigating", "contained", "closed", "false_positive"] as const;

export const incidentsQuerySchema = z.object({
  status: z.union([z.enum(INCIDENT_STATUSES), z.literal("active"), z.literal("all")]).default("active"),
  severity: z.enum(SEVERITIES).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(100),
});

export const updateIncidentSchema = z
  .object({
    status: z.enum(INCIDENT_STATUSES),
    assigneeId: z.string().uuid().nullable(),
    resolution: z.string().trim().min(3).max(2000),
  })
  .partial()
  .refine((v) => Object.keys(v).length > 0, { message: "empty_update" });

export const incidentNoteSchema = z.object({ text: z.string().trim().min(1).max(2000) });

export const incidentActionSchema = z.object({
  action: z.enum(["notify_slack", "create_ticket", "export_evidence", "disable_member", "revoke_api_key"]),
  /** Member id or API key id for disable_member / revoke_api_key. */
  target: z.string().uuid().optional(),
});

export const eventsQuerySchema = z.object({
  type: z.string().max(100).optional(),
  source: z.string().max(40).optional(),
  ip: z.string().max(64).optional(),
  user: z.string().max(255).optional(),
  hours: z.coerce.number().int().min(1).max(720).default(24),
  limit: z.coerce.number().int().min(1).max(500).default(200),
});

export const attestationSchema = z.object({
  status: z.enum(["compliant", "partial", "non_compliant", "not_applicable"]),
  note: z.string().trim().max(2000).nullable().default(null),
  evidenceUrl: z.string().trim().url().max(500).nullable().default(null),
  team: z.string().trim().max(100).nullable().default(null),
  /** Re-review date; at most 2 years ahead. */
  reviewBy: z.string().datetime().nullable().default(null),
});

export const zapImportSchema = z.object({
  /** OWASP ZAP JSON report (traditional-json), 20 MB max. */
  report: z.string().min(2).max(20_000_000),
});

export const prowlerImportSchema = z.object({
  /** Prowler JSON report (OCSF or classic), 20 MB max. */
  report: z.string().min(2).max(20_000_000),
});

export const reportSubscriptionSchema = z.object({ frequency: z.enum(["weekly", "monthly"]).nullable() });

export const memberScopeSchema = z.object({
  /** ABAC: teams this member is limited to; empty = every team. */
  scopeTeams: z.array(z.string().trim().min(1).max(100)).max(20),
});

// ─── Cloud connectors (read-only) and IaC drift ───────────────────────────

const cloudName = z.string().trim().min(1).max(100);
export const awsRegionSchema = z.string().regex(/^[a-z]{2}(-gov)?-[a-z]+-\d$/, "région AWS invalide");

export const cloudConnectionCreateSchema = z.discriminatedUnion("provider", [
  z.object({
    provider: z.literal("aws"),
    name: cloudName,
    accountId: z.string().regex(/^\d{12}$/, "identifiant de compte AWS : 12 chiffres"),
    roleArn: z.string().regex(/^arn:aws(-[a-z]+)?:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$/, "ARN de rôle IAM invalide"),
    regions: z.array(awsRegionSchema).min(1).max(6).default(["eu-west-3"]),
  }),
  z.object({
    provider: z.literal("azure"),
    name: cloudName,
    subscriptionId: z.guid(),
    tenantId: z.guid(),
    clientId: z.guid(),
    clientSecret: z.string().min(8).max(512),
  }),
  z.object({
    provider: z.literal("gcp"),
    name: cloudName,
    projectId: z.string().regex(/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/, "identifiant de projet GCP invalide"),
    /** Service account key file (JSON). */
    serviceAccountKey: z.string().min(50).max(20_000),
  }),
]);

export const cloudConnectionUpdateSchema = z.object({
  name: cloudName.optional(),
  /** Repositories whose Terraform describes this account. */
  repositoryIds: z.array(z.uuid()).max(50).optional(),
  regions: z.array(awsRegionSchema).min(1).max(6).optional(),
  /** Rotation of the stored secret (Azure client secret, GCP key). */
  clientSecret: z.string().min(8).max(512).optional(),
  serviceAccountKey: z.string().min(50).max(20_000).optional(),
});
