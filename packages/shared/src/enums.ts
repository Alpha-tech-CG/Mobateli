/**
 * Domain enums shared across the API, workers and data layer.
 * Kept as string unions + const arrays so they're usable both as TS types
 * and as runtime values (Zod, Prisma seed, validation).
 */

export const ROLES = [
  "owner",
  "admin",
  "security_manager",
  "devops",
  "soc_analyst",
  "developer",
  "auditor",
  "viewer",
] as const;
export type Role = (typeof ROLES)[number];

export const SCM_PROVIDERS = ["github", "gitlab", "bitbucket", "azure_devops"] as const;
export type ScmProvider = (typeof SCM_PROVIDERS)[number];

/** Repository protection level — cf. cahier §6.1 */
export const PROTECTION_LEVELS = ["observe", "warn", "block"] as const;
export type ProtectionLevel = (typeof PROTECTION_LEVELS)[number];

export const PR_STATUSES = [
  "pending",
  "analyzing",
  "passed",
  "warning",
  "blocked",
  "escalated",
] as const;
export type PullRequestStatus = (typeof PR_STATUSES)[number];

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_TYPES = [
  "secret",
  "dependency",
  "sast",
  "config",
  "auth",
  "prompt_injection",
] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

export const FINDING_STATUSES = [
  "open",
  "acknowledged",
  "resolved",
  "false_positive",
  // Risk consciously accepted, with a reason and an expiry date.
  "accepted_risk",
  // Covered by an approved exception (set by the analysis, not by hand).
  "suppressed",
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const DEPENDENCY_RISK = ["low", "medium", "high", "critical"] as const;
export type DependencyRisk = (typeof DEPENDENCY_RISK)[number];

/** Decision produced by the Risk Decision Engine — cf. cahier §1 */
export const DECISIONS = ["allow", "fix", "block", "escalate"] as const;
export type Decision = (typeof DECISIONS)[number];

/** Policy action when a threshold is crossed */
export const POLICY_ACTIONS = ["allow", "warn", "block", "require_approval"] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

export const ACTOR_TYPES = ["user", "ai_agent", "system"] as const;
export type ActorType = (typeof ACTOR_TYPES)[number];

/** Actions an AI agent may attempt — cf. cahier §5.4 */
export const AGENT_PERMISSIONS = [
  "read_repo",
  "modify_file",
  "install_dependency",
  "run_shell",
  "network_access",
  "modify_secrets",
  "deploy_production",
  "delete_files",
] as const;
export type AgentPermission = (typeof AGENT_PERMISSIONS)[number];

export const AGENT_DECISIONS = ["allow", "deny", "require_approval"] as const;
export type AgentDecision = (typeof AGENT_DECISIONS)[number];

/** Outcome of the Vercel Deploy Gate — cf. cahier §5.5 */
export const DEPLOY_DECISIONS = [
  "authorized",
  "warning",
  "blocked",
  "requires_approval",
] as const;
export type DeployDecision = (typeof DEPLOY_DECISIONS)[number];

/** Asset Inventory (extension plateforme §4.1). */
export const ASSET_TYPES = [
  "repository",
  "server",
  "container",
  "service",
  "domain",
  "url",
  "api",
  "cloud_resource",
  "database",
  "backup",
] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

export const ASSET_STATUSES = ["active", "inactive", "deleted", "quarantined"] as const;
export type AssetStatus = (typeof ASSET_STATUSES)[number];

/** Vulnerability Hub lifecycle (extension plateforme §4.6). */
export const VULN_STATUSES = ["open", "in_progress", "fixed", "accepted", "false_positive", "mitigated"] as const;
export type VulnStatus = (typeof VULN_STATUSES)[number];

/** How well a hub entry is proven (same scale as the code findings). */
export const VULN_ASSURANCES = ["verified", "likely", "uncertain", "information"] as const;
export type VulnAssurance = (typeof VULN_ASSURANCES)[number];

export const VULN_SOURCES = ["pr", "repo_scan", "infra", "backup", "web", "cloud"] as const;
export type VulnSourceName = (typeof VULN_SOURCES)[number];

export const API_KEY_SCOPES = ["read", "write"] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];
