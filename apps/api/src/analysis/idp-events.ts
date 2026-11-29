import type { Severity } from "@codegate/shared";
import { EventFormatError, boundedRaw, ip, obj, snake, str, time, type Json, type NormalizedEvent } from "./events.js";

/**
 * Identity-provider events (extension plateforme §4.7, phase C): Okta System
 * Log events and Microsoft Entra ID sign-ins / directory audits, mapped to the
 * normalized shape so the built-in rules apply unchanged:
 *  - sign-ins become authentication_success / authentication_failed (AUTH-001
 *    brute force then success, AUTH-002/003, BEHAV-001 new address, BEHAV-003);
 *  - admin grants become role_granted_admin / user_added_to_admin_group
 *    (PRIV-001), new API tokens or app secrets access_key_created (CLOUD-002),
 *    a disabled log stream audit_log_disabled (CLOUD-001).
 * Accounts are lower-cased so the same person groups across providers.
 * Location (city, country) is kept in the message and the masked raw event.
 * Pure.
 */

const lower = (v: unknown) => str(v)?.toLowerCase() ?? null;
const ADMIN = /admin/i;

// ── Okta System Log (GET /api/v1/logs, LogEvent objects) ──

/** Okta event types that are an end-user sign-in attempt. */
const OKTA_SIGN_IN = new Set(["user.session.start", "user.authentication.sso", "user.authentication.authenticate", "user.authentication.verify", "user.authentication.auth_via_mfa"]);

const OKTA_TYPES: Record<string, string> = {
  "user.account.lock": "account_locked",
  "user.account.lock.limit": "account_locked",
  "user.account.reset_password": "password_reset",
  "user.mfa.factor.deactivate": "mfa_factor_removed",
  "user.mfa.factor.reset_all": "mfa_factor_removed",
  "user.account.privilege.grant": "role_granted_admin",
  "system.api_token.create": "access_key_created",
  "app.oauth2.client.credentials.create": "access_key_created",
  "system.log_stream.lifecycle.deactivate": "audit_log_disabled",
  "system.log_stream.lifecycle.delete": "audit_log_disabled",
  "policy.lifecycle.deactivate": "security_policy_changed",
  "policy.lifecycle.delete": "security_policy_changed",
  "security.threat.detected": "threat_detected",
  "user.session.impersonation.initiate": "impersonation_started",
};

const OKTA_SEVERITY: Record<string, Severity> = { DEBUG: "info", INFO: "info", WARN: "medium", ERROR: "high" };

function place(city: unknown, country: unknown): string | null {
  const parts = [str(city, 80), str(country, 80)].filter(Boolean);
  return parts.length ? parts.join(", ") : null;
}

export function fromOkta(e: Json, now: Date): NormalizedEvent {
  const type = str(e.eventType, 120);
  if (!type) throw new EventFormatError("eventType_required");
  const actor = obj(e.actor);
  const client = obj(e.client);
  const geo = obj(client.geographicalContext);
  const result = str(obj(e.outcome).result, 20)?.toUpperCase() ?? null;
  const reason = str(obj(e.outcome).reason, 200);
  const targets = Array.isArray(e.target) ? (e.target as unknown[]).map(obj) : [];
  const app = targets.find((t) => t.type === "AppInstance");

  let eventType = OKTA_TYPES[type] ?? `okta_${snake(type)}`;
  // Okta outcomes: SUCCESS, ALLOW, FAILURE, DENY, CHALLENGE, SKIPPED, UNKNOWN.
  const outcome = result === "SUCCESS" || result === "ALLOW" ? "success" : result === "FAILURE" || result === "DENY" ? "failure" : result ? result.toLowerCase() : null;
  if (OKTA_SIGN_IN.has(type) && (outcome === "success" || outcome === "failure")) {
    // An MFA step that fails is a failed sign-in too; a successful one is not a
    // second login (the session start already counts).
    if (type === "user.authentication.auth_via_mfa") eventType = outcome === "failure" ? "authentication_failed" : "mfa_verified";
    else eventType = outcome === "success" ? "authentication_success" : "authentication_failed";
  }
  if (type === "group.user_membership.add" && targets.some((t) => t.type === "UserGroup" && ADMIN.test(String(t.displayName ?? "")))) eventType = "user_added_to_admin_group";

  let severity: Severity = OKTA_SEVERITY[str(e.severity, 10)?.toUpperCase() ?? ""] ?? "info";
  if (eventType === "audit_log_disabled" || eventType === "threat_detected") severity = "high";
  if (eventType === "role_granted_admin" && severity === "info") severity = "medium";

  const where = place(geo.city, geo.country);
  const subject = targets.find((t) => t.type === "User") ?? app ?? targets.find((t) => t.type === "UserGroup");
  const display = str(e.displayMessage, 300) ?? type;
  return {
    eventTime: time(e.published, now),
    source: "okta",
    eventType,
    outcome,
    severity,
    sourceIp: ip(client.ipAddress),
    destinationIp: null,
    destinationPort: null,
    userRef: lower(actor.alternateId) ?? lower(actor.displayName),
    hostRef: str(app?.displayName, 255) ?? "okta",
    message: [display, subject ? `cible : ${str(subject.alternateId) ?? str(subject.displayName)}` : null, reason, where].filter(Boolean).join(" · ").slice(0, 1000),
    raw: boundedRaw(e),
    externalId: str(e.uuid, 100),
  };
}

// ── Microsoft Entra ID sign-ins (GET /auditLogs/signIns) ──

/**
 * Sign-in error codes that are a step of a successful flow (MFA prompt,
 * "stay signed in?", password change required…), not a wrong password:
 * counting them would turn every MFA prompt into a brute force attempt.
 */
const ENTRA_INTERRUPTS = new Set([50055, 50058, 50072, 50074, 50076, 50079, 50097, 50125, 50140, 50144, 50158, 50199, 53003, 81010, 81012, 16000]);
/** Account locked by smart lockout, or sign-in blocked from a malicious IP. */
const ENTRA_LOCKED = new Set([50053]);
const ENTRA_RISK: Record<string, Severity> = { low: "low", medium: "medium", high: "high" };

export function fromEntraSignIn(s: Json, now: Date): NormalizedEvent {
  const status = obj(s.status);
  const code = typeof status.errorCode === "number" ? status.errorCode : Number(status.errorCode ?? NaN);
  if (!Number.isFinite(code)) throw new EventFormatError("status_errorCode_required");
  const location = obj(s.location);
  let eventType: string;
  let outcome: string;
  if (code === 0) {
    eventType = "authentication_success";
    outcome = "success";
  } else if (ENTRA_INTERRUPTS.has(code)) {
    eventType = "authentication_interrupted";
    outcome = "unknown";
  } else if (ENTRA_LOCKED.has(code)) {
    eventType = "account_locked";
    outcome = "failure";
  } else {
    eventType = "authentication_failed";
    outcome = "failure";
  }
  const risk = str(s.riskLevelDuringSignIn, 20)?.toLowerCase() ?? "";
  const severity: Severity = ENTRA_RISK[risk] ?? (eventType === "account_locked" ? "low" : "info");
  const app = str(s.appDisplayName, 255);
  return {
    eventTime: time(s.createdDateTime, now),
    source: "entra",
    eventType,
    outcome,
    severity,
    sourceIp: ip(s.ipAddress),
    destinationIp: null,
    destinationPort: null,
    userRef: lower(s.userPrincipalName) ?? lower(s.userId),
    hostRef: app,
    message: [
      `Connexion ${app ? `à ${app}` : ""}`.trim(),
      code ? `code ${code}${str(status.failureReason, 200) ? ` (${str(status.failureReason, 200)})` : ""}` : null,
      risk && risk !== "none" && risk !== "hidden" ? `risque ${risk}` : null,
      place(location.city, location.countryOrRegion),
    ]
      .filter(Boolean)
      .join(" · ")
      .slice(0, 1000),
    raw: boundedRaw(s),
    externalId: str(s.id, 100),
  };
}

// ── Microsoft Entra ID directory audits (GET /auditLogs/directoryAudits) ──

const ENTRA_ACTIVITIES: Record<string, string> = {
  "Add service principal credentials": "access_key_created",
  "Update application – Certificates and secrets management": "access_key_created",
  "Reset user password": "password_reset",
  "Reset password (by admin)": "password_reset",
  "Disable Strong Authentication": "mfa_factor_removed",
  "Admin deleted security info": "mfa_factor_removed",
  "User deleted security info": "mfa_factor_removed",
  "Delete conditional access policy": "security_policy_changed",
  "Update conditional access policy": "security_policy_changed",
  "Consent to application": "app_consent_granted",
};

function roleName(targets: Json[]): string {
  // Graph puts the role name in a modified property ("Role.DisplayName"),
  // the new value being a JSON string: "\"Global Administrator\"".
  for (const t of targets) {
    if ((t.type === "Role" || t.type === "Group") && str(t.displayName)) return String(t.displayName);
    for (const p of Array.isArray(t.modifiedProperties) ? (t.modifiedProperties as unknown[]).map(obj) : []) {
      if (p.displayName === "Role.DisplayName" || p.displayName === "Group.DisplayName") return String(p.newValue ?? "").replace(/"/g, "");
    }
  }
  return "";
}

export function fromEntraAudit(a: Json, now: Date): NormalizedEvent {
  const activity = str(a.activityDisplayName, 200);
  if (!activity) throw new EventFormatError("activityDisplayName_required");
  const by = obj(a.initiatedBy);
  const user = obj(by.user);
  const appBy = obj(by.app);
  const targets = Array.isArray(a.targetResources) ? (a.targetResources as unknown[]).map(obj) : [];
  const result = str(a.result, 20)?.toLowerCase() ?? null;
  const outcome = result === "success" ? "success" : result === "failure" ? "failure" : result;

  let eventType = ENTRA_ACTIVITIES[activity] ?? `entra_${snake(activity)}`;
  const granted = roleName(targets);
  if (/^Add (eligible )?member to role/.test(activity)) eventType = ADMIN.test(granted) ? "role_granted_admin" : "role_granted";
  if (activity === "Add member to group" && ADMIN.test(granted)) eventType = "user_added_to_admin_group";
  // A failed attempt to grant a role is worth seeing, not an elevation.
  if (outcome === "failure" && (eventType === "role_granted_admin" || eventType === "user_added_to_admin_group")) eventType = `${eventType}_failed`;

  const severity: Severity =
    eventType === "role_granted_admin" || activity === "Delete conditional access policy" ? "medium" : eventType === "mfa_factor_removed" || eventType === "app_consent_granted" ? "low" : "info";
  const target = targets[0];
  return {
    eventTime: time(a.activityDateTime, now),
    source: "entra",
    eventType,
    outcome,
    severity,
    sourceIp: ip(user.ipAddress),
    destinationIp: null,
    destinationPort: null,
    userRef: lower(user.userPrincipalName) ?? lower(appBy.displayName) ?? lower(appBy.servicePrincipalId),
    hostRef: str(a.loggedByService, 255),
    message: [activity, target ? `cible : ${str(target.userPrincipalName) ?? str(target.displayName) ?? str(target.id)}` : null, granted ? `rôle/groupe : ${granted}` : null, str(a.resultReason, 200)]
      .filter(Boolean)
      .join(" · ")
      .slice(0, 1000),
    raw: boundedRaw(a),
    externalId: str(a.id, 100),
  };
}
