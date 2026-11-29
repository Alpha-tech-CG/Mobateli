import { isIP } from "node:net";
import type { Severity } from "@codegate/shared";
import { fromEntraAudit, fromEntraSignIn, fromOkta } from "./idp-events.js";

/**
 * Event normalization (extension plateforme §4.7): from what a source sends —
 * CodeGate's own format, an AWS CloudTrail export, Elastic Common Schema
 * documents — to one common shape the detection rules understand. Raw events
 * are kept truncated and with anything that looks like a credential removed.
 * Pure.
 */

export interface NormalizedEvent {
  eventTime: Date;
  source: string;
  eventType: string;
  outcome: string | null;
  severity: Severity;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  userRef: string | null;
  hostRef: string | null;
  message: string | null;
  raw: unknown;
  /** Provider event id, for idempotent pulls (connectors only). */
  externalId?: string | null;
}

export class EventFormatError extends Error {}

const SECRET_KEY = /(pass(word)?|secret|token|authorization|cookie|api[_-]?key|private[_-]?key|session|credential)/i;
const MAX_RAW = 8_000;
const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];
const MAX_SKEW_MS = 24 * 3_600_000;
const MAX_AGE_MS = 30 * 86_400_000;

/** Drop credential-looking keys, truncate strings, cap depth and size. */
export function maskRaw(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[…]";
  if (typeof value === "string") return value.length > 500 ? `${value.slice(0, 500)}…` : value;
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => maskRaw(v, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 100)) {
      out[k] = SECRET_KEY.test(k) ? "[masqué]" : maskRaw(v, depth + 1);
    }
    return out;
  }
  return value;
}

export function boundedRaw(value: unknown): unknown {
  const masked = maskRaw(value);
  const text = JSON.stringify(masked) ?? "null";
  return text.length > MAX_RAW ? { truncated: true, preview: text.slice(0, MAX_RAW) } : masked;
}

export const str = (v: unknown, max = 255): string | null => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : typeof v === "number" ? String(v) : null);
export const ip = (v: unknown): string | null => {
  const s = str(v, 64);
  return s && isIP(s) ? s : null;
};
const port = (v: unknown): number | null => {
  const n = typeof v === "number" ? v : typeof v === "string" ? Number(v) : NaN;
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
};
const sev = (v: unknown): Severity => (SEVERITIES.includes(v as Severity) ? (v as Severity) : "info");
export const snake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[^A-Za-z0-9]+/g, "_").toLowerCase().replace(/^_|_$/g, "");

export function time(v: unknown, now: Date): Date {
  const d = typeof v === "string" || typeof v === "number" ? new Date(v) : null;
  if (!d || Number.isNaN(d.getTime())) throw new EventFormatError("invalid_timestamp");
  // Clocks drift, but an event from the far future or long ago is refused.
  if (d.getTime() - now.getTime() > MAX_SKEW_MS || now.getTime() - d.getTime() > MAX_AGE_MS) throw new EventFormatError("timestamp_out_of_range");
  return d;
}

export type Json = Record<string, unknown>;
export const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});

/** CodeGate's own format (see API.md). */
function fromCodegate(e: Json, now: Date): NormalizedEvent {
  const type = str(e.type, 100);
  const source = str(e.source, 40);
  if (!type || !source) throw new EventFormatError("type_and_source_required");
  return {
    eventTime: time(e.timestamp, now),
    source: snake(source),
    eventType: snake(type),
    outcome: str(e.outcome, 20),
    severity: sev(e.severity),
    sourceIp: ip(e.sourceIp),
    destinationIp: ip(e.destinationIp),
    destinationPort: port(e.destinationPort),
    userRef: str(e.user),
    hostRef: str(e.host),
    message: str(e.message, 1000),
    raw: e.raw === undefined ? null : boundedRaw(e.raw),
  };
}

const CLOUDTRAIL_TYPES: Record<string, string> = {
  StopLogging: "cloudtrail_stop_logging",
  DeleteTrail: "cloudtrail_delete_trail",
  CreateAccessKey: "access_key_created",
  CreateLoginProfile: "login_profile_created",
  PutBucketPolicy: "bucket_policy_changed",
  PutBucketAcl: "bucket_acl_changed",
  AuthorizeSecurityGroupIngress: "security_group_ingress_added",
};

function fromCloudTrail(r: Json, now: Date): NormalizedEvent {
  const name = str(r.eventName, 100);
  if (!name) throw new EventFormatError("eventName_required");
  const identity = obj(r.userIdentity);
  const params = obj(r.requestParameters);
  const response = obj(r.responseElements);
  let type = CLOUDTRAIL_TYPES[name] ?? `cloudtrail_${snake(name)}`;
  let outcome: string | null = r.errorCode ? "failure" : "success";
  if (name === "ConsoleLogin") {
    const ok = response.ConsoleLogin === "Success";
    type = ok ? "authentication_success" : "authentication_failed";
    outcome = ok ? "success" : "failure";
  }
  if (name === "AttachUserPolicy" || name === "AttachRolePolicy" || name === "AttachGroupPolicy") {
    if (/AdministratorAccess/.test(String(params.policyArn ?? ""))) type = "role_granted_admin";
  }
  if (name === "AddUserToGroup" && /admin/i.test(String(params.groupName ?? ""))) type = "user_added_to_admin_group";
  const severity: Severity =
    type === "cloudtrail_stop_logging" || type === "cloudtrail_delete_trail" ? "high" : type === "role_granted_admin" ? "medium" : "info";
  return {
    eventTime: time(r.eventTime, now),
    source: "cloudtrail",
    eventType: type,
    outcome,
    severity,
    sourceIp: ip(r.sourceIPAddress),
    destinationIp: null,
    destinationPort: null,
    userRef: str(identity.arn) ?? str(identity.userName) ?? str(obj(r.additionalEventData).LoginTo),
    hostRef: str(r.eventSource),
    message: `${name}${r.errorCode ? ` (${str(r.errorCode, 80)})` : ""}`,
    raw: boundedRaw(r),
  };
}

function fromEcs(d: Json, now: Date): NormalizedEvent {
  const event = obj(d.event);
  const action = str(event.action, 100) ?? str(event.type, 100);
  if (!action) throw new EventFormatError("event_action_required");
  const outcome = str(event.outcome, 20);
  let type = snake(action);
  if (/^(user_login|login|authentication|logon|sign_in)/.test(type) && outcome) {
    type = outcome === "success" ? "authentication_success" : outcome === "failure" ? "authentication_failed" : type;
  }
  return {
    eventTime: time(d["@timestamp"] ?? event.created, now),
    source: snake(str(obj(d.observer).type, 40) ?? str(event.module, 40) ?? str(event.dataset, 40) ?? "ecs"),
    eventType: type,
    outcome,
    severity: typeof event.severity === "number" ? SEVERITIES[Math.min(4, Math.max(0, Math.floor(event.severity / 25)))]! : sev(event.severity),
    sourceIp: ip(obj(d.source).ip ?? obj(d.client).ip),
    destinationIp: ip(obj(d.destination).ip ?? obj(d.server).ip),
    destinationPort: port(obj(d.destination).port ?? obj(d.server).port),
    userRef: str(obj(d.user).name) ?? str(obj(d.user).email),
    hostRef: str(obj(d.host).name) ?? str(obj(d.host).hostname),
    message: str(d.message, 1000),
    raw: boundedRaw(d),
  };
}

export type EventFormat = "codegate" | "cloudtrail" | "ecs" | "okta" | "entra_signin" | "entra_audit";

/** Normalize a batch; invalid events are reported by index, not fatal. */
export function normalizeEvents(format: EventFormat, payload: unknown, now = new Date()): { events: NormalizedEvent[]; rejected: { index: number; error: string }[] } {
  const list: unknown[] =
    format === "cloudtrail"
      ? Array.isArray(obj(payload).Records)
        ? (obj(payload).Records as unknown[])
        : Array.isArray(payload)
          ? payload
          : []
      : Array.isArray(payload)
        ? payload
        : Array.isArray(obj(payload).events)
          ? (obj(payload).events as unknown[])
          : // A Microsoft Graph page as exported: { value: [...] }.
            Array.isArray(obj(payload).value)
            ? (obj(payload).value as unknown[])
            : [];
  const events: NormalizedEvent[] = [];
  const rejected: { index: number; error: string }[] = [];
  list.slice(0, 1000).forEach((item, index) => {
    try {
      const e = obj(item);
      events.push(
        format === "cloudtrail"
          ? fromCloudTrail(e, now)
          : format === "ecs"
            ? fromEcs(e, now)
            : format === "okta"
              ? fromOkta(e, now)
              : format === "entra_signin"
                ? fromEntraSignIn(e, now)
                : format === "entra_audit"
                  ? fromEntraAudit(e, now)
                  : fromCodegate(e, now),
      );
    } catch (err) {
      rejected.push({ index, error: err instanceof EventFormatError ? err.message : "invalid_event" });
    }
  });
  if (list.length > 1000) rejected.push({ index: 1000, error: "batch_limit_1000" });
  return { events, rejected };
}
