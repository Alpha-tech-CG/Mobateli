import type { InjectionPoint, ProbeKind } from "./dast.js";
import type { WebFinding } from "./web.js";

/**
 * Controlled replay of one Vulnerability Hub entry (OWASP DevSecOps: replay
 * the request that raised the alert before calling it real). Pure: which
 * requests to send again, and whether the answer still shows the problem.
 *
 * Only Web Shield entries can be replayed from here: their proof is a few GET
 * requests anyone can send again. Code, servers, cloud and backups are
 * re-checked by their own next analysis; ZAP alerts by the next ZAP report.
 */

export type ReplayPlan =
  /** Passive checks: the main page, CORS, plain HTTP, TLS, and at most one sensitive path. */
  | { kind: "passive"; paths: string[] }
  /** OpenAPI checks: read the document again. */
  | { kind: "openapi" }
  /** One active probe on one injection point. */
  | { kind: "dast"; probe: ProbeKind; point: InjectionPoint };

export type NotReplayable = { error: "not_replayable" | "zap_not_replayable" };

const DAST_PROBES: Record<string, ProbeKind> = {
  DAST_REFLECTED_XSS: "xss",
  DAST_SQL_ERROR: "sqli",
  DAST_OPEN_REDIRECT: "redirect",
};

/** `/search?q=` → { path: "/search", param: "q" }. */
export function parsePoint(location: string): InjectionPoint | null {
  const m = /^(\/[^?#\s]*)\?([A-Za-z0-9_.\-[\]]{1,100})=$/.exec(location);
  return m ? { path: m[1]!, param: m[2]!, from: "common" } : null;
}

export function replayPlan(v: { source: string; scopeKey: string; ruleId: string; location: string | null }): ReplayPlan | NotReplayable {
  if (v.source !== "web") return { error: "not_replayable" };
  if (v.scopeKey.startsWith("zap:") || v.ruleId.startsWith("ZAP_")) return { error: "zap_not_replayable" };
  const probe = DAST_PROBES[v.ruleId];
  if (probe) {
    const point = v.location ? parsePoint(v.location) : null;
    return point ? { kind: "dast", probe, point } : { error: "not_replayable" };
  }
  if (v.ruleId.startsWith("api.")) return { kind: "openapi" };
  if (v.ruleId === "web.sensitive_file") {
    return v.location?.startsWith("/") ? { kind: "passive", paths: [v.location] } : { error: "not_replayable" };
  }
  if (v.ruleId.startsWith("web.") || v.ruleId.startsWith("tls.")) return { kind: "passive", paths: [] };
  return { error: "not_replayable" };
}

/** The finding of a fresh evaluation that is the same entry (same check, same subject). */
export function sameFinding(findings: WebFinding[], v: { ruleId: string; location: string | null }): WebFinding | null {
  return findings.find((f) => f.checkId === v.ruleId && (f.subject ?? f.title) === v.location) ?? null;
}

export interface ReplayRecord {
  at: string;
  outcome: "reproduced" | "not_reproduced";
  /** What was sent. */
  request: string;
  /** What came back (the fresh proof, or why it is absent). */
  evidence: string;
  requests: number;
  byUserId: string;
}
