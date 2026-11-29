import { randomBytes } from "node:crypto";
import { prisma, type Prisma } from "@codegate/db";
import { ACTIVE_SCAN_FREE_ENVIRONMENTS, benignFor, evaluateProbe, markerFor } from "../analysis/dast.js";
import { analyzeOpenApi, OpenApiError, parseOpenApi } from "../analysis/openapi.js";
import { replayPlan, sameFinding, type ReplayRecord } from "../analysis/replay.js";
import { vulnConfidence } from "../analysis/vuln-assurance.js";
import { evaluateWeb, type WebFinding } from "../analysis/web.js";
import { assertPublicOrigin, TargetRejected } from "./bruteforce-runner.js";
import { probe } from "./dast-scan.js";
import { collectWeb, fetchOpenApi, inWindow, ScanStopped, webProof, type Budget } from "./web-scan.js";

/**
 * Controlled replay of one Web Shield entry: the same requests, on the same
 * verified target, under the same guard rails as a scan (public origin,
 * scan window, request budget; active probes only where an active scan needs
 * no approval). The answer becomes the entry's freshest proof. A replay never
 * closes an entry: only a complete scan does.
 */

export const REPLAY_MAX_REQUESTS = 12;
/** One replay per entry in this interval, so the button cannot hammer a site. */
export const REPLAY_COOLDOWN_MS = 5 * 60_000;
const PACE_MS = 200;

export class ReplayError extends Error {}

function replayBudget(max = REPLAY_MAX_REQUESTS): Budget {
  return {
    spent: 0,
    max,
    async next() {
      if (this.spent >= this.max) throw new ScanStopped("budget");
      if (this.spent) await new Promise((r) => setTimeout(r, PACE_MS));
      this.spent++;
    },
  };
}

const categoryOf = (ruleId: string): WebFinding["category"] =>
  ruleId.startsWith("DAST_") ? "dast" : ruleId.startsWith("api.") ? "api" : ruleId === "web.sensitive_file" ? "exposure" : "headers";

export async function replayVulnerability(organizationId: string, vulnerabilityId: string, userId: string) {
  const v = await prisma.vulnerability.findFirst({ where: { id: vulnerabilityId, organizationId } });
  if (!v) throw new ReplayError("not_found");
  if (v.status !== "open" && v.status !== "in_progress") throw new ReplayError("not_active");
  const plan = replayPlan(v);
  if ("error" in plan) throw new ReplayError(plan.error);

  const last = v.replay as ReplayRecord | null;
  if (last && Date.now() - new Date(last.at).getTime() < REPLAY_COOLDOWN_MS) throw new ReplayError("replay_cooldown");

  const ref = v.sourceRef as Record<string, unknown>;
  const targetId = typeof ref.scanTargetId === "string" ? ref.scanTargetId : null;
  const target = targetId ? await prisma.scanTarget.findFirst({ where: { id: targetId, organizationId } }) : null;
  if (!target) throw new ReplayError("target_gone");
  if (!target.verifiedAt) throw new ReplayError("target_not_verified");
  if (!inWindow(target.windowStartHour, target.windowEndHour)) throw new ReplayError("outside_scan_window");
  if (plan.kind === "dast" && !ACTIVE_SCAN_FREE_ENVIRONMENTS.has(target.environment)) {
    // A payload on production goes through the approval of an active scan.
    throw new ReplayError("approval_required");
  }

  const budget = replayBudget();
  let found: WebFinding | null = null;
  let request: string;
  try {
    if (plan.kind === "passive") {
      request = plan.paths.length ? `GET ${plan.paths[0]} (+ page d'accueil, CORS, HTTP, TLS)` : "GET / (en-têtes, cookies, CORS, HTTP, TLS)";
      const { obs } = await collectWeb(target.origin, budget, { paths: plan.paths });
      found = sameFinding(evaluateWeb(obs).findings, v);
    } else if (plan.kind === "openapi") {
      request = `GET ${target.openapiPath ?? "(aucun document OpenAPI)"}`;
      if (!target.openapiPath) throw new ReplayError("openapi_missing");
      const text = await fetchOpenApi(target.origin, target.openapiPath, budget);
      if (text) {
        try {
          found = sameFinding(analyzeOpenApi(parseOpenApi(text)).findings, v);
        } catch (e) {
          if (!(e instanceof OpenApiError)) throw e;
        }
      }
    } else {
      const origin = await assertPublicOrigin(target.origin);
      // A fresh random marker: a second hit cannot be the first one cached.
      const token = randomBytes(5).toString("hex");
      request = `GET ${plan.point.path}?${plan.point.param}=<marqueur ${plan.probe} neuf>`;
      const benign = plan.probe === "sqli" ? await probe(origin, plan.point, benignFor(token), budget) : null;
      const answer = await probe(origin, plan.point, markerFor(plan.probe, token), budget);
      found = answer ? evaluateProbe(plan.probe, plan.point, answer, token, origin.origin, benign) : null;
    }
  } catch (e) {
    if (e instanceof ReplayError) throw e;
    if (e instanceof TargetRejected) throw new ReplayError(e.message);
    if (e instanceof ScanStopped) throw new ReplayError("request_budget_reached");
    throw new ReplayError("replay_error");
  }

  const record: ReplayRecord = {
    at: new Date().toISOString(),
    outcome: found ? "reproduced" : "not_reproduced",
    request,
    evidence: (found?.evidence ?? found?.detail ?? "Le problème n'apparaît plus dans la réponse.").slice(0, 1000),
    requests: budget.spent,
    byUserId: userId,
  };

  const data: Prisma.VulnerabilityUpdateInput = { replay: record as unknown as Prisma.InputJsonValue };
  // A person's decision stands; otherwise the replay is the freshest proof.
  if (!v.validatedAt) {
    const proof = vulnConfidence({
      severity: v.severity,
      proof: webProof(found ?? { checkId: v.ruleId, category: categoryOf(v.ruleId), severity: v.severity, title: v.title, detail: "", recommendation: "" }),
      evidence: found?.evidence ?? v.evidence,
      location: v.location,
      reproducible: true,
      replay: record.outcome,
    });
    data.assurance = proof.assurance;
    data.confidence = proof.confidence;
    data.confidenceDetail = proof.factors as unknown as Prisma.InputJsonValue;
  }
  const updated = await prisma.vulnerability.update({ where: { id: v.id }, data });
  return { record, vulnerability: updated, before: { assurance: v.assurance, confidence: v.confidence } };
}
