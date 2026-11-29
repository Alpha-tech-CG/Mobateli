import { randomBytes } from "node:crypto";
import { waitUntil } from "@vercel/functions";
import { prisma, type Prisma } from "@codegate/db";
import { benignFor, evaluateProbe, injectionPoints, markerFor, probesFor, type InjectionPoint, type ProbeAnswer, type ProbeKind } from "../analysis/dast.js";
import { OpenApiError, parseOpenApi } from "../analysis/openapi.js";
import { webScore, type WebFinding } from "../analysis/web.js";
import { parseZap, ZapFormatError, type ZapReport } from "../analysis/zap.js";
import { assertPublicOrigin, TargetRejected } from "./bruteforce-runner.js";
import { recordAudit } from "./audit.js";
import { upsertAsset } from "./assets.js";
import { syncSafely, syncVulnerabilities } from "./vuln-hub.js";
import { budgetFor, fetchOpenApi, inWindow, readSome, ScanStopped, targetAssetSeed, webVulnItems, type Budget, type OriginGuard } from "./web-scan.js";

/**
 * Active DAST, light mode (extension plateforme §4.3 phase D) and ZAP report
 * import. Same guard rails as the passive scan — verified origin resolving to
 * public addresses, request budget, pace, stop button, identifiable
 * User-Agent — plus: GET only, inert markers, and an approval for any target
 * that is not staging or development (see routes/scan-targets.ts).
 */

export const DAST_USER_AGENT = "CodeGate-WebShield/1.0 (light active check, GET only; authorized by the site owner)";
const TIMEOUT_MS = 8_000;
const MAX_BODY = 200_000;

export async function probe(origin: URL, point: InjectionPoint, value: string, budget: Budget): Promise<ProbeAnswer | null> {
  const url = new URL(point.path, origin);
  if (url.origin !== origin.origin) return null;
  url.searchParams.set(point.param, value);
  await budget.next();
  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "user-agent": DAST_USER_AGENT, accept: "text/html,application/json;q=0.9,*/*;q=0.5" },
    });
    const answer = { status: res.status, contentType: res.headers.get("content-type") ?? "", location: res.headers.get("location"), body: "" };
    answer.body = await readSome(res, MAX_BODY);
    return answer;
  } catch {
    return null;
  }
}

/** Probe every injection point. Returns the findings (one per point and kind). */
export async function collectDast(
  originText: string,
  openapi: string | null,
  budget: Budget,
  opts: { guard?: OriginGuard } = {},
): Promise<{ findings: WebFinding[]; points: number }> {
  const origin = await (opts.guard ?? assertPublicOrigin)(originText);
  let doc = null;
  if (openapi) {
    try {
      doc = parseOpenApi(openapi);
    } catch (e) {
      if (!(e instanceof OpenApiError)) throw e;
    }
  }
  const points = injectionPoints(doc);
  const token = randomBytes(5).toString("hex");
  const findings: WebFinding[] = [];
  for (const point of points) {
    for (const kind of probesFor(point) as ProbeKind[]) {
      const benign = kind === "sqli" ? await probe(origin, point, benignFor(token), budget) : null;
      const answer = await probe(origin, point, markerFor(kind, token), budget);
      if (!answer) continue;
      const f = evaluateProbe(kind, point, answer, token, origin.origin, benign);
      if (f) findings.push(f);
    }
  }
  return { findings, points: points.length };
}

/** Run one queued active scan to completion (or stop / failure). Never throws. */
export async function runActiveScan(scanId: string): Promise<void> {
  const scan = await prisma.webScan.findUnique({ where: { id: scanId }, include: { target: true } });
  if (!scan || scan.status !== "queued" || scan.mode !== "active") return;
  const target = scan.target;
  await prisma.webScan.update({ where: { id: scanId }, data: { status: "running", startedAt: new Date() } });
  const budget = budgetFor(scanId, target.maxRequests);

  let status = "done";
  let error: string | null = null;
  let findings: WebFinding[] = [];
  let points = 0;
  try {
    if (!target.verifiedAt) throw new TargetRejected("target_not_verified");
    const openapi = target.openapiPath ? await fetchOpenApi(target.origin, target.openapiPath, budget) : null;
    const result = await collectDast(target.origin, openapi, budget);
    findings = result.findings;
    points = result.points;
  } catch (e) {
    if (e instanceof ScanStopped) {
      // A scan cut by its budget is incomplete: it must not close earlier findings.
      status = e.message === "budget" ? "partial" : "stopped";
      error = e.message === "budget" ? "request_budget_reached" : null;
    } else if (e instanceof TargetRejected) {
      status = "failed";
      error = e.message;
    } else {
      status = "failed";
      error = "scan_error";
    }
  }

  await prisma.webScan.update({
    where: { id: scanId },
    data: {
      status: status === "partial" ? "done" : status,
      error,
      requests: budget.spent,
      score: status === "done" || status === "partial" ? webScore(findings) : null,
      findings: findings as unknown as Prisma.InputJsonValue,
      observations: { mode: "active", injectionPoints: points } as Prisma.InputJsonValue,
      finishedAt: new Date(),
    },
  });
  await recordAudit({
    organizationId: target.organizationId,
    actorType: scan.requestedById ? "user" : "system",
    actorId: scan.requestedById,
    action: `web_scan.active_${status}`,
    resourceType: "scan_target",
    resourceId: target.id,
    metadata: { scanId, requests: budget.spent, injectionPoints: points, findings: findings.length, error, approvalId: scan.approvalId },
  });

  if (status === "done" || (status === "partial" && findings.length)) {
    await syncSafely(undefined, async () => {
      const asset = await upsertAsset(targetAssetSeed(target));
      // A scan cut by its budget adds what it proved and closes nothing.
      await syncVulnerabilities({ assetId: asset.id, source: "web", scopeKey: `dast:${target.id}`, items: webVulnItems(findings, target.id, scanId), partial: status === "partial" });
    });
  }
}

/** Import a ZAP report for a verified target: alerts become hub entries. */
export async function importZapReport(
  target: { id: string; organizationId: string; name: string; origin: string; environment: string; verifiedAt: Date | null },
  text: string,
): Promise<ZapReport & { created: number; updated: number; fixed: number }> {
  const report = parseZap(text, target.origin);
  // A report of another site must not replace (and close) this target's state.
  if (!report.sites.includes(new URL(target.origin).origin)) throw new ZapFormatError("origin_mismatch");
  const asset = await upsertAsset(targetAssetSeed(target));
  const items = webVulnItems(report.alerts, target.id, "zap").map((i) => ({
    ...i,
    sourceRef: { ...i.sourceRef, tool: "zap", zapVersion: report.version },
  }));
  // The report is the full state of this target as seen by ZAP.
  const sync = await syncVulnerabilities({ assetId: asset.id, source: "web", scopeKey: `zap:${target.id}`, items });
  return { ...report, created: sync.created, updated: sync.updated, fixed: sync.fixed };
}

/**
 * Start an active scan once the conditions hold. Called directly for staging /
 * development targets, or by the approval decision for the others.
 */
export async function startActiveScan(
  organizationId: string,
  targetId: string,
  requestedById: string | null,
  approvalId: string | null,
): Promise<{ ok: true; scanId: string } | { ok: false; error: string }> {
  const target = await prisma.scanTarget.findFirst({ where: { id: targetId, organizationId } });
  if (!target) return { ok: false, error: "not_found" };
  if (!target.verifiedAt) return { ok: false, error: "target_not_verified" };
  if (!inWindow(target.windowStartHour, target.windowEndHour)) return { ok: false, error: "outside_scan_window" };
  const running = await prisma.webScan.findFirst({ where: { targetId, status: { in: ["queued", "running"] } }, select: { id: true } });
  if (running) return { ok: false, error: "scan_in_progress" };
  const scan = await prisma.webScan.create({ data: { targetId, requestedById, mode: "active", approvalId } });
  await recordAudit({
    organizationId,
    actorType: requestedById ? "user" : "system",
    actorId: requestedById,
    action: "web_scan.active_started",
    resourceType: "scan_target",
    resourceId: targetId,
    metadata: { scanId: scan.id, environment: target.environment, approvalId, maxRequests: target.maxRequests },
  });
  waitUntil(runActiveScan(scan.id).catch(() => undefined));
  return { ok: true, scanId: scan.id };
}
