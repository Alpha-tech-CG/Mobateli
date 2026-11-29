import { connect, type PeerCertificate, type SecureVersion } from "node:tls";
import { prisma, type Prisma } from "@codegate/db";
import { evaluateWeb, SENSITIVE_PATHS, webScore, type ExposedPath, type HttpObservation, type TlsObservation, type WebFinding, type WebObservations } from "../analysis/web.js";
import { analyzeOpenApi, OpenApiError, parseOpenApi } from "../analysis/openapi.js";
import type { VulnInput } from "../analysis/vuln-sources.js";
import type { ProofKind } from "../analysis/vuln-assurance.js";
import { assertPublicOrigin, TargetRejected } from "./bruteforce-runner.js";
import { recordAudit } from "./audit.js";
import { upsertAsset } from "./assets.js";
import { syncSafely, syncVulnerabilities } from "./vuln-hub.js";

/**
 * Web Shield collector (extension plateforme §4.3, §9.2). Passive, safe mode
 * only: a few GET requests and TLS handshakes against a verified HTTPS
 * origin that resolves to public addresses, no payload, no form submitted, no
 * redirect followed off the origin, a request budget, a pace between
 * requests, an identifiable User-Agent, and a stop that takes effect before
 * the next request.
 */

export const WEB_USER_AGENT = "CodeGate-WebShield/1.0 (passive security check; authorized by the site owner)";
const TIMEOUT_MS = 8_000;
const PACE_MS = 200;
const MAX_BODY = 4096;
/** A foreign origin that cannot exist (RFC 6761 .invalid). */
export const CORS_PROBE_ORIGIN = "https://cors-probe.codegate.invalid";

export class ScanStopped extends Error {}
export class OutsideWindow extends Error {}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** UTC hour window check (start inclusive, end exclusive, may wrap midnight). */
export function inWindow(start: number | null, end: number | null, now = new Date()): boolean {
  if (start == null || end == null || start === end) return true;
  const h = now.getUTCHours();
  return start < end ? h >= start && h < end : h >= start || h < end;
}

export interface Budget {
  spent: number;
  max: number;
  next(): Promise<void>;
}

/** A budget without a scan record (replay, sandbox): cap and pacing only. */
export function localBudget(max: number, paceMs = PACE_MS): Budget {
  return {
    spent: 0,
    max,
    async next() {
      if (this.spent >= this.max) throw new ScanStopped("budget");
      if (this.spent && paceMs) await sleep(paceMs);
      this.spent++;
    },
  };
}

/**
 * Which origins a collector may reach. Production code always uses the
 * public-origin guard; only the scanner sandbox (tests against local
 * deliberately vulnerable apps) passes another one. Never reachable from the API.
 */
export type OriginGuard = (origin: string) => Promise<URL>;

export function budgetFor(scanId: string, max: number): Budget {
  return {
    spent: 0,
    max,
    async next() {
      if (this.spent >= this.max) throw new ScanStopped("budget");
      // The stop button is honoured before every 3rd request at worst.
      if (this.spent % 3 === 0) {
        const s = await prisma.webScan.findUnique({ where: { id: scanId }, select: { stopRequestedAt: true } });
        if (s?.stopRequestedAt) throw new ScanStopped("stopped");
      }
      if (this.spent) await sleep(PACE_MS);
      this.spent++;
    },
  };
}

export async function readSome(res: Response, max = MAX_BODY): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < max) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      chunks.push(value);
      size += value.length;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks).subarray(0, max).toString("utf8");
}

async function get(url: URL, budget: Budget, headers: Record<string, string> = {}): Promise<Response | null> {
  await budget.next();
  try {
    return await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "user-agent": WEB_USER_AGENT, accept: "*/*", ...headers },
    });
  } catch {
    return null;
  }
}

function headersOf(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    if (k !== "set-cookie") out[k.toLowerCase()] = v.slice(0, 1000);
  });
  return out;
}

/** Main page, following at most 3 redirects that stay on the same origin. */
async function fetchMain(origin: URL, budget: Budget): Promise<HttpObservation | null> {
  let url = new URL("/", origin);
  for (let hop = 0; hop < 4; hop++) {
    const res = await get(url, budget);
    if (!res) return null;
    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      const next = new URL(location, url);
      await res.body?.cancel().catch(() => undefined);
      if (next.origin !== origin.origin) break;
      url = next;
      continue;
    }
    const obs = { status: res.status, headers: headersOf(res), setCookies: res.headers.getSetCookie().slice(0, 30), finalUrl: url.toString() };
    await res.body?.cancel().catch(() => undefined);
    return obs;
  }
  return null;
}

/**
 * Certificate verification failures reported by Node (OpenSSL codes). Such an
 * error means the TLS handshake itself completed: the protocol was accepted
 * and the certificate was then refused.
 */
const CERT_ERRORS = new Set([
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "CERT_UNTRUSTED",
  "CERT_REVOKED",
  "CERT_SIGNATURE_FAILURE",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "HOSTNAME_MISMATCH",
]);

interface Handshake {
  /** The server completed a handshake (valid certificate, or one refused after negotiation). */
  accepted: boolean;
  protocol: string | null;
  /** Certificate verification error code, null when the certificate is valid. */
  certError: string | null;
  /** Only available when the certificate is valid (verification is never disabled). */
  cert: PeerCertificate | null;
}

/**
 * One TLS handshake with certificate verification ON (Node's trust store and
 * hostname check). Nothing is sent over the connection: it is closed as soon
 * as the handshake ends. An invalid certificate is diagnosed from Node's
 * error code instead of being accepted.
 */
function tlsHandshake(host: string, port: number, opts: { version?: SecureVersion } = {}): Promise<Handshake | null> {
  return new Promise((resolve) => {
    const legacy = opts.version === "TLSv1" || opts.version === "TLSv1.1";
    const socket = connect({
      host,
      port,
      servername: host,
      ...(opts.version ? { minVersion: opts.version, maxVersion: opts.version } : {}),
      // Let Node offer the legacy protocol for this probe only.
      ...(legacy ? { ciphers: "DEFAULT@SECLEVEL=0" } : {}),
      timeout: TIMEOUT_MS,
    });
    const done = (v: Handshake | null) => {
      socket.destroy();
      resolve(v);
    };
    socket.once("secureConnect", () =>
      done({ accepted: true, protocol: socket.getProtocol(), certError: null, cert: socket.getPeerCertificate(false) ?? null }),
    );
    socket.once("error", (err: NodeJS.ErrnoException) => {
      const code = err.code ?? "";
      done(CERT_ERRORS.has(code) ? { accepted: true, protocol: opts.version ?? null, certError: code, cert: null } : null);
    });
    socket.once("timeout", () => done(null));
  });
}

async function probeTls(origin: URL, budget: Budget): Promise<TlsObservation | null> {
  const port = Number(origin.port || 443);
  await budget.next();
  const main = await tlsHandshake(origin.hostname, port);
  if (!main) return null;
  await budget.next();
  const tls10 = (await tlsHandshake(origin.hostname, port, { version: "TLSv1" }))?.accepted === true;
  await budget.next();
  const tls11 = (await tlsHandshake(origin.hostname, port, { version: "TLSv1.1" }))?.accepted === true;
  const cert = main.cert && Object.keys(main.cert).length ? main.cert : null;
  const validTo = cert?.valid_to ? new Date(cert.valid_to).getTime() : NaN;
  const issuer = cert?.issuer ? (cert.issuer.O ?? cert.issuer.CN ?? null) : null;
  return {
    protocol: main.protocol,
    legacyAccepted: { tls10, tls11 },
    authorized: main.certError === null,
    authorizationError: main.certError,
    // Known for a valid certificate; an expired one is reported by its error code.
    certDaysLeft: Number.isFinite(validTo) ? Math.floor((validTo - Date.now()) / 86_400_000) : null,
    selfSigned: main.certError ? /SELF_SIGNED/.test(main.certError) : false,
    issuer: typeof issuer === "string" ? issuer : null,
  };
}

/** Collect all observations of one passive scan. */
export async function collectWeb(
  originText: string,
  budget: Budget,
  /** Probe only these sensitive paths (a replay checks one); all by default. */
  opts: { paths?: readonly string[]; guard?: OriginGuard } = {},
): Promise<{ obs: WebObservations }> {
  const origin = await (opts.guard ?? assertPublicOrigin)(originText);

  const main = await fetchMain(origin, budget);

  let cors: WebObservations["cors"] = null;
  const corsRes = await get(new URL("/", origin), budget, { origin: CORS_PROBE_ORIGIN });
  if (corsRes) {
    cors = {
      probeOrigin: CORS_PROBE_ORIGIN,
      allowOrigin: corsRes.headers.get("access-control-allow-origin"),
      allowCredentials: (corsRes.headers.get("access-control-allow-credentials") ?? "").toLowerCase() === "true",
    };
    await corsRes.body?.cancel().catch(() => undefined);
  }

  let plainHttp: WebObservations["plainHttp"] = null;
  if (!origin.port) {
    const httpRes = await get(new URL(`http://${origin.hostname}/`), budget);
    if (httpRes) {
      const loc = httpRes.headers.get("location");
      plainHttp = {
        reachable: true,
        status: httpRes.status,
        redirectsToHttps: httpRes.status >= 300 && httpRes.status < 400 && !!loc && new URL(loc, `http://${origin.hostname}/`).protocol === "https:",
      };
      await httpRes.body?.cancel().catch(() => undefined);
    } else {
      plainHttp = { reachable: false, redirectsToHttps: null, status: null };
    }
  }

  const tls = await probeTls(origin, budget);

  const paths: ExposedPath[] = [];
  for (const spec of SENSITIVE_PATHS) {
    if (opts.paths && !opts.paths.includes(spec.path)) continue;
    const res = await get(new URL(spec.path, origin), budget);
    if (!res) continue;
    let matched = false;
    if (res.status === 200) {
      const ct = res.headers.get("content-type") ?? "";
      const body = await readSome(res);
      // A catch-all HTML page (SPA, soft 404) is not the file.
      matched = spec.signature.test(body) && !(/text\/html/i.test(ct) && /<html|<!doctype/i.test(body) && spec.path !== "/server-status" && spec.path !== "/phpinfo.php");
    } else {
      await res.body?.cancel().catch(() => undefined);
    }
    paths.push({ path: spec.path, status: res.status, matched, signature: matched ? "contenu caractéristique reconnu" : null });
  }

  return { obs: { origin: origin.origin, main, plainHttp, cors, tls, paths } };
}

export async function fetchOpenApi(origin: string, path: string, budget: Budget): Promise<string | null> {
  const url = new URL(path, origin);
  if (url.origin !== new URL(origin).origin) return null;
  const res = await get(url, budget, { accept: "application/json" });
  if (!res || res.status !== 200) return null;
  const text = await res.text().catch(() => "");
  return text.slice(0, 2_000_000);
}

/**
 * How a Web Shield finding was established. Headers, cookies and TLS are read
 * in the site's own answer; an exposed file is reproduced (its content matches
 * the expected signature); an open redirect is followed to the test host. A
 * reflected marker or an SQL error message is a strong sign, not an exploit;
 * an OpenAPI finding is what the document declares, not what the API does.
 * ZAP alerts keep ZAP's own confidence.
 */
export function webProof(f: WebFinding & { confidence?: string }): ProofKind {
  if (f.confidence) {
    return f.confidence === "confirmed" || f.confidence === "high" ? "reproduced" : f.confidence === "medium" ? "indicated" : "inferred";
  }
  if (f.checkId === "web.sensitive_file" || f.checkId === "DAST_OPEN_REDIRECT") return "reproduced";
  if (f.category === "dast" || f.category === "api") return "indicated";
  return "observed";
}

export function webVulnItems(findings: WebFinding[], targetId: string, scanId: string): VulnInput[] {
  return findings
    .filter((f) => f.severity !== "info")
    .map((f) => ({
      ruleId: f.checkId,
      title: f.title,
      severity: f.severity,
      category: f.category === "api" ? "api" : "web",
      location: f.subject ?? f.title,
      cwe: f.cwe ?? null,
      owaspRef: f.owasp ?? null,
      evidence: f.evidence ?? f.detail,
      remediation: f.recommendation,
      exposure: "public" as const,
      sourceRef: { scanTargetId: targetId, webScanId: scanId, checkId: f.checkId },
      proof: webProof(f),
      // Every web probe is a plain GET anyone can send again.
      reproducible: f.category !== "api",
    }));
}

export function targetAssetSeed(t: { id: string; organizationId: string; name: string; origin: string; environment: string; verifiedAt: Date | null }) {
  return {
    organizationId: t.organizationId,
    type: "url" as const,
    name: t.name,
    externalKey: `scan-target:${t.id}`,
    link: { scanTargetId: t.id },
    environment: t.environment,
    internetFacing: true,
    attributes: { origin: t.origin, verified: !!t.verifiedAt },
  };
}

/** Run one queued scan to completion (or stop / failure). Never throws. */
export async function runWebScan(scanId: string): Promise<void> {
  const scan = await prisma.webScan.findUnique({ where: { id: scanId }, include: { target: true } });
  if (!scan || scan.status !== "queued") return;
  const target = scan.target;
  await prisma.webScan.update({ where: { id: scanId }, data: { status: "running", startedAt: new Date() } });
  const budget = budgetFor(scanId, target.maxRequests);

  let status = "done";
  let error: string | null = null;
  let findings: WebFinding[] = [];
  let observations: unknown = null;
  let score: number | null = null;
  try {
    if (!target.verifiedAt) throw new TargetRejected("target_not_verified");
    const { obs } = await collectWeb(target.origin, budget);
    const result = evaluateWeb(obs);
    findings = result.findings;
    observations = obs;
    if (target.openapiPath) {
      const text = await fetchOpenApi(target.origin, target.openapiPath, budget);
      if (text) {
        try {
          findings = [...findings, ...analyzeOpenApi(parseOpenApi(text)).findings];
        } catch (e) {
          if (!(e instanceof OpenApiError)) throw e;
          error = `openapi_${e.message}`;
        }
      }
    }
    score = webScore(findings);
  } catch (e) {
    if (e instanceof ScanStopped) {
      status = e.message === "budget" ? "done" : "stopped";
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
      status,
      error,
      requests: budget.spent,
      score: status === "done" ? (score ?? webScore(findings)) : null,
      findings: findings as unknown as Prisma.InputJsonValue,
      ...(observations ? { observations: observations as Prisma.InputJsonValue } : {}),
      finishedAt: new Date(),
    },
  });
  await recordAudit({
    organizationId: target.organizationId,
    actorType: scan.requestedById ? "user" : "system",
    actorId: scan.requestedById,
    action: `web_scan.${status}`,
    resourceType: "scan_target",
    resourceId: target.id,
    metadata: { scanId, requests: budget.spent, findings: findings.length, error },
  });

  // Only a complete scan replaces the hub's view of this target.
  if (status === "done") {
    await syncSafely(undefined, async () => {
      const asset = await upsertAsset(targetAssetSeed(target));
      await syncVulnerabilities({ assetId: asset.id, source: "web", scopeKey: target.id, items: webVulnItems(findings, target.id, scanId) });
    });
  }
}
