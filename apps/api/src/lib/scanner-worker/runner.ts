import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { lookup } from "node:dns/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { prisma, type Prisma } from "@codegate/db";
import type { AppConfig } from "../../config.js";
import { ACTIVE_SCAN_FREE_ENVIRONMENTS } from "../../analysis/dast.js";
import { analyzeIac } from "../../analysis/iac.js";
import { IacToolFormatError, mergeIacToolFindings, parseCheckov, parseKics, type IacToolFinding } from "../../analysis/iac-tools.js";
import { parseProwler, ProwlerFormatError } from "../../analysis/prowler.js";
import { fromCodeAnalysis } from "../../analysis/vuln-sources.js";
import { vulnConfidence } from "../../analysis/vuln-assurance.js";
import type { Assurance } from "../../analysis/assurance.js";
import { ZapFormatError } from "../../analysis/zap.js";
import { isSafeRelativePath } from "../../analysis/engines/paths.js";
import { recordAudit } from "../audit.js";
import { repositoryAsset } from "../assets.js";
import { assertPublicOrigin, isPrivateAddress, TargetRejected } from "../bruteforce-runner.js";
import { importCloudReport } from "../cloud-import.js";
import { importZapReport } from "../dast-scan.js";
import { extractTarGz, type RepoFile } from "../repo-archive.js";
import { fetchSnapshot } from "../repo-scan.js";
import { syncVulnerabilities } from "../vuln-hub.js";
import { inWindow } from "../web-scan.js";
import { checkovSpec, kicsSpec, prowlerSpec, zapSpec, type CloudProvider, type ZapMode } from "./commands.js";
import { imageRef, type ScannerTool } from "./images.js";
import { dockerReady, exec as defaultExec, runContainer, type Exec } from "./sandbox.js";

/**
 * One scanner run, start to finish, in the worker process. Every exit is a
 * recorded status — done, skipped (with the reason) or failed — never an
 * exception: a scanner is an extra signal, its absence must not break
 * anything else. Guard rails are re-checked here, at run time, not only
 * when the run was requested.
 */

/** Credentials for one cloud account, from the cloud connector store. */
export interface CloudCredentials {
  /** Environment variables Prowler reads (AWS_*, AZURE_*). */
  env: Record<string, string>;
  /** Files (GCP service account key): mounted read-only under /secrets. */
  files?: { name: string; content: string }[];
}

export type CloudCredentialResolver = (organizationId: string, provider: CloudProvider) => Promise<CloudCredentials | null>;

/**
 * No cloud connector store exists yet in this codebase: every Prowler run is
 * skipped with "no_cloud_connector" until one registers a resolver here
 * (decrypting with lib/crypto.ts, read-only role / Reader / Viewer only).
 */
let cloudCredentials: CloudCredentialResolver = async () => null;
export function setCloudCredentialResolver(r: CloudCredentialResolver): void {
  cloudCredentials = r;
}

export interface RunnerDeps {
  exec?: Exec;
  cloudCredentials?: CloudCredentialResolver;
}

class Skip extends Error {}
class Fail extends Error {}

type Run = NonNullable<Awaited<ReturnType<typeof prisma.scannerRun.findUnique>>>;
type Outcome = { summary: Record<string, unknown> };

const IAC_FILE = /\.(tf|ya?ml|tpl|json)$/i;
const MAX_IAC_FILES = 3_000;

/** IaC files of a snapshot, written read-only-friendly into a fresh directory. */
async function materializeIac(files: RepoFile[], dir: string): Promise<RepoFile[]> {
  const kept = files.filter((f) => IAC_FILE.test(f.path) && isSafeRelativePath(f.path) && !/(^|\/)(node_modules|\.git)\//.test(f.path)).slice(0, MAX_IAC_FILES);
  for (const f of kept) {
    const target = join(dir, f.path);
    await mkdir(dirname(target), { recursive: true, mode: 0o755 });
    await writeFile(target, f.content, { mode: 0o644 });
  }
  return kept;
}

/** A directory the container's unprivileged user can write to (and nothing else of the host). */
async function scratch(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), `codegate-${prefix}-`));
  await chmod(dir, 0o777);
  return dir;
}

async function runIac(config: AppConfig, run: Run, exec: Exec): Promise<Outcome> {
  if (!run.repositoryId) throw new Fail("invalid_run");
  const repo = await prisma.repository.findFirst({ where: { id: run.repositoryId, organizationId: run.organizationId } });
  if (!repo) throw new Fail("repository_not_found");
  const ref = repo.defaultBranch || "main";
  const snapshot = await fetchSnapshot(config, repo, ref);
  const { files } = extractTarGz(snapshot.archive);

  const src = await scratch("iac-src");
  const out = await scratch("iac-out");
  try {
    const iacFiles = await materializeIac(files, src);
    await chmod(src, 0o755);
    if (!iacFiles.length) throw new Skip("no_iac_files");

    const tool = run.tool as "checkov" | "kics";
    const spec = tool === "kics" ? kicsSpec({ runId: run.id, srcDir: src, outDir: out }) : checkovSpec({ runId: run.id, srcDir: src });
    const res = await runContainer(spec, exec);
    if (res.timedOut) throw new Fail("timeout");
    if (res.exitCode !== 0) throw new Fail(`tool_exit_${res.exitCode ?? "error"}`);
    let found: IacToolFinding[];
    try {
      found = tool === "kics" ? parseKics(await readFile(join(out, "results.json"), "utf8")) : parseCheckov(res.stdout);
    } catch (e) {
      if (e instanceof IacToolFormatError || (e as NodeJS.ErrnoException).code === "ENOENT") throw new Fail("unreadable_report");
      throw e;
    }

    // In-house rules on the very same files: the merge compares like with like.
    const lines = iacFiles.flatMap((f) => f.content.split("\n").map((content, i) => ({ file: f.path, line: i + 1, content })));
    const merge = mergeIacToolFindings(analyzeIac(lines), found);

    const asset = await repositoryAsset(repo);
    // Tool-only issues: their own scope, a full snapshot of what the tool sees.
    const sync = await syncVulnerabilities({
      assetId: asset.id,
      source: "repo_scan",
      scopeKey: `iac_tool:${repo.id}`,
      items: fromCodeAnalysis({ findings: merge.added, secrets: [], dependencies: [] }, { repositoryId: repo.id, scannerRunId: run.id, tool, commitSha: snapshot.sha }).map((i) => ({ ...i, proof: "observed" as const })),
    });
    // Issues the in-house rules already reported: corroborated, not duplicated.
    let corroboratedRows = 0;
    // The second engine raises the proof level the same way Semgrep does
    // (vuln-assurance.ts); the next repository scan re-states the rows and
    // the next tool run corroborates them again.
    for (const f of merge.inHouse.filter((x) => x.corroboratedBy?.includes(tool))) {
      const rows = await prisma.vulnerability.findMany({
        where: { assetId: asset.id, source: "repo_scan", scopeKey: repo.id, ruleId: f.ruleId!, location: f.filePath ?? null },
        select: { id: true, severity: true, assurance: true, evidence: true, location: true, sourceRef: true },
      });
      for (const row of rows) {
        const proof = vulnConfidence({ severity: row.severity, assurance: row.assurance as Assurance, evidence: row.evidence, location: row.location, corroborated: true });
        const ref = (row.sourceRef ?? {}) as Record<string, unknown>;
        const by = Array.isArray(ref.corroboratedBy) ? (ref.corroboratedBy as string[]) : [];
        await prisma.vulnerability.update({
          where: { id: row.id },
          data: {
            assurance: proof.assurance,
            confidence: proof.confidence,
            confidenceDetail: proof.factors as unknown as Prisma.InputJsonValue,
            sourceRef: { ...ref, corroboratedBy: by.includes(tool) ? by : [...by, tool] } as Prisma.InputJsonValue,
          },
        });
        corroboratedRows++;
      }
    }
    return {
      summary: { files: iacFiles.length, toolFindings: found.length, corroborated: merge.corroborated, corroboratedRows, added: merge.added.length, created: sync.created, updated: sync.updated, fixed: sync.fixed, commitSha: snapshot.sha },
    };
  } finally {
    await Promise.all([rm(src, { recursive: true, force: true }), rm(out, { recursive: true, force: true })]);
  }
}

/** Address ZAP may reach: the target's, checked public right now. */
async function pinAddress(origin: string): Promise<string> {
  const url = await assertPublicOrigin(origin);
  const addrs = await lookup(url.hostname, { all: true });
  const first = addrs[0]?.address;
  if (!first || addrs.some((a) => isPrivateAddress(a.address))) throw new TargetRejected("private_address");
  return first;
}

/** Same rules as the in-house active DAST (routes/scan-targets.ts). */
async function activeAllowed(run: Run, target: { id: string; environment: string }): Promise<boolean> {
  if (ACTIVE_SCAN_FREE_ENVIRONMENTS.has(target.environment)) return true;
  if (!run.approvalId) return false;
  const approval = await prisma.approvalRequest.findFirst({ where: { id: run.approvalId, organizationId: run.organizationId, kind: "active_scan", status: "approved" } });
  const d = (approval?.detail ?? {}) as { targetId?: string; engine?: string };
  return !!approval && d.targetId === target.id && d.engine === "zap";
}

async function runZap(config: AppConfig, run: Run, exec: Exec): Promise<Outcome> {
  if (!run.scanTargetId) throw new Fail("invalid_run");
  const target = await prisma.scanTarget.findFirst({ where: { id: run.scanTargetId, organizationId: run.organizationId } });
  if (!target) throw new Fail("not_found");
  if (!target.verifiedAt) throw new Fail("target_not_verified");
  if (!inWindow(target.windowStartHour, target.windowEndHour)) throw new Skip("outside_scan_window");
  const mode = run.mode as ZapMode;
  if (mode === "active" && !(await activeAllowed(run, target))) throw new Fail("approval_required");
  let address: string;
  try {
    address = await pinAddress(target.origin);
  } catch (e) {
    if (e instanceof TargetRejected) throw new Fail(e.message);
    throw new Fail("unresolvable_host");
  }

  const out = await scratch("zap");
  try {
    const spec = zapSpec({ runId: run.id, origin: target.origin, address, mode, outDir: out, ...(config.SCANNER_ZAP_NETWORK ? { network: config.SCANNER_ZAP_NETWORK } : {}) });
    const res = await runContainer(spec, exec);
    if (res.timedOut) throw new Fail("timeout");
    let text: string;
    try {
      text = await readFile(join(out, "report.json"), "utf8");
    } catch {
      // zap-*.py exit 0-2 = pass / warn / fail with a report; 3 = error.
      throw new Fail(`tool_exit_${res.exitCode ?? "error"}`);
    }
    try {
      const r = await importZapReport(target, text);
      return { summary: { mode, alerts: r.alerts.length, ignored: r.ignored, created: r.created, updated: r.updated, fixed: r.fixed, zapVersion: r.version } };
    } catch (e) {
      if (e instanceof ZapFormatError) throw new Fail(`unreadable_report:${e.message}`);
      throw e;
    }
  } finally {
    await rm(out, { recursive: true, force: true });
  }
}

async function runProwler(config: AppConfig, run: Run, exec: Exec, resolve: CloudCredentialResolver): Promise<Outcome> {
  const provider = run.mode as CloudProvider;
  const creds = await resolve(run.organizationId, provider);
  if (!creds) throw new Skip("no_cloud_connector");

  const out = await scratch("prowler");
  const secrets = creds.files?.length ? await mkdtemp(join(tmpdir(), "codegate-prowler-secrets-")) : null;
  try {
    const env = { ...creds.env };
    if (secrets) {
      for (const f of creds.files ?? []) {
        if (!/^[\w.-]+$/.test(f.name)) throw new Fail("invalid_credentials");
        await writeFile(join(secrets, f.name), f.content, { mode: 0o444 });
      }
      await chmod(secrets, 0o755);
      if (provider === "gcp" && creds.files?.[0]) env.GOOGLE_APPLICATION_CREDENTIALS = `/secrets/${creds.files[0].name}`;
    }
    const spec = prowlerSpec({
      runId: run.id,
      provider,
      credentials: env,
      outDir: out,
      ...(secrets ? { extraMounts: [{ source: secrets, target: "/secrets", readOnly: true }] } : {}),
      ...(config.SCANNER_PROWLER_NETWORK ? { network: config.SCANNER_PROWLER_NETWORK } : {}),
    });
    const res = await runContainer(spec, exec);
    if (res.timedOut) throw new Fail("timeout");
    const name = (await readdir(out).catch(() => [] as string[])).find((n) => n.endsWith(".ocsf.json"));
    if (!name) throw new Fail(`tool_exit_${res.exitCode ?? "error"}`);
    try {
      const report = parseProwler(await readFile(join(out, name), "utf8"));
      const r = await importCloudReport(run.organizationId, report, run.requestedById);
      return { summary: { provider: report.provider, account: report.accountUid, failed: report.findings.length, passed: report.passed, resources: r.resources, created: r.created, fixed: r.fixed } };
    } catch (e) {
      if (e instanceof ProwlerFormatError) throw new Fail(`unreadable_report:${e.message}`);
      throw e;
    }
  } finally {
    // Credentials never outlive the run on the worker's disk.
    await Promise.all([rm(out, { recursive: true, force: true }), secrets ? rm(secrets, { recursive: true, force: true }) : undefined]);
  }
}

/** Process one queued run. Never throws. */
export async function processScannerRun(config: AppConfig, runId: string, deps: RunnerDeps = {}): Promise<void> {
  const exec = deps.exec ?? defaultExec;
  const run = await prisma.scannerRun.findUnique({ where: { id: runId } });
  if (!run || run.status !== "queued") return;
  const tool = run.tool as ScannerTool;
  await prisma.scannerRun.update({ where: { id: runId }, data: { status: "running", startedAt: new Date(), image: imageRef(tool) } });

  let status: "done" | "skipped" | "failed" = "done";
  let reason: string | null = null;
  let summary: Record<string, unknown> | null = null;
  try {
    const ready = await dockerReady(tool, exec);
    if (ready !== "ok") throw new Skip(ready);
    const outcome =
      tool === "zap" ? await runZap(config, run, exec)
      : tool === "prowler" ? await runProwler(config, run, exec, deps.cloudCredentials ?? cloudCredentials)
      : await runIac(config, run, exec);
    summary = outcome.summary;
  } catch (e) {
    if (e instanceof Skip) {
      status = "skipped";
      reason = e.message;
    } else {
      status = "failed";
      // Our own codes only: a library message could carry a URL or a secret.
      reason = e instanceof Fail ? e.message : "scanner_error";
    }
  }
  await prisma.scannerRun.update({
    where: { id: runId },
    data: { status, reason, ...(summary ? { summary: summary as Prisma.InputJsonValue } : {}), finishedAt: new Date() },
  });
  await recordAudit({
    organizationId: run.organizationId,
    actorType: run.requestedById ? "user" : "system",
    actorId: run.requestedById,
    action: `scanner_run.${status}`,
    resourceType: "scanner_run",
    resourceId: run.id,
    metadata: { tool, mode: run.mode, reason, image: imageRef(tool), approvalId: run.approvalId, ...(summary ? { summary } : {}) } as Prisma.InputJsonValue,
  }).catch(() => undefined);
}
